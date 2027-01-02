"""MCP Trust CLI — ``mcp-trust`` entry point."""

from __future__ import annotations

import json
import os
import sqlite3
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, NoReturn

import typer

from mcp_trust.core import grading
from mcp_trust.core.models import ScanRecord
from mcp_trust.core.provenance import MADE_UP_NOTICE, is_made_up
from mcp_trust.portability.cli import app as portability_app
from mcp_trust.receipts import write_scan_receipt
from mcp_trust.store.db import connect, init_schema
from mcp_trust.store.repository import ScanRepository, ServerRepository

app = typer.Typer(
    name="mcp-trust",
    help="MCP Trust Registry — check MCP server trust grades before connecting.",
    add_completion=False,
)

app.add_typer(portability_app, name="portability")

# ---------------------------------------------------------------------------
# Shared option
# ---------------------------------------------------------------------------

_DB_HELP = "Path to the SQLite database file."
_DB_ENV = "MCP_TRUST_DB"
_DB_DEFAULT = "./mcp-trust.db"

_SITE_OUT_DEFAULT = "./site"
_SITE_BASE_URL_ENV = "MCP_TRUST_SITE_BASE_URL"
# Placeholder base URL: badge embeds only resolve once deployed at the real host,
# so building with this default emits a warning rather than implying a live URL.
_PLACEHOLDER_BASE_URL = "https://mcp-trust.example"


def _open_db(db_path: str) -> tuple[sqlite3.Connection, ServerRepository, ScanRepository]:
    conn = connect(db_path)
    init_schema(conn)
    return conn, ServerRepository(conn), ScanRepository(conn)


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------


@app.command()
def seed(
    db: Annotated[
        str,
        typer.Option("--db", envvar=_DB_ENV, help=_DB_HELP),
    ] = _DB_DEFAULT,
) -> None:
    """Load the built-in server catalog into the database."""
    from mcp_trust.catalog.seed import seed_into  # noqa: PLC0415

    _, server_repo, _ = _open_db(db)
    count = seed_into(server_repo)
    typer.echo(f"Seeded {count} server(s) into {db}.")


_MADE_UP_HELP = "Include invented results from the stand-in engine, labelled as made up."
_REFUSED = 2


def _refuse(message: str) -> NoReturn:
    typer.echo(message, err=True)
    raise typer.Exit(code=_REFUSED)


@app.command()
def scan(
    slug: Annotated[str, typer.Argument(help="Server slug to scan.")],
    db: Annotated[
        str,
        typer.Option("--db", envvar=_DB_ENV, help=_DB_HELP),
    ] = _DB_DEFAULT,
    engine_name: Annotated[
        str | None,
        typer.Option(
            "--engine",
            help="mcpaudit (real) or stub (made up). Also read from MCP_TRUST_ENGINE.",
        ),
    ] = None,
    made_up: Annotated[bool, typer.Option("--made-up", help=_MADE_UP_HELP)] = False,
) -> None:
    """Scan a catalog server and persist the result.

    Exits 2 without scanning when no real engine is selected. The stand-in engine
    runs only when asked for on the command line (--made-up or --engine stub).
    """
    from mcp_trust.engine.base import ScanError  # noqa: PLC0415
    from mcp_trust.engine.factory import select_engine  # noqa: PLC0415

    if made_up and engine_name not in (None, "stub"):
        raise typer.BadParameter("--made-up uses the stand-in engine; drop --engine.")
    chosen = "stub" if made_up else engine_name or os.environ.get("MCP_TRUST_ENGINE")
    if chosen in (None, "", "stub") and not (made_up or engine_name == "stub"):
        _refuse(
            "No grade printed: no real scan engine is selected. Add --made-up to try the "
            "tool with invented results. A real scan needs pip install 'mcp-trust[engine]' and "
            "--engine mcpaudit. For a local server you do not trust, which is every built-in "
            "one, it also needs MCP_TRUST_SANDBOX=docker and an image of your own with the "
            "server in it; none is published. Docker does not isolate a remote endpoint. How: "
            "https://github.com/saagpatel/mcp-trust#real-scans"
        )

    try:  # before the database, so a mistyped name leaves no file behind
        engine = select_engine(chosen)
    except ValueError:
        typer.echo("Error: unknown engine; use mcpaudit, or --made-up.", err=True)
        raise typer.Exit(code=2) from None

    _, server_repo, scan_repo = _open_db(db)

    server = server_repo.get(slug)
    if server is None:
        typer.echo(f"Error: server {slug!r} not found. Run 'mcp-trust seed' first.", err=True)
        raise typer.Exit(code=1)

    try:
        result = engine.scan(server.source)
    except Exception as exc:
        # Only a reason from our own fixed texts: the message can hold stored or foreign text.
        reason = exc.reason if isinstance(exc, ScanError) else None
        typer.echo(f"Error: scan failed{f': {reason}' if reason else ''}.", err=True)
        raise typer.Exit(code=1) from exc
    trust_grade = grading.grade(result.risk)
    trust_transparency = grading.transparency(result.risk)

    record = ScanRecord(
        id=uuid.uuid4().hex,
        server_slug=slug,
        engine_name=result.engine_name,
        engine_version=result.engine_version,
        grade=trust_grade,
        transparency=trust_transparency,
        risk=result.risk,
        findings=result.findings,
        evidence=result.evidence,
        scanned_at=datetime.now(tz=UTC),
        sandbox_image=result.sandbox_image,
        report_ref=None,
    )
    receipt_ref = write_scan_receipt(server, record)
    if receipt_ref is not None:
        record = record.model_copy(update={"report_ref": receipt_ref})
    scan_repo.record(record)

    _print_scan(record)


@app.command(name="import-card")
def import_card(
    card_path: Annotated[
        Path, typer.Argument(help="card.json written by `mcp-audit trust` (experimental).")
    ],
    db: Annotated[
        str,
        typer.Option("--db", envvar=_DB_ENV, help=_DB_HELP),
    ] = _DB_DEFAULT,
    slug: Annotated[
        str | None, typer.Option("--slug", help="Catalog slug; derived from the card if omitted.")
    ] = None,
    pin_path: Annotated[
        Path | None,
        typer.Option("--pin", help="pin.json from the same run, for input-schema hashes."),
    ] = None,
    replace: Annotated[
        bool,
        typer.Option(
            "--replace",
            help="Allow the import to supersede a real scan, or an earlier import of the "
            "same card with different evidence.",
        ),
    ] = False,
) -> None:
    """Import a Trust Before Connect verdict card as a catalog entry (experimental).

    The card's mismatches become findings and the grade comes from the registry's
    own rubric. Verdicts from engine `mcp-audit-trust` stay demo-classified.
    """
    from mcp_trust.catalog.trust_card import (  # noqa: PLC0415
        TrustCardError,
        card_to_result,
        card_to_server,
        check_admission,
        default_slug,
        load_card_with_digest,
        load_pin,
        observed_at,
    )

    def fail(message: str) -> typer.Exit:
        typer.echo(f"Error: {message}", err=True)
        return typer.Exit(code=1)

    try:
        card, digest = load_card_with_digest(card_path)
        pin = load_pin(pin_path, card) if pin_path else None
        server_slug = slug or default_slug(card)
        server = card_to_server(card, server_slug)
        result = card_to_result(card, pin)
        check_admission(result, server)
        scanned_at = observed_at(card)
    except (TrustCardError, ValueError, TypeError, OSError) as exc:
        raise fail(str(exc)) from None

    record = ScanRecord(
        id=uuid.uuid4().hex,
        server_slug=server_slug,
        engine_name=result.engine_name,
        engine_version=result.engine_version,
        grade=grading.grade(result.risk),
        transparency=grading.transparency(result.risk),
        risk=result.risk,
        findings=result.findings,
        evidence=result.evidence,
        scanned_at=scanned_at,
        sandbox_image=result.sandbox_image,
        report_ref=None,
    )
    conn, server_repo, scan_repo = _open_db(db)
    try:
        # One write-locked transaction: no other import or scan can change the slug's
        # ownership or latest scan between these checks and the writes below.
        conn.execute("BEGIN IMMEDIATE")
    except sqlite3.OperationalError:
        raise fail("the registry database is busy; try again.") from None
    try:
        outcome = _import_checks(
            conn, server_repo, scan_repo, server, record, replace=replace, digest=digest
        )
        if outcome == "unchanged":
            conn.rollback()
            typer.echo(f"Card sha256:{digest[:16]} is already imported as {server_slug!r}.")
            return
        if outcome == "new-server":
            server_repo.upsert(server, commit=False)
        # No receipt: a receipt is a public proof packet stamped with this shell's scan
        # settings, which describe nothing about the MCPAudit run behind the card.
        scan_repo.record(record, commit=False)
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
    typer.echo(f"Imported card sha256:{digest[:16]} as {server_slug!r}.")
    _print_scan(record)


_BUNDLED_CARDS = Path(__file__).resolve().parents[1] / "catalog" / "trust_cards"


@app.command(name="import-cards")
def import_cards(
    directory: Annotated[
        Path,
        typer.Argument(
            help="Directory of <slug>.card.json files, each with an optional <slug>.pin.json.",
            show_default="the cards bundled with mcp-trust",
        ),
    ] = _BUNDLED_CARDS,
    db: Annotated[
        str,
        typer.Option("--db", envvar=_DB_ENV, help=_DB_HELP),
    ] = _DB_DEFAULT,
) -> None:
    """Import every Trust Before Connect card in a directory (experimental).

    Each card goes through `import-card` on its own, so each import is atomic and
    a refused card does not stop the rest. Imported verdicts stay demo-classified.
    Exits 1 if any card was refused.
    """
    cards = sorted(directory.glob("*.card.json")) if directory.is_dir() else []
    if not cards:
        typer.echo(f"Error: no *.card.json files in {directory}.", err=True)
        raise typer.Exit(code=1)
    refused: list[str] = []
    for card in cards:
        pin = card.with_name(card.name.removesuffix(".card.json") + ".pin.json")
        try:
            import_card(
                card, db=db, slug=None, pin_path=pin if pin.is_file() else None, replace=False
            )
        except typer.Exit as exc:
            if exc.exit_code:
                refused.append(card.name)
    typer.echo(f"Imported {len(cards) - len(refused)} of {len(cards)} card(s).")
    if refused:
        typer.echo("Refused: " + ", ".join(refused), err=True)
        raise typer.Exit(code=1)


def _import_checks(
    conn: sqlite3.Connection,
    server_repo: ServerRepository,
    scan_repo: ScanRepository,
    server: object,
    record: ScanRecord,
    *,
    replace: bool,
    digest: str,
) -> str:
    """Decide an import inside the caller's write transaction.

    Returns "unchanged" (identical import already stored), "new-server", or
    "existing-server"; raises typer.Exit when the import must be refused.
    """
    from mcp_trust.core.models import Server  # noqa: PLC0415
    from mcp_trust.core.provenance import ScanProvenance, classify  # noqa: PLC0415

    assert isinstance(server, Server)
    slug = record.server_slug

    def refuse(message: str) -> typer.Exit:
        typer.echo(f"Error: {message}", err=True)
        return typer.Exit(code=1)

    existing = server_repo.get(slug)
    row_present = conn.execute("SELECT 1 FROM servers WHERE slug = ?", (slug,)).fetchone()
    if existing is None and row_present is not None:
        raise refuse(f"{slug!r} has an unreadable server row; not importing over it.")
    if existing is not None and (existing.source.kind, existing.source.reference) != (
        server.source.kind,
        server.source.reference,
    ):
        raise refuse(
            f"slug {slug!r} already names {existing.source.kind} "
            f"{existing.source.reference!r}; pass --slug to choose another."
        )
    try:
        latest = scan_repo.latest(slug)
    except ValueError:
        raise refuse(f"{slug!r} has an unreadable latest scan; not importing over it.") from None
    if existing is None and latest is not None:
        raise refuse(f"{slug!r} has scans but no readable server row; not importing over it.")
    if latest is not None and (latest.engine_name, latest.scanned_at) == (
        record.engine_name,
        record.scanned_at,
    ):
        stored = (latest.risk, latest.findings, latest.evidence, latest.grade, latest.sandbox_image)
        incoming = (
            record.risk,
            record.findings,
            record.evidence,
            record.grade,
            record.sandbox_image,
        )
        if stored == incoming:
            return "unchanged"
        if not replace:
            raise refuse(
                f"this card is already imported as {slug!r} with different evidence (for example "
                "without --pin). Pass --replace to supersede that import."
            )
        # Supersede the earlier import of the same card deterministically.
        conn.execute("DELETE FROM scans WHERE id = ?", (latest.id,))
        return "existing-server"
    if (
        latest is not None
        and classify(latest) == ScanProvenance.REAL
        and record.scanned_at >= latest.scanned_at
        and not replace
    ):
        raise refuse(
            f"{slug!r} has a real scan; an imported verdict is demo-classified and would "
            "supersede it. Pass --replace to import anyway."
        )
    return "new-server" if existing is None else "existing-server"


@app.command()
def census(
    out: Annotated[
        Path, typer.Option("--out", help="Directory for index.html and its data/ files.")
    ] = Path("tmp/census"),
    max_pages: Annotated[
        int, typer.Option("--max-pages", min=1, max=5000, help="Stop after this many API pages.")
    ] = 1000,
) -> None:
    """Write the MCP Census: a local one-page report on the official MCP Registry.

    Reads only the registry's public REST API; no server is contacted. Every figure
    links to a CSV, plus per-server rows and a JSON summary. Nothing is published.
    """
    from mcp_trust.census import CensusError, registry_fetcher, run_census  # noqa: PLC0415

    cards = Path(__file__).resolve().parents[1] / "catalog" / "trust_cards"
    try:
        summary = run_census(out, registry_fetcher(), cards, max_pages=max_pages)
    except CensusError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1) from None
    typer.echo(
        f"Census of {summary['entries']} registry entries over {summary['pages']} pages"
        + (" (page cap reached; counts are a lower bound)" if summary["truncated"] else "")
        + f" written to {out / 'index.html'}"
    )


@app.command()
def check(
    slug: Annotated[str, typer.Argument(help="Server slug to check.")],
    db: Annotated[
        str,
        typer.Option("--db", envvar=_DB_ENV, help=_DB_HELP),
    ] = _DB_DEFAULT,
    made_up: Annotated[bool, typer.Option("--made-up", help=_MADE_UP_HELP)] = False,
) -> None:
    """Print the latest stored trust grade for a server (no new scan)."""
    _, _, scan_repo = _open_db(db)

    record = scan_repo.latest(slug)
    if record is None:
        typer.echo(f"No scan on record for {slug!r}. Run 'mcp-trust scan <slug>' to generate one.")
        # Non-zero so CI gates can distinguish "no record" from "found, graded".
        raise typer.Exit(code=1)
    if is_made_up(record) and not made_up:
        _refuse(
            f"No grade shown: the latest scan of {slug!r} on record is made up, so run a "
            "real scan (--engine mcpaudit) or add --made-up to see it."
        )

    _print_scan(record)


@app.command()
def history(
    slug: Annotated[str, typer.Argument(help="Server slug to show scan history for.")],
    db: Annotated[
        str,
        typer.Option("--db", envvar=_DB_ENV, help=_DB_HELP),
    ] = _DB_DEFAULT,
    limit: Annotated[
        int | None,
        typer.Option("--limit", min=1, help="Show at most this many scans (newest first)."),
    ] = None,
    made_up: Annotated[bool, typer.Option("--made-up", help=_MADE_UP_HELP)] = False,
) -> None:
    """Print the stored scan timeline for a server, newest first (no new scan)."""
    _, _, scan_repo = _open_db(db)

    records = scan_repo.history(slug, limit=limit, made_up=made_up)
    hidden = 0 if made_up else scan_repo.count_made_up(slug)
    if not records:
        if hidden:
            _refuse(
                f"No grade shown: every scan of {slug!r} on record is made up; add --made-up "
                "to see them."
            )
        typer.echo(f"No scan on record for {slug!r}. Run 'mcp-trust scan <slug>' to generate one.")
        raise typer.Exit(code=1)

    if any(is_made_up(record) for record in records):
        typer.echo(f"{MADE_UP_NOTICE}: rows marked this way came from the stand-in engine")
    typer.echo(f"Scan history for {slug} ({len(records)} scan(s), newest first):")
    for record in records:
        danger = grading.danger_score(record.risk)
        mark = f"{MADE_UP_NOTICE} | " if is_made_up(record) else ""
        typer.echo(
            f"  {mark}{record.scanned_at.isoformat()}  grade={record.grade}  "
            f"transparency={record.transparency}  danger={danger:.2f}  "
            f"engine={record.engine_name} {record.engine_version}"
        )
    if hidden:
        typer.echo(f"{hidden} made-up scan(s) left out; add --made-up to see them.")


def _why_not_comparable(previous: ScanRecord, current: ScanRecord) -> str | None:
    """Why ``drift`` will not set these two beside each other, or ``None``.

    The command line's own rule; refresh and the snapshot compare as before.
    """
    from mcp_trust.core.provenance import engine_key  # noqa: PLC0415
    from mcp_trust.rubric import is_uncalibrated_engine  # noqa: PLC0415

    if is_made_up(previous) != is_made_up(current):
        return "one scan is made up and the other is not"
    for scan in (current, previous):
        if is_uncalibrated_engine(scan.engine_name, scan.engine_version):
            return (
                f"{scan.engine_name} {scan.engine_version} grades on a scale the rubric "
                "is not calibrated for"
            )
    if engine_key(previous.engine_name) != engine_key(current.engine_name):
        return f"{previous.engine_name} and {current.engine_name} grade on different scales"
    return None


def _database_unreadable() -> NoReturn:
    typer.echo(
        "Error: the registry database could not be read; it may be locked, damaged or "
        "closed to this user.",
        err=True,
    )
    raise typer.Exit(code=1)


@app.command()
def drift(
    slug: Annotated[
        str | None,
        typer.Argument(help="Server slug to compare. Omit to compare every catalog server."),
    ] = None,
    db: Annotated[
        str,
        typer.Option("--db", envvar=_DB_ENV, help=_DB_HELP),
    ] = _DB_DEFAULT,
    json_out: Annotated[
        bool,
        typer.Option("--json", help="Emit the full drift report as JSON (machine-readable)."),
    ] = False,
    made_up: Annotated[bool, typer.Option("--made-up", help=_MADE_UP_HELP)] = False,
) -> None:
    """Compare each server's latest real scan against the real one before it and
    attribute any movement (surface change, engine change, score movement) — no
    new scan. Made-up scans are never compared with real ones; a server that has
    no real scan shows its made-up pair only with --made-up. Two scans on
    different or uncalibrated scales are never compared; the output says why.

    Compares the scans on record: a server whose most recent re-scan failed
    contributes its previously recorded movement (each entry carries both scan
    timestamps, so consumers can see how fresh a comparison is).

    A report, not a gate: exits 0 whether or not movement was found. Exits 1
    only when a named server has no two readable scans that can be compared.
    """
    from mcp_trust.core.drift import (  # noqa: PLC0415
        DriftCause,
        DriftReport,
        diff,
    )

    try:
        _, server_repo, scan_repo = _open_db(db)
        slugs = [slug] if slug is not None else [s.slug for s in server_repo.list()]
    except sqlite3.Error:
        _database_unreadable()
    drifts = []
    skipped_single_scan = 0
    skipped_invalid = 0
    skipped_made_up = 0
    not_compared: dict[str, str] = {}
    for candidate in slugs:
        try:
            # One read. Real scans are chosen before the latest two; stand-ins are
            # compared only where there is no real scan at all.
            records = scan_repo.newest_two(candidate)
        except (ValueError, sqlite3.Error) as exc:
            # SQLite gives a code for a database it cannot read, and none for a
            # stored value Python cannot decode. Only the second is one record.
            if getattr(exc, "sqlite_errorcode", None) is not None:
                _database_unreadable()
            # One corrupt scan row must not poison the corpus-wide report;
            # surface the slug and keep comparing the rest.
            # The error can quote what is stored, which is not to be repeated.
            if slug is not None:
                typer.echo(
                    f"Cannot read scan history for {candidate!r}: a stored record is unreadable.",
                    err=True,
                )
                raise typer.Exit(code=1) from exc
            typer.echo(f"WARN: skipping {candidate!r}: a stored record is unreadable.", err=True)
            skipped_invalid += 1
            continue
        stand_ins = bool(records) and is_made_up(records[0])
        if stand_ins and not made_up and slug is not None:
            _refuse(
                f"No drift shown: every scan of {candidate!r} is made up; add --made-up to "
                "see them compared."
            )
        if len(records) < 2:
            skipped_single_scan += 1
            if slug is not None:
                typer.echo(
                    f"Need at least two scans of {candidate!r} to compare (found {len(records)}).",
                    err=True,
                )
                raise typer.Exit(code=1)
            continue
        why = _why_not_comparable(records[1], records[0])
        if why is not None:
            not_compared[candidate] = why
            if slug is not None:
                typer.echo(f"No drift shown for {candidate!r}: {why}.", err=True)
                raise typer.Exit(code=1)
            continue
        result = diff(records[1], records[0])
        if stand_ins:
            if not made_up:
                skipped_made_up += 1
                continue
        drifts.append(result)

    if skipped_made_up and not drifts and not not_compared:
        _refuse(
            "No drift shown: every comparison on record is between made-up scans; add "
            "--made-up to see them."
        )

    report = DriftReport(
        generated_at=datetime.now(tz=UTC),
        compared=len(drifts),
        skipped_single_scan=skipped_single_scan,
        skipped_invalid=skipped_invalid,
        drifts=drifts,
        skipped_made_up=skipped_made_up,
        not_compared=not_compared,
    )

    if json_out:
        typer.echo(report.model_dump_json(indent=2))
        return

    changed = [d for d in report.drifts if d.cause != DriftCause.NO_CHANGE]
    invalid_note = f", {skipped_invalid} unreadable" if skipped_invalid else ""
    mark = f"{MADE_UP_NOTICE} | " if report.notice else ""
    if report.notice:
        typer.echo(f"{MADE_UP_NOTICE}: rows marked this way compare invented scans")
    typer.echo(
        f"{mark}Compared {report.compared} server(s) "
        f"({skipped_single_scan} skipped with fewer than two scans{invalid_note}): "
        f"{len(changed)} with movement."
    )
    for server, why in not_compared.items():
        typer.echo(f"  {server}  not compared: {why}")
    for d in report.drifts if slug is not None else changed:
        row_mark = f"{MADE_UP_NOTICE} | " if d.notice else ""
        typer.echo(
            f"  {row_mark}{d.server_slug}  [{d.cause}]  "
            f"(latest scan {d.current_scanned_at.date().isoformat()})  {d.summary}"
        )
    if skipped_made_up:
        typer.echo(f"{skipped_made_up} server(s) with made-up scans left out; add --made-up.")


@app.command()
def serve(
    host: Annotated[str, typer.Option("--host", help="Bind host.")] = "127.0.0.1",
    port: Annotated[int, typer.Option("--port", help="Bind port.")] = 8000,
    db: Annotated[
        str,
        typer.Option("--db", envvar=_DB_ENV, help=_DB_HELP),
    ] = _DB_DEFAULT,
) -> None:
    """Start the HTTP API server (uvicorn)."""
    import uvicorn  # noqa: PLC0415

    # Pass DB path via environment so the module-level app picks it up.
    os.environ[_DB_ENV] = str(Path(db).resolve())
    uvicorn.run("mcp_trust.api.app:app", host=host, port=port)


@app.command(name="mcp-serve")
def mcp_serve() -> None:
    """Serve the trust catalog as a read-only MCP server over stdio.

    Reads the baked catalog snapshot (no database needed), so it runs anywhere
    via `uvx mcp-trust mcp-serve`. Distinct from `serve`, which is the HTTP API.
    """
    from mcp_trust.mcp_server import run  # noqa: PLC0415

    run()


@app.command(name="auth-posture")
def auth_posture_command(
    candidate: Annotated[
        str,
        typer.Argument(help="Exact candidate stable ID from the saved Registry manifest."),
    ],
    manifest: Annotated[
        Path,
        typer.Option(
            "--manifest",
            exists=True,
            dir_okay=False,
            readable=True,
            resolve_path=True,
            help="Candidate manifest produced by scripts/plan_registry_corpus.py.",
        ),
    ],
    www_authenticate: Annotated[
        str | None,
        typer.Option(
            "--www-authenticate",
            help="Optional public Bearer challenge copied from the candidate endpoint.",
        ),
    ] = None,
    timeout_seconds: Annotated[
        float,
        typer.Option(
            "--timeout-seconds",
            min=0.1,
            max=10.0,
            help="Per-request metadata timeout (maximum 10 seconds).",
        ),
    ] = 5.0,
    pretty: Annotated[
        bool,
        typer.Option("--pretty", help="Indent the JSON result."),
    ] = False,
) -> None:
    """Probe credential-free OAuth discovery metadata for one remote candidate.

    This preflight performs bounded HTTPS GETs only. It never sends credentials,
    follows redirects, contacts the MCP endpoint itself, changes a trust grade,
    or authorizes a scan. Exit 0 means metadata is ready for policy review; exit
    1 means the posture remains unknown; exit 2 means the local binding is invalid.
    """
    from mcp_trust.auth_posture import (  # noqa: PLC0415
        AuthPostureInputError,
        load_registry_binding,
        probe_authorization_posture,
    )

    try:
        binding = load_registry_binding(manifest, candidate)
        result = probe_authorization_posture(
            binding,
            www_authenticate=www_authenticate,
            timeout_seconds=timeout_seconds,
        )
    except AuthPostureInputError as exc:
        typer.echo(f"auth-posture: {exc}", err=True)
        raise typer.Exit(code=2) from exc

    typer.echo(json.dumps(result, indent=2 if pretty else None, sort_keys=True))
    if result["state"] != "metadata-ready":
        raise typer.Exit(code=1)


@app.command(name="verify-snapshot")
def verify_snapshot_command(
    snapshot: Annotated[
        Path,
        typer.Argument(help="Exact catalog snapshot JSON to verify."),
    ],
    statement: Annotated[
        Path,
        typer.Option("--statement", help="Detached signed snapshot statement."),
    ],
    trust_root: Annotated[
        Path,
        typer.Option("--trust-root", help="Consumer-pinned snapshot trust root."),
    ],
    trust_root_sha256: Annotated[
        str,
        typer.Option(
            "--trust-root-sha256",
            help="Out-of-band SHA-256 pin for the exact trust-root bytes.",
        ),
    ],
    checkpoint: Annotated[
        Path | None,
        typer.Option(
            "--checkpoint",
            help="Previously persisted checkpoint used to reject rollback and forks.",
        ),
    ] = None,
) -> None:
    """Verify publisher identity, bounded freshness, and monotonic snapshot state.

    This command is offline and read-only. On success, persist the returned
    ``next_checkpoint`` before treating a newer publication as current.
    """
    from mcp_trust.catalog.snapshot_trust import verify_snapshot_paths  # noqa: PLC0415

    result = verify_snapshot_paths(
        snapshot,
        statement,
        trust_root,
        expected_root_sha256=trust_root_sha256,
        checkpoint_path=checkpoint,
    )
    typer.echo(json.dumps(result, indent=2, sort_keys=True))
    if result["status"] != "VERIFIED":
        raise typer.Exit(code=1)


@app.command(name="verify-root-update")
def verify_root_update_command(
    current_root: Annotated[
        Path,
        typer.Argument(help="Currently pinned snapshot trust root."),
    ],
    update: Annotated[
        Path,
        typer.Option("--update", help="Recovery-signed root update envelope."),
    ],
    checkpoint: Annotated[
        Path,
        typer.Option("--checkpoint", help="Last accepted snapshot checkpoint."),
    ],
    current_root_sha256: Annotated[
        str,
        typer.Option(
            "--current-root-sha256",
            help="Out-of-band SHA-256 pin for the current trust-root bytes.",
        ),
    ],
) -> None:
    """Verify a recovery-threshold key rotation without changing local state."""
    from mcp_trust.catalog.snapshot_trust import (  # noqa: PLC0415
        verify_root_update_paths,
    )

    result = verify_root_update_paths(
        current_root,
        update,
        checkpoint,
        expected_root_sha256=current_root_sha256,
    )
    typer.echo(json.dumps(result, indent=2, sort_keys=True))
    if result["status"] != "VERIFIED":
        raise typer.Exit(code=1)


@app.command(name="build-site")
def build_site(
    out: Annotated[
        str,
        typer.Option("--out", help="Output directory for the generated static site."),
    ] = _SITE_OUT_DEFAULT,
    base_url: Annotated[
        str,
        typer.Option(
            "--base-url",
            envvar=_SITE_BASE_URL_ENV,
            help="Absolute deployment URL used for badge-embed snippets.",
        ),
    ] = _PLACEHOLDER_BASE_URL,
    db: Annotated[
        str,
        typer.Option("--db", envvar=_DB_ENV, help=_DB_HELP),
    ] = _DB_DEFAULT,
) -> None:
    """Generate the static catalog site from the registry database.

    Read-only with respect to scanned servers: reads the database and writes
    HTML/JSON files. Grades from the stub engine are labelled as demo data.
    """
    from mcp_trust.site.generator import generate_site  # noqa: PLC0415

    conn, _, _ = _open_db(db)
    build = generate_site(conn, out, base_url=base_url)

    typer.echo(
        f"Built static site for {build.server_count} server(s) "
        f"({build.scanned_count} scanned) → {build.out_dir} "
        f"[{len(build.pages)} files]."
    )
    if base_url == _PLACEHOLDER_BASE_URL:
        typer.echo(
            "Note: using the placeholder --base-url; badge embeds resolve only "
            f"once deployed at the real host (set {_SITE_BASE_URL_ENV} or --base-url).",
        )


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _print_made_up(record: ScanRecord) -> None:
    """Plain lines, each one saying so, so that no line can be quoted without it."""

    def row(text: str) -> None:
        typer.echo(f"{MADE_UP_NOTICE} | {text}")

    typer.echo(f"{MADE_UP_NOTICE}: no server was scanned")
    row(
        f"Server: {record.server_slug}  Grade: {record.grade}  "
        f"Transparency: {record.transparency}  Composite: {record.risk.composite:.1f}/10"
    )
    for finding in record.findings[:5]:
        row(f"finding [{finding.severity}] {finding.rule_id}: {finding.title}")
    if not record.findings:
        row("No findings.")


def _print_scan(record: ScanRecord) -> None:
    """Pretty-print a scan result, using rich if available."""
    if is_made_up(record):
        _print_made_up(record)
        return
    grade_str = str(record.grade)
    composite = record.risk.composite

    try:
        from rich.console import Console  # noqa: PLC0415
        from rich.table import Table  # noqa: PLC0415

        console = Console()
        console.print(
            f"[bold]Server:[/bold] {record.server_slug}  "
            f"[bold]Grade:[/bold] {grade_str}  "
            f"[bold]Transparency:[/bold] {record.transparency}  "
            f"[bold]Composite:[/bold] {composite:.1f}/10"
        )

        if record.findings:
            table = Table(title="Top Findings", show_lines=True)
            table.add_column("Severity", style="bold")
            table.add_column("Rule")
            table.add_column("Title")
            for finding in record.findings[:5]:
                table.add_row(str(finding.severity), finding.rule_id, finding.title)
            console.print(table)
        else:
            console.print("[green]No findings.[/green]")

    except ImportError:
        # Plain fallback when rich is not installed.
        typer.echo(f"Server: {record.server_slug}")
        typer.echo(
            f"Grade:  {grade_str}  transparency: {record.transparency}  "
            f"(composite {composite:.1f}/10)"
        )
        if record.findings:
            typer.echo("Top findings:")
            for finding in record.findings[:5]:
                typer.echo(f"  [{finding.severity}] {finding.rule_id}: {finding.title}")
        else:
            typer.echo("No findings.")
