"""Command line for the cause table (see docs/REGRADE-HARNESS.md)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from mcp_trust.regrade import baseline as bl
from mcp_trust.regrade.cause import (
    CauseError,
    build_table,
    entry_from_baseline,
    entry_from_receipt,
    policy_reasons,
    render_markdown,
)
from mcp_trust.regrade.harness import not_tested, printable


def _receipt_entries(
    directory: Path, label: str, slugs: list[str], unused: set[str] | None = None
) -> dict[str, dict[str, Any]]:
    """Entries from the receipts of ``slugs``. Names every receipt that was not used."""
    if not directory.is_dir():
        raise OSError(f"{directory} is not a folder")
    out = {}
    for slug in slugs:
        path = directory / f"{slug}.json"
        if path.exists():
            out[slug] = entry_from_receipt(json.loads(path.read_text("utf-8")), label, slug=slug)
    if unused is not None:
        unused |= {p.name for p in directory.glob("*.json") if p.stem not in slugs}
    return out


def _failure_notes(directory: Path, slugs: list[str], news: dict[str, Any]) -> dict[str, str]:
    """Entries whose scan was tried and failed (the runner leaves a note, not a receipt)."""
    out = {}
    for slug in slugs:
        note = directory / f"{slug}.failed"
        if slug not in news and note.is_file():
            reason = printable(note.read_text(encoding="utf-8").strip().split("\n")[0])
            out[slug] = f"its scan failed ({reason or 'no reason recorded'})"
    return out


def _unmatched_notes(directory: Path, slugs: list[str]) -> set[str]:
    """Failure notes that match no row (a made-up list, a misspelled name)."""
    return {
        printable(p.name)
        for p in directory.glob("*.failed")
        if p.name[: -len(".failed")] not in slugs
    }


def main(argv: list[str] | None = None) -> int:
    """Build the cause table (Markdown) from a folder of new receipts.

    The earlier side is the frozen July baseline unless --old-receipts is given. An entry
    with no new receipt is shown as not tested, with the policy reason.
    """
    import argparse

    parser = argparse.ArgumentParser(description=main.__doc__)
    parser.add_argument("--new-receipts", type=Path, required=True)
    parser.add_argument("--new-label", default="new")
    parser.add_argument("--old-receipts", type=Path)
    parser.add_argument("--old-label", default="old")
    parser.add_argument("--bridge-receipts", type=Path, help="earlier scanner on the new lists")
    parser.add_argument("--bridge-label", default="old")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.out.exists():
        print(f"FAILED: {args.out} already exists; the table is never overwritten")
        return 1
    try:
        if args.old_receipts is None:
            if bl._sha256(bl.BASELINE_PATH) != bl.FROZEN_SHA256:
                raise CauseError("the July file does not match its pinned hash")
            frozen = json.loads(bl.BASELINE_PATH.read_text(encoding="utf-8"))
            olds = {s["slug"]: entry_from_baseline(s) for s in frozen["servers"]}
        else:
            stems = sorted(p.stem for p in args.old_receipts.glob("*.json"))
            olds = _receipt_entries(args.old_receipts, args.old_label, stems)
            # An earlier scan that failed keeps its row, with the reason.
            noted = sorted(p.name[: -len(".failed")] for p in args.old_receipts.glob("*.failed"))
            for slug, reason in _failure_notes(args.old_receipts, noted, olds).items():
                olds[slug] = {**not_tested(reason), "slug": slug}
            if not olds:
                raise CauseError("the folder of earlier receipts holds no earlier results")
        slugs = sorted(olds)
        unused: set[str] = set()
        unused |= (
            _unmatched_notes(args.new_receipts, slugs) if args.new_receipts.is_dir() else set()
        )
        news = _receipt_entries(args.new_receipts, args.new_label, slugs, unused)
        bridges = {}
        if args.bridge_receipts:
            bridges = _receipt_entries(args.bridge_receipts, args.bridge_label, slugs, unused)
            # A failure note in the bridge folder means a bridge run failed: do not build the
            # table as if no bridge had been asked for.
            unused |= {printable(p.name) for p in args.bridge_receipts.glob("*.failed")}
        if unused:
            names = ", ".join(sorted(printable(n) for n in unused))
            raise CauseError(
                "receipts or failure notes that match no earlier entry, or mark a failed "
                f"bridge run: {names}"
            )
        reasons = {**_failure_notes(args.new_receipts, slugs, news), **policy_reasons()}
        table = render_markdown(build_table(olds, news, bridges, reasons))
    except (CauseError, ValueError, OSError, KeyError, TypeError, AttributeError) as exc:
        print(f"FAILED: {type(exc).__name__}: {printable(exc, 400)}")
        return 1
    with args.out.open("x", encoding="utf-8") as handle:  # never overwrite
        handle.write(table)
    print(args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
