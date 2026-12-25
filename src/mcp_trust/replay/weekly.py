"""The weekly job: save a dated copy, rebuild the history, say what changed most.

A truncated or failed read is marked and stops here: it is never rebuilt into a
history, never compared with the checks, and never diffed against another copy.
"""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from mcp_trust.replay.collector import RUN_NAME, CollectError, collect, describe
from mcp_trust.replay.compare import Check, Result, compare
from mcp_trust.replay.history import (
    HistoryError,
    build_lives,
    check_meta,
    parse_time,
    publisher_of,
    read_started,
)
from mcp_trust.replay.history_files import write_history
from mcp_trust.replay.snapshot import SCHEMA, Run, read_run


@dataclass(frozen=True)
class Changes:
    old_started: str
    new_started: str
    listed_old: int
    listed_new: int
    arrived: int
    left: int
    new_versions: int
    newly_deleted_versions: int
    gainers: list[tuple[str, int]]
    losers: list[tuple[str, int]]


def _listed(run: Run) -> set[str]:
    as_of = read_started(run.meta)
    if as_of is None:
        raise HistoryError("the read has no valid start time")
    return {x.name for x in build_lives(run.rows, as_of).lives if x.departure is None}


def diff_runs(old: Run, new: Run) -> Changes:
    """What changed between two complete reads. Both must be complete and in time order."""
    for run in (old, new):
        check_meta(run.meta)
    old_at, new_at = parse_time(old.meta.get("started_at")), parse_time(new.meta.get("started_at"))
    if old_at is None or new_at is None or not old_at < new_at:
        raise HistoryError("the older copy must have started before the newer one")
    before, after = _listed(old), _listed(new)
    seen_old = {(r.get("name"), r.get("version")): r.get("status") for r in old.rows}
    new_versions = newly_deleted = 0
    unique = {(r.get("name"), r.get("version")): r for r in new.rows}
    for key, r in unique.items():
        if key not in seen_old:
            new_versions += 1
        elif seen_old[key] != "deleted" and r.get("status") == "deleted":
            newly_deleted += 1
    net: Counter[str] = Counter()
    for name in after - before:
        net[publisher_of(name)] += 1
    for name in before - after:
        net[publisher_of(name)] -= 1
    ranked = sorted(net.items(), key=lambda kv: (-kv[1], kv[0]))
    return Changes(
        str(old.meta["started_at"]),
        str(new.meta["started_at"]),
        len(before),
        len(after),
        len(after - before),
        len(before - after),
        new_versions,
        newly_deleted,
        [kv for kv in ranked if kv[1] > 0][:5],
        [kv for kv in reversed(ranked) if kv[1] < 0][:5],
    )


def render_changes(c: Changes) -> str:
    def lines(pairs: list[tuple[str, int]]) -> str:
        return "\n".join(f"- {name}: {n:+,}" for name, n in pairs) or "- none"

    delta = c.listed_new - c.listed_old
    return (
        f"# What changed\n\nFrom the read of {c.old_started} to the read of {c.new_started}.\n\n"
        f"- Servers listed: {c.listed_old:,} then, {c.listed_new:,} now ({delta:+,}).\n"
        f"- Names that arrived: {c.arrived:,}. Names that left: {c.left:,}.\n"
        f"- New versions: {c.new_versions:,}. "
        f"Versions newly marked deleted: {c.newly_deleted_versions:,}.\n"
        f"- A rename shows as one name leaving and one arriving.\n\n"
        f"## Publishers that gained the most\n\n{lines(c.gainers)}\n\n"
        f"## Publishers that lost the most\n\n{lines(c.losers)}\n"
    )


def previous_complete(out_dir: Path, before: str) -> Path | None:
    """The newest finished run folder (exact run-name pattern, current format) before ``before``."""
    found: list[Path] = []
    for folder in sorted(out_dir.glob("registry-*")):
        try:
            if (
                not RUN_NAME.fullmatch(folder.name)
                or folder.name >= before
                or folder.is_symlink()
                or not folder.is_dir()
            ):
                continue
            meta = json.loads((folder / "meta.json").read_text(encoding="utf-8"))
            ready = (folder / "rows.jsonl.gz").exists()
        except (OSError, ValueError):
            continue
        if (
            isinstance(meta, dict)
            and meta.get("complete") is True
            and meta.get("schema") == SCHEMA
            and meta.get("stop_reason") == "end"
            and ready
        ):
            found.append(folder)
    return found[-1] if found else None


def comparison_payload(results: list[Result]) -> list[dict[str, Any]]:
    return [
        {
            "label": r.check.label,
            "ours": r.ours,
            "expected": r.check.expected,
            "difference": r.difference,
            "within": r.within,
            "source": r.check.source,
            "our_unit": r.our_unit,
            "their_wording": r.check.their_wording,
            "their_unit": r.check.their_unit,
            "notes": r.notes or {},
        }
        for r in results
    ]


def compare_each(run: Run, checks: list[Check]) -> list[Result]:
    """Every check that falls inside the read; one that does not is left out, not fatal."""
    results: list[Result] = []
    for check in checks:
        try:
            results.extend(compare(run.rows, run.meta, [check]))
        except HistoryError:
            continue
    return results


def publish_outputs(
    run: Run, out_dir: Path, checks: list[Check], *, with_rows: bool = True
) -> dict[str, Any]:
    """History, row files and the check results for one complete read, written in one step."""
    results = compare_each(run, checks)
    return write_history(
        run.rows,
        run.meta,
        out_dir,
        with_rows=with_rows,
        comparison=comparison_payload(results) if results else None,
    )


def run_weekly(data_dir: Path, checks: list[Check], **collect_args: Any) -> int:
    """Exit 0 for a complete read with outputs written, 3 for an incomplete one."""
    outcome = collect(data_dir, **collect_args)
    print(describe(outcome, data_dir))
    if not outcome.complete:
        print("nothing was compared")
        return 3
    new = read_run(outcome.run_dir)
    target = outcome.run_dir / "history"
    target.mkdir(exist_ok=False)
    publish_outputs(new, target, checks)
    print(f"history written to {target}")
    prior = previous_complete(data_dir, outcome.run_dir.name)
    if prior is None:
        print("first complete copy; nothing to compare with")
        return 0
    try:
        changes = diff_runs(read_run(prior), new)
    except (CollectError, HistoryError) as exc:
        print(f"copy kept, not compared with {prior.name}: {exc}")
        return 0
    stem = outcome.run_dir.name
    (data_dir / f"changes-{stem}.md").write_text(render_changes(changes), encoding="utf-8")
    print(f"wrote changes-{stem}.md")
    return 0
