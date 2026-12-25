"""The weekly job: save a dated copy, rebuild the history, say what changed most.

A truncated or failed read is marked and stops here: it is never rebuilt into a
history, never compared with the checks, and never diffed against another copy.

The job prints the result of the two-date comparison but never fails on it: exit code 4 belongs
to the ``compare`` command only. There is no overall time limit for a run (each request has
its own); a stuck run holds the folder lock until it is stopped, and the next run says so.
"""

from __future__ import annotations

import json
import os
import re
import shlex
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
from mcp_trust.replay.history_files import process_alive, write_history
from mcp_trust.replay.snapshot import SCHEMA, Run, read_run

# A change note is written under this name first, then renamed.
_UNFINISHED_NOTE = re.compile(rf"changes-{RUN_NAME.pattern}\.md\.tmp-(\d+)")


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


def visible(text: str) -> str:
    """Control and format characters shown as <U+XXXX> so a name cannot reorder or hide text."""
    return re.sub(
        r"[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e"
        r"\u2060-\u206f\ufeff\ufff9-\ufffb]",
        lambda m: f"<U+{ord(m.group()):04X}>",
        text,
    )


def code(text: str) -> str:
    """A name in code marks, using a fence longer than any run of backticks inside it."""
    shown = visible(text)
    runs = re.findall(r"`+", shown)
    fence = "`" * (max((len(r) for r in runs), default=0) + 1)
    pad = " " if shown.startswith("`") or shown.endswith("`") else ""
    return f"{fence}{pad}{shown}{pad}{fence}"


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
    unique = {(r.get("name"), r.get("version")): r for r in new.rows}

    def between(value: object) -> bool:
        moment = parse_time(value)
        return moment is not None and old_at < moment <= new_at

    # Versions are counted by their own times between the two starts, not by comparing the
    # two lists: a status can change on a version that both reads hold.
    new_versions = sum(1 for r in unique.values() if between(r.get("published")))
    newly_deleted = sum(
        1
        for r in unique.values()
        if r.get("status") == "deleted" and between(r.get("status_changed"))
    )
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
        return "\n".join(f"- {code(name)}: {n:+,}" for name, n in pairs) or "- none"

    delta = c.listed_new - c.listed_old
    return (
        f"# What changed\n\nFrom the read of {c.old_started} to the read of {c.new_started}.\n\n"
        f"- Servers listed: {c.listed_old:,} then, {c.listed_new:,} now ({delta:+,}).\n"
        f"- Names that arrived: {c.arrived:,}. Names that left: {c.left:,}.\n"
        f"- Versions published between the two reads: {c.new_versions:,}. "
        f"Versions marked deleted between the two reads: {c.newly_deleted_versions:,}.\n"
        f"- A rename shows as one name leaving and one arriving.\n\n"
        f"## Publishers that gained the most\n\n{lines(c.gainers)}\n\n"
        f"## Publishers that lost the most\n\n{lines(c.losers)}\n"
    )


def previous_copies(out_dir: Path, before: str) -> list[Path]:
    """Finished run folders (run-name pattern, current format) before ``before``, newest first."""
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
    return found[::-1]


def previous_complete(out_dir: Path, before: str) -> Path | None:
    copies = previous_copies(out_dir, before)
    return copies[0] if copies else None


def _write_atomic(path: Path, text: str) -> None:
    """Write through a temporary file in the same folder and rename it into place."""
    tmp = path.with_name(path.name + f".tmp-{os.getpid()}")
    try:
        with tmp.open("w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def leftover_notes(data_dir: Path) -> list[Path]:
    """Unfinished change notes of killed runs. Named for the user, never deleted."""
    found: list[Path] = []
    for path in sorted(data_dir.glob("changes-*.md.tmp-*")):
        match = _UNFINISHED_NOTE.fullmatch(path.name)
        if not match or path.is_symlink() or not path.is_file():
            continue
        if not process_alive(int(match[1])):
            found.append(path)
    return found


def format_result(result: Result) -> str:
    return (
        f"{result.check.label}: ours {result.ours:,}, theirs {result.check.expected:,}, "
        f"difference {result.difference:+.2%} ({'within' if result.within else 'OUTSIDE'} 3%)"
    )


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
    for left in leftover_notes(data_dir):
        print(f"left over from an earlier killed run, can be deleted by hand: {left}")
    if not outcome.complete:
        print("nothing was compared")
        return 3
    new = read_run(outcome.run_dir)
    target = outcome.run_dir / "history"
    target.mkdir(exist_ok=False)
    results = compare_each(new, checks)
    write_history(
        new.rows,
        new.meta,
        target,
        comparison=comparison_payload(results) if results else None,
    )
    print(f"history written to {target}")
    for result in results:
        print(format_result(result))
    if any(not r.within for r in results):
        print(
            "a date is outside the tolerance; exit code 4 belongs to compare only, this job goes on"
        )
    copies = previous_copies(data_dir, outcome.run_dir.name)
    for older in copies:
        if not (older / "history" / "history.json").exists():
            build = ["uv", "run", "--no-sync", "python", "scripts/registry_history.py", "build"]
            build += ["--run", str(older), "--out", str(older / "history")]
            print(f"complete read {older.name} has no history; build one with: {shlex.join(build)}")
    if not copies:
        print("first complete copy; nothing to compare with")
        return 0
    for prior in copies:
        try:
            changes = diff_runs(read_run(prior), new)
        except (CollectError, HistoryError) as exc:
            print(f"copy {prior.name} could not be used ({exc}); trying the one before")
            continue
        stem = outcome.run_dir.name
        _write_atomic(data_dir / f"changes-{stem}.md", render_changes(changes))
        print(f"wrote changes-{stem}.md (compared with {prior.name})")
        return 0
    print("copy kept; no earlier copy could be compared")
    return 0
