"""The cause table: old letter, new letter, old and new danger score, one sentence of cause.

Rules the generator enforces:

* A changed letter, or a changed score, needs a cause that was measured from the inputs
  (scanner version, tool list hash, findings). With none, it raises ``CauseError``.
* An entry with no new graded result shows "not tested" and a reason. The old letter is
  never carried over as the new one.
* The earlier-scan side may lack a saved tool list (the July scan). Then the sentence says
  the scanner and tool changes cannot be told apart, unless a bridge result is given:
  the old scanner run on the new tool list, which separates the two.
"""

from __future__ import annotations

import json
import math
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from mcp_trust.core.grading import DANGER_DIMENSIONS, danger_score, grade
from mcp_trust.core.models import RiskSummary, Severity
from mcp_trust.regrade import baseline as bl
from mcp_trust.regrade import withheld
from mcp_trust.regrade.harness import NOT_TESTED, RECEIPT_SCHEMA

# July scores are stored with two decimals, harness scores with four.
_EPS = 0.0051
_LETTERS = frozenset({"A", "B", "C", "D", "F"})
_DIM_NAMES = {
    "file_access": "file access",
    "network_access": "network access",
    "shell_execution": "shell execution",
    "destructive": "destructive",
    "exfiltration": "exfiltration",
}


class CauseError(ValueError):
    """A change in letter or score has no measured cause."""


NOT_COMPARABLE = "not comparable"


def entry_from_receipt(receipt: Mapping[str, Any], label: str, *, slug: str) -> dict[str, Any]:
    """One scanner's entry, built only from a whole receipt that belongs to ``slug``.

    Refuses a receipt for another server, a made-up list under a real entry's name, a
    recorded list for an entry that may not be rescanned, and a result whose letter or
    score does not follow from its own numbers.
    """
    if receipt.get("schema") != RECEIPT_SCHEMA:
        raise CauseError(f"{slug}: not a side-by-side receipt")
    if receipt.get("server_id") != slug:
        raise CauseError(f"{slug}: the receipt belongs to {receipt.get('server_id')!r}")
    if slug in withheld.withheld_slugs():
        raise CauseError("a withheld entry never appears in the table")
    if slug in bl._load_json(bl.REFRESH_POLICY_PATH)["blocked"]:
        raise CauseError(f"{slug}: the refresh policy blocks this entry, so it has no fresh scan")
    real = slug in withheld.catalog_slugs()
    if receipt.get("source") == "made-up" and real:
        raise CauseError(f"{slug}: a made-up list under a real entry's name")
    if receipt.get("source") == "recorded" and slug not in withheld.rescannable_published():
        raise CauseError(f"{slug}: a recorded list for an entry that may not be rescanned")
    run = receipt.get("runs", {}).get(label)
    if not isinstance(run, Mapping):
        raise CauseError(f"{slug}: the receipt has no run labelled {label!r}")
    entry = {
        **run,
        "slug": slug,
        "source": receipt["source"],
        "input_sha256": receipt.get("input_sha256"),
    }
    if run.get("status") == "graded":
        _recheck_letter(entry)
    return entry


def _recheck_letter(entry: Mapping[str, Any]) -> None:
    """Work the letter and score out again from the numbers; refuse a mismatch."""
    try:
        by_severity = {Severity(k): v for k, v in entry["findings_by_severity"].items()}
        risk = RiskSummary(
            composite=0,
            findings_by_severity=by_severity,
            annotation_coverage=entry["annotation_coverage"],
            **{d: entry["dimensions"][d] for d in DANGER_DIMENSIONS},
        )
        letter, score = str(grade(risk)), round(danger_score(risk), 4)
    except (KeyError, TypeError, ValueError) as exc:
        raise CauseError(f"{entry['slug']}: the result cannot be worked out again") from exc
    if letter != entry.get("grade") or score != entry.get("danger_score"):
        raise CauseError(f"{entry['slug']}: the letter or score does not follow from the numbers")


def entry_from_baseline(server: Mapping[str, Any]) -> dict[str, Any]:
    """An earlier-scan entry from the frozen July file. No findings list, no saved tools."""
    tools = server.get("tool_count")
    if isinstance(tools, bool) or not isinstance(tools, int) or tools < 1:
        raise CauseError(f"{server['slug']}: an entry with no tools was never tested")
    return {
        "slug": server["slug"],
        "status": "graded",
        "scanner_version": server["engine_version"],
        "grade": server["grade"],
        "danger_score": server["danger_score"],
        "dimensions": dict(server["dimensions"]),
        "findings": None,
        "input_sha256": None,
        "calibrated": True,
        "source": "baseline",
    }


def policy_reasons() -> dict[str, str]:
    """Why an entry that the policy excludes cannot be rescanned."""
    policy = bl._load_json(bl.REFRESH_POLICY_PATH)
    out = {}
    for slug in policy["blocked"]:
        why = []
        if slug in policy["unsupported_upstream"]:
            why.append("archived upstream, unsupported")
        if slug in policy["credential_dependent"]:
            why.append("needs credentials")
        if slug in policy["backing_service_dependent"]:
            why.append("needs a backing service")
        out[slug] = ", ".join(why) or "excluded by the refresh policy"
    return out


def _graded(e: Mapping[str, Any] | None) -> bool:
    if e is None or e.get("status") != "graded":
        return False
    score = e.get("danger_score")
    return (
        e.get("grade") in _LETTERS
        and isinstance(score, int | float)
        and not isinstance(score, bool)
        and math.isfinite(score)
    )


def _dim_text(old: Mapping[str, Any], new: Mapping[str, Any]) -> str:
    moves = [
        f"{_DIM_NAMES[d]} {old['dimensions'][d]:.2f} to {new['dimensions'][d]:.2f}"
        for d in _DIM_NAMES
        if abs(old["dimensions"][d] - new["dimensions"][d]) > _EPS
    ]
    return "; ".join(moves)


def _finding_key(f: Mapping[str, Any]) -> tuple[str, str, str]:
    return (f["rule_id"], f["category"], f["tool"])


def _findings_text(old: Mapping[str, Any], new: Mapping[str, Any]) -> str:
    if old.get("findings") is None or new.get("findings") is None:
        return ""
    before = {}
    for f in old["findings"]:
        before.setdefault(_finding_key(f), f)
    after = {_finding_key(f) for f in new["findings"]}
    gone = [f for k, f in before.items() if k not in after]
    added = len({_finding_key(f) for f in new["findings"]} - set(before))
    parts = []
    if gone:
        defaults = sum(any("spec default" in e for e in f.get("evidence", [])) for f in gone)
        text = f"{len(gone)} findings are gone"
        if defaults:
            text += f", {defaults} of them resting on missing labels (spec defaults)"
        parts.append(text)
    if added:
        parts.append(f"{added} findings are new")
    return ", ".join(parts)


def _critical_text(old: Mapping[str, Any], new: Mapping[str, Any]) -> str:
    a, b = old.get("critical_findings"), new.get("critical_findings")
    if a is None or b is None or a == b:
        return ""
    return f"critical findings {a} to {b}"


def _step(old: Mapping[str, Any], new: Mapping[str, Any], what: str) -> str:
    texts = (_findings_text(old, new), _dim_text(old, new), _critical_text(old, new))
    detail = "; ".join(t for t in texts if t)
    return f"{what}" + (f": {detail}" if detail else "")


def _differs(a: Mapping[str, Any], b: Mapping[str, Any]) -> bool:
    return a["grade"] != b["grade"] or abs(a["danger_score"] - b["danger_score"]) > _EPS


def explain(
    old: Mapping[str, Any], new: Mapping[str, Any], bridge: Mapping[str, Any] | None = None
) -> str:
    """One sentence of measured cause for a graded old/new pair. Raises if none exists."""
    if not _differs(old, new):
        return "Same letter and score."
    old_v, new_v = old["scanner_version"], new["scanner_version"]
    engine_changed = old_v != new_v
    same_input = old["input_sha256"] is not None and old["input_sha256"] == new["input_sha256"]
    input_changed = (
        old["input_sha256"] is not None
        and new["input_sha256"] is not None
        and old["input_sha256"] != new["input_sha256"]
    )
    if bridge is not None:
        usable = (
            _graded(bridge)
            and bridge["scanner_version"] == old_v
            and engine_changed
            and new["input_sha256"] is not None
            and bridge["input_sha256"] == new["input_sha256"]
        )
        if not usable:
            raise CauseError(
                f"{new['slug']}: the bridge must be the earlier scanner ({old_v}) graded on the "
                "new tool list, and the scanner must have changed"
            )
        parts = []
        if _differs(old, bridge):
            parts.append(_step(old, bridge, "The July scanner scores today's list differently"))
        if _differs(bridge, new):
            parts.append(
                _step(bridge, new, f"The scanner changed from {old_v} to {new_v} on the same list")
            )
        if parts:
            return ". ".join(parts) + "."
    if engine_changed and same_input:
        return (
            _step(old, new, f"The scanner changed from {old_v} to {new_v} on the same tool list")
            + "."
        )
    if input_changed and not engine_changed:
        return _step(old, new, "The tool list changed") + "."
    if input_changed and engine_changed:
        return (
            _step(old, new, f"The tool list and the scanner ({old_v} to {new_v}) both changed")
            + ". They are not separated without a bridge run."
        )
    if engine_changed:
        return (
            _step(old, new, f"The scanner changed from {old_v} to {new_v}")
            + ". The earlier tool list was not saved, so tool changes cannot be told apart."
        )
    raise CauseError(f"{new['slug']}: result changed with no scanner or input change")


def row(
    old: Mapping[str, Any] | None,
    new: Mapping[str, Any] | None,
    *,
    slug: str,
    reason: str | None = None,
    bridge: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """One table row. ``old`` is the earlier result, ``new`` the fresh one (or None)."""
    if slug in withheld.withheld_slugs():
        raise CauseError("a withheld entry never appears in the table")
    for side in (old, new, bridge):
        if side is not None and side.get("slug") != slug:
            raise CauseError(f"{slug}: a result for {side.get('slug')!r} was put on this row")
    if _graded(new) and not isinstance(new.get("input_sha256"), str):
        raise CauseError(f"{slug}: a fresh result must carry the hash of its saved tool list")
    base: dict[str, Any] = {
        "slug": slug,
        "old_letter": old["grade"] if _graded(old) else NOT_TESTED,
        "old_danger": old["danger_score"] if _graded(old) else None,
        "new_letter": NOT_TESTED,
        "new_danger": None,
        "changed": None,
    }
    if not _graded(new):
        why = (new or {}).get("reason") or reason or "no fresh scan on record"
        return {**base, "cause": f"Not tested: {why}."}
    if new.get("calibrated") is not True or (_graded(old) and old.get("calibrated") is not True):
        scanner = (
            new["scanner_version"] if new.get("calibrated") is not True else old["scanner_version"]
        )
        return {
            **base,
            "new_letter": NOT_COMPARABLE if new.get("calibrated") is not True else new["grade"],
            "old_letter": NOT_COMPARABLE
            if _graded(old) and old.get("calibrated") is not True
            else base["old_letter"],
            "old_danger": None
            if _graded(old) and old.get("calibrated") is not True
            else base["old_danger"],
            "cause": (
                f"Scanner {scanner} grades on a scale the public rubric is not calibrated for, "
                "so its letter is not shown. The numbers are in the receipt."
            ),
        }
    base["new_letter"] = new["grade"]
    base["new_danger"] = new["danger_score"]
    if not _graded(old):
        return {**base, "cause": "No earlier graded result to compare with."}
    assert old is not None
    base["changed"] = old["grade"] != new["grade"]
    base["cause"] = explain(old, new, bridge)
    if (base["changed"] or abs(old["danger_score"] - new["danger_score"]) > _EPS) and base[
        "cause"
    ] == "Same letter and score.":
        raise CauseError(f"{slug}: change without cause")
    return base


def build_table(
    olds: Mapping[str, Mapping[str, Any]],
    news: Mapping[str, Mapping[str, Any]],
    bridges: Mapping[str, Mapping[str, Any]] | None = None,
    reasons: Mapping[str, str] | None = None,
) -> list[dict[str, Any]]:
    """Rows for every earlier entry. A missing new result is shown as not tested."""
    reasons = reasons or {}
    bridges = bridges or {}
    return [
        row(
            old,
            news.get(slug),
            slug=slug,
            reason=reasons.get(slug),
            bridge=bridges.get(slug),
        )
        for slug, old in sorted(olds.items())
    ]


def render_markdown(rows: list[dict[str, Any]]) -> str:
    def cell(text: Any) -> str:
        out = " ".join(str(text).split())
        for ch in ("\\", "|", "[", "]", "!", "`"):
            out = out.replace(ch, "\\" + ch)
        return out.replace("<", "&lt;").replace(">", "&gt;")

    def num(v: float | None) -> str:
        return "-" if v is None else f"{v:.2f}"

    lines = [
        "**Not for publication.** A working comparison for the operator. Letters from a scanner "
        "the public rubric is not calibrated for (3.x) are shown as not comparable.",
        "",
        "| Server | Old | New | Old danger | New danger | Cause |",
        "|---|---|---|---|---|---|",
    ]
    for r in rows:
        lines.append(
            f"| {cell(r['slug'])} | {cell(r['old_letter'])} | {cell(r['new_letter'])} "
            f"| {num(r['old_danger'])} | {num(r['new_danger'])} | {cell(r['cause'])} |"
        )
    return "\n".join(lines) + "\n"


def _receipt_entries(directory: Path, label: str, slugs: list[str]) -> dict[str, dict[str, Any]]:
    out = {}
    for slug in slugs:
        path = directory / f"{slug}.json"
        if path.exists():
            out[slug] = entry_from_receipt(json.loads(path.read_text("utf-8")), label, slug=slug)
    return out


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
            frozen = json.loads(bl.BASELINE_PATH.read_text(encoding="utf-8"))
            olds = {s["slug"]: entry_from_baseline(s) for s in frozen["servers"]}
        else:
            stems = sorted(p.stem for p in args.old_receipts.glob("*.json"))
            olds = _receipt_entries(args.old_receipts, args.old_label, stems)
        slugs = sorted(olds)
        news = _receipt_entries(args.new_receipts, args.new_label, slugs)
        bridges = (
            _receipt_entries(args.bridge_receipts, args.bridge_label, slugs)
            if args.bridge_receipts
            else {}
        )
        table = render_markdown(build_table(olds, news, bridges, policy_reasons()))
    except (CauseError, ValueError, OSError) as exc:
        print(f"FAILED: {type(exc).__name__}: {exc}")
        return 1
    with args.out.open("x", encoding="utf-8") as handle:  # never overwrite
        handle.write(table)
    print(args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
