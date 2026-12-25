"""Freeze the July catalog as a baseline and prove it reproduces.

The published snapshot keeps, for each graded server, the five danger dimension
scores and the list of findings with their severities. Those are the inputs the
registry grading function reads (see ``mcp_trust.core.grading``). This module
recomputes every letter from those inputs through the real grading function and
compares it with the letter that was published.

It also reconciles the several counts that circulate for the catalog, so each
number has one written meaning. All inputs are files in this repository.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from mcp_trust.catalog.runtime_snapshot import parse_catalog_snapshot
from mcp_trust.core.grading import DANGER_DIMENSIONS, danger_score, grade
from mcp_trust.core.models import RiskSummary, Severity

_PKG = Path(__file__).resolve().parents[1]
SNAPSHOT_PATH = _PKG / "catalog_snapshot.json"
SEED_PATH = _PKG / "catalog" / "seed_servers.json"
REFRESH_POLICY_PATH = _PKG / "catalog" / "refresh_policy.json"
DISPOSITION_POLICY_PATH = _PKG / "catalog" / "refresh_disposition_policy.json"
MASKED_PATH = Path(__file__).resolve().parents[3] / "masked-grades.json"
BASELINE_PATH = Path(__file__).resolve().parents[3] / "docs" / "regrade" / "baseline-2026-07.json"

BASELINE_SCHEMA = "McpTrustRegradeBaselineV1"
FROZEN_SCAN_DATE = "2026-07-04"
# The frozen file is pinned by hash here, in code. A forged file cannot also forge this line
# without showing up in a reviewed change. Changing the frozen file on purpose means
# changing this constant in the same commit.
FROZEN_SHA256 = "6a476cbe926e2a2f934dba7bfadcd4c1116739609fcff17480cc89188011e6de"


class BaselineError(ValueError):
    """The baseline inputs are missing, malformed or inconsistent."""


@dataclass(frozen=True)
class Recomputed:
    slug: str
    published_grade: str
    recomputed_grade: str
    published_danger: float
    recomputed_danger: float
    critical_findings: int

    @property
    def letter_matches(self) -> bool:
        return self.published_grade == self.recomputed_grade

    @property
    def score_matches(self) -> bool:
        # The snapshot stores the score rounded to two decimals.
        return round(self.recomputed_danger, 2) == self.published_danger


def load_snapshot(path: Path = SNAPSHOT_PATH) -> dict[str, Any]:
    """Load and validate the published snapshot (same checks the MCP server applies)."""
    return parse_catalog_snapshot(path.read_text(encoding="utf-8"))


def severity_counts(findings: list[dict[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for finding in findings:
        severity = finding["severity"]
        counts[severity] = counts.get(severity, 0) + 1
    return counts


def risk_from_server(server: dict[str, Any]) -> RiskSummary:
    """Build the registry risk summary from one snapshot record's raw findings."""
    counts = severity_counts(server["findings"])
    return RiskSummary(
        composite=0,
        findings_by_severity={Severity(name): n for name, n in counts.items()},
        annotation_coverage=server["annotation_coverage"],
        **{dim: server["dimensions"][dim] for dim in DANGER_DIMENSIONS},
    )


def recompute(snapshot: dict[str, Any]) -> list[Recomputed]:
    rows: list[Recomputed] = []
    for server in snapshot["servers"]:
        risk = risk_from_server(server)
        rows.append(
            Recomputed(
                slug=server["slug"],
                published_grade=server["grade"],
                recomputed_grade=str(grade(risk)),
                published_danger=server["danger_score"],
                recomputed_danger=danger_score(risk),
                critical_findings=risk.count(Severity.CRITICAL),
            )
        )
    return rows


def _load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def reconcile_counts() -> dict[str, Any]:
    """Name every count and show how the numbers relate. Counts only, no entry names."""
    seed = {entry["slug"] for entry in _load_json(SEED_PATH)}
    published = {s["slug"] for s in load_snapshot()["servers"]}
    refresh = _load_json(REFRESH_POLICY_PATH)
    scannable = set(refresh["scannable"])
    blocked = set(refresh["blocked"])
    operator_masked = set(_load_json(MASKED_PATH))
    disposition_masked = {e["slug"] for e in _load_json(DISPOSITION_POLICY_PATH)["entries"]}
    withheld = operator_masked | disposition_masked
    counts = {
        "seed_entries": len(seed),
        "policy_denominator": refresh["catalog_denominator"],
        "published_in_snapshot": len(published),
        "policy_eligible_scannable": len(scannable),
        "policy_excluded_blocked": len(blocked),
        "operator_masked_file": len(operator_masked),
        "disposition_masked_entries": len(disposition_masked),
        "withheld_union": len(withheld),
        "published_and_scannable": len(published & scannable),
        "published_and_blocked": len(published & blocked),
        "scannable_but_withheld": len(scannable & withheld),
    }
    problems = []
    if counts["seed_entries"] != counts["policy_denominator"]:
        problems.append("seed size differs from the policy denominator")
    if scannable | blocked != seed or scannable & blocked:
        problems.append("scannable and blocked do not split the seed exactly")
    if published & withheld:
        problems.append("a withheld entry appears in the published snapshot")
    if published | withheld != seed or published & withheld:
        problems.append("published and withheld do not split the seed exactly")
    if not published <= seed:
        problems.append("the snapshot holds an entry that is not in the seed")
    if problems:
        raise BaselineError("; ".join(problems))
    return counts


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build_baseline() -> dict[str, Any]:
    """The frozen baseline: raw inputs and published results for the 23 entries."""
    snapshot = load_snapshot()
    rows = recompute(snapshot)
    bad = [r.slug for r in rows if not (r.letter_matches and r.score_matches)]
    if bad:
        raise BaselineError(f"{len(bad)} entries do not reproduce: {sorted(bad)}")
    servers = []
    for server, row in zip(snapshot["servers"], rows, strict=True):
        servers.append(
            {
                "slug": server["slug"],
                "name": server["name"],
                "grade": server["grade"],
                "danger_score": server["danger_score"],
                "dimensions": {d: server["dimensions"][d] for d in DANGER_DIMENSIONS},
                "findings_by_severity": dict(sorted(severity_counts(server["findings"]).items())),
                "critical_findings": row.critical_findings,
                "tool_count": server["evidence"]["tool_count"],
                "annotation_coverage": server["annotation_coverage"],
                "transparency": server["transparency"],
                "engine": server["engine"],
                "engine_version": server["engine_version"],
                "scanned_at": server["scanned_at"],
            }
        )
    return {
        "schema": BASELINE_SCHEMA,
        "scan_date": snapshot["generated_from_scan_at"][:10],
        "snapshot_sha256": _sha256(SNAPSHOT_PATH),
        "engine_versions": sorted({s["engine_version"] for s in snapshot["servers"]}),
        "grading": "mcp_trust.core.grading as of the freeze",
        "counts": reconcile_counts(),
        "servers": servers,
    }


def render(baseline: dict[str, Any]) -> str:
    return json.dumps(baseline, indent=2, sort_keys=True) + "\n"


def frozen_stands_alone(data: dict[str, Any]) -> list[str]:
    """Recompute every letter in a frozen file from its own raw inputs; list the misses."""
    bad = []
    for server in data["servers"]:
        risk = RiskSummary(
            composite=0,
            annotation_coverage=server["annotation_coverage"],
            findings_by_severity={
                Severity(k): v for k, v in server["findings_by_severity"].items()
            },
            **{d: server["dimensions"][d] for d in DANGER_DIMENSIONS},
        )
        if (
            str(grade(risk)) != server["grade"]
            or round(danger_score(risk), 2) != server["danger_score"]
        ):
            bad.append(server["slug"])
    return bad


def main(argv: list[str] | None = None) -> int:
    """Command line for a source checkout (reads files that ship in the repository only)."""
    import argparse

    parser = argparse.ArgumentParser(description="Write or check the frozen July baseline.")
    parser.add_argument("action", choices=["write", "check"])
    args = parser.parse_args(argv)
    if args.action == "write":
        # The baseline is written once. It is the record of July and is never refreshed.
        if BASELINE_PATH.exists():
            print("refusing to write: the frozen baseline already exists")
            return 1
        baseline = build_baseline()
        if baseline["scan_date"] != FROZEN_SCAN_DATE:
            print(f"refusing to write: the snapshot is not the {FROZEN_SCAN_DATE} scan")
            return 1
        BASELINE_PATH.write_text(render(baseline), encoding="utf-8")
        print(f"wrote {BASELINE_PATH.name}")
        return 0
    if _sha256(BASELINE_PATH) != FROZEN_SHA256:
        print("frozen baseline does not match its pinned hash")
        return 1
    frozen = json.loads(BASELINE_PATH.read_text(encoding="utf-8"))
    missed = frozen_stands_alone(frozen)
    if missed:
        print(f"frozen baseline does not reproduce: {len(missed)} entries")
        return 1
    if _sha256(SNAPSHOT_PATH) != frozen["snapshot_sha256"]:
        print("the published snapshot has moved on; the frozen file stands alone and reproduces")
        return 0
    if BASELINE_PATH.read_text(encoding="utf-8") != render(build_baseline()):
        print("frozen file differs from the July snapshot it names")
        return 1
    print("baseline matches")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
