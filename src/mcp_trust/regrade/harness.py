"""Grade one saved raw tool list with two scanner versions in two isolated environments.

Nothing here starts a server. The input is a saved tool list (names, descriptions,
schemas, annotations). Each scanner version runs ``assets/scan_worker.py`` in its own
throwaway ``uv`` environment that holds only that version of mcp-audits. The result of
each run is mapped to the registry's risk summary and graded by ``core.grading``.

A list that never came from a connected server run, or that holds no tools, is never
graded: it becomes a "not tested" run with a reason. An empty tool list must not
look like a server with no danger.
"""

from __future__ import annotations

import hashlib
import json
import math
import subprocess
import tempfile
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from mcp_trust.core.grading import DANGER_DIMENSIONS, danger_score, grade
from mcp_trust.core.models import RiskSummary, Severity, _validate_slug_value
from mcp_trust.engine.mcpaudit import _severity_for
from mcp_trust.regrade import withheld

RAW_SCHEMA = "McpTrustRawToolListV1"
RECEIPT_SCHEMA = "McpTrustSideBySideReceiptV1"
WORKER = Path(__file__).parent / "assets" / "scan_worker.py"
SOURCES = ("made-up", "recorded")
SCAN_STATUSES = ("connected", "failed", "timeout", "not_run")
_CATEGORIES = frozenset(
    {"file_read", "file_write", "network", "shell_execution", "destructive", "exfiltration"}
)
_CONFIDENCES = frozenset({"declared", "high", "medium", "low", "manual", "llm"})
NOT_TESTED = "not tested"

Runner = Callable[[Path], Mapping[str, Any]]


class RawListError(ValueError):
    """The saved raw tool list is malformed."""


def load_raw(path: Path) -> dict[str, Any]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or raw.get("schema") != RAW_SCHEMA:
        raise RawListError("not a raw tool list")
    server_id = _validate_slug_value(str(raw.get("server_id")))
    if server_id in withheld.withheld_slugs():
        raise RawListError("a withheld entry never gets a new result")
    if raw.get("source") not in SOURCES:
        raise RawListError("source must be made-up or recorded")
    if raw.get("scan_status") not in SCAN_STATUSES:
        raise RawListError("scan_status must be one of " + ", ".join(SCAN_STATUSES))
    tools = raw.get("tools")
    if not isinstance(tools, list) or not all(
        isinstance(t, dict) and isinstance(t.get("name"), str) and t["name"] for t in tools
    ):
        raise RawListError("tools must be a list of objects with names")
    return raw


def input_sha256(raw: Mapping[str, Any]) -> str:
    canonical = json.dumps(raw["tools"], sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def untested_reason(raw: Mapping[str, Any]) -> str | None:
    """Why this list may not be graded, or None when it may."""
    if raw["scan_status"] != "connected":
        return f"the server did not run to the end of tool listing ({raw['scan_status']})"
    if not raw["tools"]:
        return "the server connected but listed no tools"
    return None


def not_tested(reason: str, *, scanner: str | None = None) -> dict[str, Any]:
    return {"status": NOT_TESTED, "reason": reason, "scanner_version": scanner}


def uv_runner(requirement: str, *, timeout: float = 300.0, offline: bool = False) -> Runner:
    """A runner that grades in a fresh isolated environment with ``requirement`` installed.

    ``requirement`` is a pip requirement such as ``mcp-audits==3.0.0`` or a path to a
    local wheel. The command runs outside any project so no project pin applies.
    """

    def run(raw_path: Path) -> Mapping[str, Any]:
        cmd = ["uv", "run", "--no-project", "--isolated", "--with", requirement]
        if offline:
            cmd.append("--offline")
        cmd += ["python", "-I", str(WORKER), str(Path(raw_path).resolve())]
        with tempfile.TemporaryDirectory() as cwd:
            done = subprocess.run(
                cmd, capture_output=True, text=True, timeout=timeout, cwd=cwd, check=False
            )
        if done.returncode != 0:
            raise RuntimeError(f"scanner worker exited {done.returncode}")
        out = json.loads(done.stdout)
        if not isinstance(out, dict):
            raise RuntimeError("scanner worker printed no object")
        return out

    return run


def _finite(value: Any, low: float, high: float) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise ValueError("not a number")
    number = float(value)
    if not math.isfinite(number) or not low <= number <= high:
        raise ValueError("out of range")
    return number


def _finding(f: Mapping[str, Any]) -> dict[str, Any]:
    if f["category"] not in _CATEGORIES or f["confidence"] not in _CONFIDENCES:
        raise ValueError("unknown category or confidence")
    strings = [f["rule_id"], f["tool"], *f.get("evidence", [])]
    if not all(isinstance(x, str) for x in strings):
        raise ValueError("finding fields must be text")
    return {
        "rule_id": f["rule_id"],
        "category": f["category"],
        "confidence": f["confidence"],
        "tool": f["tool"],
        "evidence": list(f.get("evidence", [])),
    }


def grade_worker_output(out: Mapping[str, Any], raw: Mapping[str, Any]) -> dict[str, Any]:
    """Map one worker answer to a graded run. Any malformed field means not tested."""
    version = str(out.get("scanner_version") or "")
    try:
        dims = {d: _finite(out["dimensions"][d], 0.0, 10.0) for d in DANGER_DIMENSIONS}
        coverage = _finite(out["annotation_coverage"], 0.0, 1.0)
        raw_findings = out["findings"]
        if not isinstance(raw_findings, list) or not version:
            raise ValueError("bad findings or version")
        findings = [_finding(f) for f in raw_findings]
    except (KeyError, TypeError, ValueError, OverflowError):
        return not_tested("the scanner answer was malformed", scanner=version or None)
    by_severity: dict[Severity, int] = {}
    for f in findings:
        sev = _severity_for(f["category"], f["confidence"])
        by_severity[sev] = by_severity.get(sev, 0) + 1
    risk = RiskSummary(
        composite=0, findings_by_severity=by_severity, annotation_coverage=coverage, **dims
    )
    return {
        "status": "graded",
        "scanner_version": version,
        "grade": str(grade(risk)),
        "danger_score": round(danger_score(risk), 4),
        "dimensions": dims,
        "critical_findings": risk.count(Severity.CRITICAL),
        "findings_by_severity": {k.value: v for k, v in sorted(by_severity.items())},
        "annotation_coverage": coverage,
        "findings": findings,
    }


def run_one(
    runner: Runner, raw_path: Path, raw: Mapping[str, Any], *, expect_version: str | None
) -> dict[str, Any]:
    reason = untested_reason(raw)
    if reason:
        return not_tested(reason)
    try:
        out = runner(raw_path)
    except subprocess.TimeoutExpired:
        return not_tested("the scanner timed out")
    except (RuntimeError, OSError, ValueError, OverflowError) as exc:
        return not_tested(f"the scanner run failed: {type(exc).__name__}")
    result = grade_worker_output(out, raw)
    if (
        result["status"] == "graded"
        and expect_version is not None
        and result["scanner_version"] != expect_version
    ):
        return not_tested(
            f"the environment ran scanner {result['scanner_version']}, not {expect_version}",
            scanner=result["scanner_version"],
        )
    return result


def side_by_side(
    raw_path: Path, runners: Mapping[str, tuple[Runner, str | None]]
) -> dict[str, Any]:
    """One receipt: the same saved tool list graded by each labelled scanner."""
    raw = load_raw(raw_path)
    return {
        "schema": RECEIPT_SCHEMA,
        "server_id": raw["server_id"],
        "source": raw["source"],
        "tool_count": len(raw["tools"]),
        "input_sha256": input_sha256(raw),
        "analysis_only": "no server was started; the scanner read the saved tool list",
        "runs": {
            label: run_one(runner, raw_path, raw, expect_version=version)
            for label, (runner, version) in runners.items()
        },
    }


def main(argv: list[str] | None = None) -> int:
    """Grade saved raw tool lists with two scanner requirements and write one receipt each."""
    import argparse

    parser = argparse.ArgumentParser(description=main.__doc__)
    parser.add_argument("raw", nargs="+", type=Path, help="saved raw tool list files")
    parser.add_argument("--old", default="mcp-audits==2.7.0")
    parser.add_argument("--new", default="mcp-audits==3.0.0")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--offline", action="store_true", help="use only the local uv cache")
    args = parser.parse_args(argv)
    args.out.mkdir(parents=True, exist_ok=True)
    runners = {
        label: (uv_runner(req, offline=args.offline), req.split("==")[1] if "==" in req else None)
        for label, req in (("old", args.old), ("new", args.new))
    }
    for path in args.raw:
        result = side_by_side(path, runners)
        target = args.out / f"{result['server_id']}.json"
        target.write_text(json.dumps(result, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        print(target)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
