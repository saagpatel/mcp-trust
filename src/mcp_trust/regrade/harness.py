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
from mcp_trust.engine.schema_names import unread_names
from mcp_trust.regrade import withheld
from mcp_trust.rubric import is_uncalibrated_engine

RAW_SCHEMA = "McpTrustRawToolListV1"
RECEIPT_SCHEMA = "McpTrustSideBySideReceiptV2"
SOURCES = ("made-up", "recorded")
SCAN_STATUSES = ("connected", "failed", "timeout", "not_run")
_LIST_FIELDS = frozenset({"schema", "server_id", "source", "scan_status", "complete", "tools"})
# Fields a connected MCP server may send for a tool. The scanner reads only some of them.
_TOOL_FIELDS = frozenset(
    {
        "name",
        "title",
        "description",
        "inputSchema",
        "outputSchema",
        "annotations",
        "icons",
        "_meta",
        "execution",
    }
)
_ANNOTATION_FIELDS = ("title", "readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint")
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
    if raw["source"] == "made-up" and (
        not server_id.startswith("made-up-") or server_id in withheld.catalog_slugs()
    ):
        raise RawListError("a made-up list must be named made-up-... and never use a real name")
    if raw["source"] == "recorded" and server_id not in withheld.rescannable_published():
        raise RawListError("a recorded list is only accepted for the rescannable published entries")
    if raw.get("scan_status") not in SCAN_STATUSES:
        raise RawListError("scan_status must be one of " + ", ".join(SCAN_STATUSES))
    tools = raw.get("tools")
    if not isinstance(tools, list) or not all(
        isinstance(t, dict) and isinstance(t.get("name"), str) and t["name"] for t in tools
    ):
        raise RawListError("tools must be a list of objects with names")
    for t in tools:
        ann = t.get("annotations")
        if ann is not None and not isinstance(ann, dict):
            raise RawListError("annotations must be an object")
    return raw


def canonical_tools(raw: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Only the fields the scanner reads, in a fixed order of tools.

    Two lists that differ only in tool order, or in fields the scanner never reads
    (icons, metadata), give the same canonical form and so the same hash.
    """
    out = []
    for t in raw["tools"]:
        ann = t.get("annotations")
        out.append(
            {
                "name": t["name"],
                "title": t.get("title"),
                "description": t.get("description"),
                "inputSchema": t.get("inputSchema"),
                "outputSchema": t.get("outputSchema"),
                "annotations": None if ann is None else {k: ann.get(k) for k in _ANNOTATION_FIELDS},
            }
        )
    return sorted(out, key=lambda t: (t["name"], json.dumps(t, sort_keys=True)))


def tools_sha256(tools: list[dict[str, Any]]) -> str:
    canonical = json.dumps(tools, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def input_sha256(raw: Mapping[str, Any]) -> str:
    return tools_sha256(canonical_tools(raw))


def untested_reason(raw: Mapping[str, Any]) -> str | None:
    """Why this list may not be graded, or None when it may."""
    if raw["scan_status"] != "connected":
        return f"the server did not run to the end of tool listing ({raw['scan_status']})"
    if raw.get("complete") is not True:
        return "the tool list is not marked complete (it may be cut off)"
    extra = sorted(set(raw) - _LIST_FIELDS)
    if extra:
        return f"the list has {len(extra)} field(s) the harness does not read, so it may be partial"
    names = [t["name"] for t in raw["tools"]]
    if len(names) != len(set(names)):
        return "two tools share a name, so the list cannot be told apart"
    for t in raw["tools"]:
        odd = sorted(set(t) - _TOOL_FIELDS) + sorted(
            set(t.get("annotations") or {}) - set(_ANNOTATION_FIELDS)
        )
        if odd:
            return f"a tool has {len(odd)} field(s) the scanner does not know"
    if not raw["tools"]:
        return "the server connected but listed no tools"
    return None


def printable(text: object, limit: int = 200) -> str:
    """Only printable characters: no control, line-break or text-direction characters."""
    return "".join(ch for ch in str(text) if ch.isprintable())[:limit]


def not_tested(reason: str, *, scanner: str | None = None) -> dict[str, Any]:
    return {"status": NOT_TESTED, "reason": reason, "scanner_version": scanner}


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
    raw_version = out.get("scanner_version")
    version = printable(raw_version or "", 40)
    try:
        # Check the raw text: if cleaning changes it, it is not the version it looks like.
        if not isinstance(raw_version, str) or version != raw_version:
            raise ValueError("scanner version is not clean text")
        dims = {d: _finite(out["dimensions"][d], 0.0, 10.0) for d in DANGER_DIMENSIONS}
        coverage = _finite(out["annotation_coverage"], 0.0, 1.0)
        raw_findings = out["findings"]
        if not isinstance(raw_findings, list) or not version:
            raise ValueError("bad findings or version")
        findings = [_finding(f) for f in raw_findings]
        python = str(out.get("python") or "")
        deps = out.get("dependencies")
        if not isinstance(deps, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in deps.items()
        ):
            raise ValueError("bad dependency list")
        unread = out["incomplete_reasons"]
        if unread is None and version.startswith("2."):
            unread = []  # scanner 2.x cannot say what it did not read
        if not isinstance(unread, list) or not all(isinstance(r, str) for r in unread):
            raise ValueError("bad list of incomplete reasons")
        if not version.startswith("2."):  # what the engine refuses is refused here, too
            for tool in raw["tools"]:
                unread = [*unread, *unread_names(tool.get("inputSchema"))[1]]
    except (KeyError, TypeError, ValueError, OverflowError):
        return not_tested("the scanner answer was malformed", scanner=version or None)
    if out.get("input_sha256") != input_sha256(raw):
        return not_tested(
            "the scanner read a different tool list than the one sent", scanner=version
        )
    if unread:
        return not_tested(
            f"the scanner did not read every tool to its end ({printable(', '.join(unread))})",
            scanner=version,
        )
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
        "input_sha256": out["input_sha256"],
        # False for a scanner version the public rubric is not calibrated for (3.x).
        "calibrated": not is_uncalibrated_engine("mcpaudit", version),
        "environment": {
            "python": python,
            "dependencies": dict(sorted(deps.items())),
            "requirement": out.get("requirement"),
            "requirement_sha256": out.get("requirement_sha256"),
        },
    }


def run_one(
    runner: Runner, copy_path: Path, raw: Mapping[str, Any], *, expect_version: str | None
) -> dict[str, Any]:
    """Grade with one scanner. ``copy_path`` is the private canonical copy that is sent."""
    reason = untested_reason(raw)
    if reason:
        return not_tested(reason)
    try:
        out = runner(copy_path)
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
    """One receipt: the same saved tool list graded by each labelled scanner.

    The list is read once and written to one private copy of its canonical form that
    every scanner reads. Each scanner returns the hash of what it read.
    """
    raw = load_raw(raw_path)
    tools = canonical_tools(raw)
    with tempfile.TemporaryDirectory(prefix="regrade-") as tmp:
        copy = Path(tmp) / "tools.json"
        # The worker has only mcp-audits, so the names for it are worked out here.
        names = [unread_names(tool["inputSchema"])[0] for tool in tools]
        copy.write_text(json.dumps({"tools": tools, "unread_names": names}), encoding="utf-8")
        copy.chmod(0o400)
        runs = {
            label: run_one(runner, copy, raw, expect_version=version)
            for label, (runner, version) in runners.items()
        }
    return {
        "schema": RECEIPT_SCHEMA,
        "server_id": raw["server_id"],
        "source": raw["source"],
        "tool_count": len(tools),
        "input_sha256": tools_sha256(tools),
        "analysis_only": "no server was started; the scanner read the saved tool list",
        "runs": runs,
    }
