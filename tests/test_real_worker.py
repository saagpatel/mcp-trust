"""Run the saved-list worker with the installed mcp-audits, nothing replaced."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from mcp_trust.core.grading import DANGER_DIMENSIONS
from mcp_trust.core.models import ServerSource, SourceKind
from mcp_trust.engine.mcpaudit import MCPAuditEngine
from mcp_trust.engine.sandbox import NoSandbox
from mcp_trust.regrade import harness
from mcp_trust.regrade.runner import WORKER

FIX = Path(__file__).parent / "fixtures" / "regrade"

pytestmark = pytest.mark.skipif(
    os.environ.get("MCP_TRUST_REQUIRE_ENGINE") != "1"
    and importlib.util.find_spec("mcp_audit") is None,
    reason="needs mcp-audits installed: make check-engine",
)


@pytest.mark.parametrize(
    ("properties", "reason"),
    [
        ({"a": {"type": "string"}}, None),
        ({f"f{i}": {} for i in range(5000)}, "property_budget_exceeded"),
        ({f"f{i}": {"description": "A number."} for i in range(300)}, "field count"),
    ],
)
def test_regrade_worker_says_what_the_scanner_did_not_read(
    tmp_path: Path, properties: dict[str, object], reason: str | None
) -> None:
    raw = tmp_path / "tools.json"
    schema = {"type": "object", "properties": properties}
    raw.write_text(
        json.dumps({"tools": [{"name": "x", "inputSchema": schema}], "unread_names": [[]]}),
        encoding="utf-8",
    )

    done = subprocess.run(
        [sys.executable, str(WORKER), str(raw)], capture_output=True, text=True, check=True
    )

    reasons = json.loads(done.stdout)["incomplete_reasons"]
    assert reasons == [] if reason is None else any(reason in item for item in reasons)


def _worker(path: Path) -> dict[str, object]:
    done = subprocess.run(
        [sys.executable, str(WORKER), str(path)], capture_output=True, text=True, check=True
    )
    return json.loads(done.stdout)


def _compare(path: Path) -> dict[str, object]:
    return harness.side_by_side(path, {"x": (_worker, None)})["runs"]["x"]


def test_saved_list_scores_like_a_scan_by_the_engine(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from mcp_audit.connector import ServerConnector
    from mcp_audit.models import ServerAudit, ToolInfo

    schemas = {
        "ordinary": {"properties": {"path": {"type": "string"}}},
        "elsewhere": {"patternProperties": {"^shell_command_execute$": {}, "^delete_file$": {}}},
    }

    async def connect(self: ServerConnector, config: object) -> ServerAudit:
        tools = [ToolInfo(name=n, description="", input_schema=s) for n, s in schemas.items()]
        return ServerAudit(server=config, connection_status="connected", tools=tools)

    monkeypatch.setattr(ServerConnector, "connect", connect)
    source = ServerSource(kind=SourceKind.BINARY, reference="made-up", command="x", trusted=True)
    risk = MCPAuditEngine(sandbox=NoSandbox()).scan(source).risk
    raw = json.loads((FIX / "raw-made-up-clock.json").read_text(encoding="utf-8"))
    raw["tools"] = [{"name": n, "description": "", "inputSchema": s} for n, s in schemas.items()]
    saved = tmp_path / "saved.json"
    saved.write_text(json.dumps(raw), encoding="utf-8")

    run = _compare(saved)

    assert risk.shell_execution > 0 and risk.destructive > 0
    assert run["dimensions"] == {name: getattr(risk, name) for name in DANGER_DIMENSIONS}
    assert run["findings_by_severity"] == {
        str(severity): count for severity, count in risk.findings_by_severity.items()
    }


def test_recorded_runs_of_scanner_three_come_out_the_same_again() -> None:
    graded = 0
    for path in sorted(FIX.glob("raw-*.json")):
        recorded = json.loads((FIX / "recorded" / path.name[4:]).read_text(encoding="utf-8"))
        old, new = recorded["runs"]["v3_0"], _compare(path)
        for key in ("status", "grade", "danger_score", "dimensions", "findings"):
            assert old.get(key) == new.get(key), (path.name, key)
        graded += new["status"] == "graded"
    assert graded == 6
