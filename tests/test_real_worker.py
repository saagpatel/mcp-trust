"""Run the saved-list worker with the installed mcp-audits, nothing replaced."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from mcp_trust.regrade.runner import WORKER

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
    raw.write_text(json.dumps({"tools": [{"name": "x", "inputSchema": schema}]}), encoding="utf-8")

    done = subprocess.run(
        [sys.executable, str(WORKER), str(raw)], capture_output=True, text=True, check=True
    )

    reasons = json.loads(done.stdout)["incomplete_reasons"]
    assert reasons == [] if reason is None else any(reason in item for item in reasons)
