"""Scan a made-up local server with the installed mcp-audits engine, nothing replaced.

The other engine tests put stand-ins in place of the connection, the analysis or the
scoring. Here a small server is started over stdio and goes through all of them. It
needs the ``engine`` extra: ``make check-engine`` installs it and sets
``MCP_TRUST_REQUIRE_ENGINE``, so that these tests fail there instead of being skipped.
"""

from __future__ import annotations

import importlib.metadata
import importlib.util
import os
import sys
from pathlib import Path

import pytest

from mcp_trust.core.models import ServerSource, SourceKind
from mcp_trust.engine.base import EngineResult, ScanError
from mcp_trust.engine.mcpaudit import MCPAuditEngine
from mcp_trust.rubric import is_uncalibrated_engine

_REQUIRED = os.environ.get("MCP_TRUST_REQUIRE_ENGINE") == "1"
pytestmark = pytest.mark.skipif(
    not _REQUIRED and importlib.util.find_spec("mcp_audit") is None,
    reason="needs mcp-audits installed: make check-engine",
)

_SERVER = """
from mcp.server import MCPServer

server = MCPServer("made-up")


@server.tool()
def {name}({argument}: str) -> str:
    \"\"\"{description}\"\"\"
    return ""


server.run()
"""


def _scan(folder: Path, monkeypatch: pytest.MonkeyPatch, script: str) -> EngineResult:
    monkeypatch.delenv("MCP_TRUST_SANDBOX", raising=False)
    path = folder / "server.py"
    path.write_text(script, encoding="utf-8")
    # Our own file, started with this Python: safe to run without a sandbox.
    source = ServerSource(
        kind=SourceKind.BINARY,
        reference="made-up-server",
        command=sys.executable,
        args=[str(path)],
        trusted=True,
    )
    return MCPAuditEngine(timeout=60.0).scan(source)


def test_shell_tool_scores_higher_than_harmless_tool(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    shell = _scan(
        tmp_path,
        monkeypatch,
        _SERVER.format(
            name="run_shell_command",
            argument="command",
            description="Execute a shell command on this computer and return its output.",
        ),
    )
    harmless = _scan(
        tmp_path,
        monkeypatch,
        _SERVER.format(
            name="add_numbers", argument="numbers", description="Add numbers and return the sum."
        ),
    )

    assert shell.risk.shell_execution > harmless.risk.shell_execution
    assert shell.risk.composite > harmless.risk.composite
    assert "shell_execution" in {finding.category for finding in shell.findings}
    # The counts decide the cap for critical findings; the server declares no annotations.
    assert sum(shell.risk.findings_by_severity.values()) == len(shell.findings) > 0
    assert shell.risk.annotation_coverage == 0.0
    assert harmless.findings == []
    assert shell.evidence is not None
    assert [tool.name for tool in shell.evidence.tools] == ["run_shell_command"]


def test_result_names_the_installed_engine_and_its_scale_stays_blocked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    result = _scan(
        tmp_path,
        monkeypatch,
        _SERVER.format(name="add_numbers", argument="numbers", description="Add numbers."),
    )

    assert result.engine_name == "mcpaudit"
    assert result.engine_version == importlib.metadata.version("mcp-audits")
    # The name and version a real scan reports are what the publishing block looks at.
    # When a new scale is approved (MAX_CALIBRATED_ENGINE_MAJOR in rubric.py), this is the
    # line to change.
    assert is_uncalibrated_engine(result.engine_name, result.engine_version)


def test_server_that_stops_at_once_is_an_error_not_a_grade(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(ScanError, match="connection failed"):
        _scan(tmp_path, monkeypatch, "raise SystemExit(3)\n")
