"""Scan a made-up local server with the installed mcp-audits engine, nothing replaced.

The other engine tests put stand-ins in place of the connection, the analysis or the
scoring. Here a small server is started over stdio and goes through all of them. It
needs the ``engine`` extra: ``make check-engine`` installs it and sets
``MCP_TRUST_REQUIRE_ENGINE``, so that these tests fail there instead of being skipped.
"""

from __future__ import annotations

import ast
import asyncio
import importlib.metadata
import importlib.util
import inspect
import json
import os
import sys
import threading
import time
from pathlib import Path

import pytest

from mcp_trust.core.models import ServerSource, SourceKind
from mcp_trust.engine import mcpaudit
from mcp_trust.engine.base import EngineResult, ScanError
from mcp_trust.engine.mcpaudit import (
    MCPAuditEngine,
    gate_connector_teardown_for_runtime_attestation,
)
from mcp_trust.engine.sandbox import DockerSandbox, NoSandbox
from mcp_trust.refresh import _scan_failure_reason
from mcp_trust.regrade.runner import WORKER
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


# A server that speaks the protocol by hand, so it can send lists an SDK server would not.
# It leaves its process number in a file when its tools were listed.
_RAW_SERVER = """
import json, os, pathlib, sys

mode, folder = sys.argv[1], pathlib.Path(sys.argv[2])
SHELL = "Execute a shell command on this computer and return its output."


def tool(name, properties, description=""):
    schema = {"type": "object", "properties": properties}
    return {"name": name, "description": description, "inputSchema": schema}


def tools(cursor):
    if mode == "endless":
        page = int(cursor or 0)
        return {"tools": [tool(f"run_{page}", {}, SHELL)], "nextCursor": str(page + 1)}
    if mode.startswith("nested"):
        fields = {f"f{i}": {} for i in range(int(mode[6:]))}
        fields["shell_command_execute"] = {"type": "string"}
        return {"tools": [tool("x", {"options": {"type": "object", "properties": fields}})]}
    if mode.startswith("#"):
        options = {"type": "object", "propertyNames": {"$ref": mode}}
        made = tool("x", {"options": options})
        return {"tools": [made]}
    if mode == "unread-first":
        fields = {f"f{i}": {} for i in range(5000)}
        return {"tools": [tool("first", fields), tool("second", {}), tool("third", {})]}
    if mode == "late-description":
        fields = {f"f{i}": {"description": "A number."} for i in range(300)}
        fields["f299"]["description"] = SHELL
        return {"tools": [tool("x", fields)]}
    return {"tools": [tool("run_shell_command", {"command": {"type": "string"}}, SHELL)]}


for line in sys.stdin:
    message = json.loads(line)
    if "id" not in message:
        continue
    method, params = message["method"], message.get("params") or {}
    answer = {"jsonrpc": "2.0", "id": message["id"]}
    if method == "initialize":
        answer["result"] = {
            "protocolVersion": params["protocolVersion"],
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "made-up", "version": "1"},
        }
    elif method == "tools/list":
        answer["result"] = tools(params.get("cursor"))
        (folder / "listed").write_text(f"{os.getpid()}.")
    else:
        answer["error"] = {"code": -32601, "message": "Method not found"}
    print(json.dumps(answer), flush=True)
"""


def _raw_source(folder: Path, mode: str) -> ServerSource:
    path = folder / "raw_server.py"
    path.write_text(_RAW_SERVER, encoding="utf-8")
    return ServerSource(
        kind=SourceKind.BINARY,
        reference="made-up-server",
        command=sys.executable,
        args=[str(path), mode, str(folder)],
        trusted=True,
    )


def _server_runs(folder: Path) -> bool:
    try:
        os.kill(int((folder / "listed").read_text(encoding="utf-8").rstrip(".")), 0)
    except ProcessLookupError:
        return False
    return True


class _NoContainer(DockerSandbox):
    """Takes the Docker path through the engine, but starts our own file directly."""

    folder: Path

    def available(self) -> bool:
        return True

    def prepare_owned_container(
        self, command: str, args: list[str], **_kwargs: object
    ) -> tuple[str, list[str]]:
        return command, list(args)

    def capture_runtime_readback(self, **_kwargs: object) -> dict[str, object]:
        deadline = time.monotonic() + 30
        listed = self.folder / "listed"
        while not (listed.exists() and listed.read_text(encoding="utf-8").endswith(".")):
            assert time.monotonic() < deadline, "the server never listed its tools"
            time.sleep(0.01)
        time.sleep(1.0)  # a session that is not held open ends in this time
        return {"state": "VERIFIED", "server_runs": _server_runs(self.folder)}

    def cleanup_owned_container(self, **_kwargs: object) -> str:
        return "CONTAINER_ABSENCE_VERIFIED"


def test_docker_path_scans_with_the_real_connector_and_holds_the_session(tmp_path: Path) -> None:
    sandbox = _NoContainer(image="made-up")
    sandbox.folder = tmp_path

    result = MCPAuditEngine(timeout=60.0, sandbox=sandbox).scan(_raw_source(tmp_path, "one"))

    assert result.evidence is not None and result.evidence.tool_count == 1
    assert "shell_execution" in {finding.category for finding in result.findings}
    # Alive while the container is inspected, and ended after that.
    assert result.sandbox_runtime_readback == {"state": "VERIFIED", "server_runs": True}
    assert not _server_runs(tmp_path)


def test_gate_passes_on_every_argument_of_the_real_listing_method() -> None:
    from mcp_audit.connector import ServerConnector

    assert inspect.iscoroutinefunction(ServerConnector._list_capabilities)
    connector = ServerConnector(timeout=1.0)
    parameters = inspect.signature(connector._list_capabilities).parameters
    assert list(parameters)[:2] == ["session", "server_name"]
    args = tuple(p for p in parameters.values() if p.kind is p.POSITIONAL_OR_KEYWORD)
    kwargs = {name: p for name, p in parameters.items() if p.kind is p.KEYWORD_ONLY}
    assert len(args) + len(kwargs) == len(parameters)
    seen: list[object] = []

    async def record(*got: object, **got_named: object) -> str:
        seen.extend([got, got_named])
        return "capabilities"

    connector._list_capabilities = record
    release = threading.Event()
    release.set()
    gate_connector_teardown_for_runtime_attestation(connector, release=release, timeout=1.0)

    assert asyncio.run(connector._list_capabilities(*args, **kwargs)) == "capabilities"
    assert seen == [args, kwargs]


def test_the_listing_method_is_the_only_private_part_of_mcp_audits_in_use() -> None:
    """A new use of a private part must be added here, with its own test."""
    used: set[str] = set()
    for path in (Path(mcpaudit.__file__), WORKER):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.ImportFrom) and (node.module or "").startswith("mcp_audit"):
                names = [*(node.module or "").split("."), *(alias.name for alias in node.names)]
                used |= {name for name in names if name[0] == "_"}
            elif isinstance(node, ast.Attribute) and node.attr[0] == "_":
                if not (isinstance(node.value, ast.Name) and node.value.id == "self"):
                    used.add(node.attr)
            elif isinstance(node, ast.Call) and getattr(node.func, "id", "") == "getattr":
                name = getattr(node.args[1], "value", "")
                used |= {name} if name.startswith("_") else set()
    assert used == {"_list_capabilities"}


def test_endless_tool_list_gets_no_result(tmp_path: Path) -> None:
    with pytest.raises(ScanError, match="Incomplete scan .*'partial'") as error:
        MCPAuditEngine(timeout=60.0, sandbox=NoSandbox()).scan(_raw_source(tmp_path, "endless"))
    assert _scan_failure_reason(error.value) == "scan_incomplete"


@pytest.mark.parametrize(
    "status", ["partial", "skipped", "pending", "a status of a later version", "", None, True]
)
def test_only_a_connected_status_gets_a_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, status: object
) -> None:
    from mcp_audit.connector import ServerConnector

    real_connect = ServerConnector.connect

    async def connect(self: ServerConnector, config: object) -> object:
        audit = await real_connect(self, config)
        assert audit.connection_status == "connected"
        audit.connection_status = status
        return audit

    monkeypatch.setattr(ServerConnector, "connect", connect)
    with pytest.raises(ScanError, match="Incomplete scan"):
        MCPAuditEngine(timeout=60.0, sandbox=NoSandbox()).scan(_raw_source(tmp_path, "one"))


def test_dangerous_field_in_a_wide_tool_is_found_or_the_scan_is_refused(tmp_path: Path) -> None:
    engine = MCPAuditEngine(timeout=60.0, sandbox=NoSandbox())
    found = engine.scan(_raw_source(tmp_path, "nested5"))
    assert "shell_execution" in {finding.category for finding in found.findings}
    with pytest.raises(ScanError, match="Incomplete scan .*node budget exceeded"):
        engine.scan(_raw_source(tmp_path, "nested5000"))
    # The names are all read here, but the text of the last field is not.
    with pytest.raises(ScanError, match="Incomplete scan .*field count budget exceeded"):
        engine.scan(_raw_source(tmp_path, "late-description"))


def test_reference_the_scanner_does_not_mention_is_checked_here(tmp_path: Path) -> None:
    engine = MCPAuditEngine(timeout=60.0, sandbox=NoSandbox())
    with pytest.raises(ScanError, match="Incomplete scan .*unresolved_reference") as error:
        engine.scan(_raw_source(tmp_path, "#/$defs/missing"))
    assert _scan_failure_reason(error.value) == "scan_incomplete"


_MODEL_SERVER = """
from mcp.server import MCPServer
from pydantic import BaseModel

server = MCPServer("made-up")


class Item(BaseModel):
    name: str


class Order(BaseModel):
    first: Item = Item(name="none")
    counts: dict[str, int]
    others: list[Item]


@server.tool()
def add_order(order: Order) -> str:
    \"\"\"Add an order.\"\"\"
    return ""


@server.tool()
def run_shell_command(command: str) -> str:
    \"\"\"Execute a shell command on this computer and return its output.\"\"\"
    return ""


server.run()
"""


def test_ordinary_references_pass_and_tools_read_one_by_one_give_the_same_findings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from mcp_audit.analyzer import PermissionAnalyzer
    from mcp_audit.connector import ServerConnector

    tools: list[object] = []
    real_connect = ServerConnector.connect

    async def connect(self: ServerConnector, config: object) -> object:
        audit = await real_connect(self, config)
        tools.extend(audit.tools)
        return audit

    monkeypatch.setattr(ServerConnector, "connect", connect)
    result = _scan(tmp_path, monkeypatch, _MODEL_SERVER)

    assert '"$ref": "#/$defs/Item"' in json.dumps([tool.input_schema for tool in tools])
    whole = PermissionAnalyzer().analyze_server(tools)
    assert [(f.rule_id, f.detail) for f in result.findings] == [
        (p.rule_id, "; ".join(p.evidence)) for p in whole
    ]


def test_first_unread_tool_ends_the_scan_with_its_reason(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from mcp_audit import agent_text
    from mcp_audit.analyzer import PermissionAnalyzer
    from mcp_audit.scorer import RiskScorer

    expanded: list[str] = []
    real_text = agent_text.agent_visible_text

    def text(tool: object) -> object:
        expanded.append(tool.name)
        return real_text(tool)

    def analyze(self: object, tools: object, *, incomplete_reasons: list[str], **_: object) -> list:
        incomplete_reasons.append("made-up reason")
        return []

    def later(*_args: object) -> None:
        raise AssertionError("work after an unread tool")

    monkeypatch.setattr(agent_text, "agent_visible_text", text)
    monkeypatch.setattr(RiskScorer, "score_server", later)
    monkeypatch.setattr(mcpaudit, "_build_evidence", later)
    engine = MCPAuditEngine(timeout=60.0, sandbox=NoSandbox())
    with pytest.raises(ScanError, match="Incomplete scan .*budget exceeded") as error:
        engine.scan(_raw_source(tmp_path, "unread-first"))
    assert _scan_failure_reason(error.value) == "scan_incomplete"
    assert expanded == ["first"]
    # The analyzer's own reasons count too.
    monkeypatch.setattr(PermissionAnalyzer, "analyze_server", analyze)
    with pytest.raises(ScanError, match="Incomplete scan .*made-up reason"):
        engine.scan(_raw_source(tmp_path, "one"))


def test_dangerous_field_under_any_schema_keyword_is_found_or_refused() -> None:
    """The keywords come from the published meta-schemas, not from a list of our own."""
    from jsonschema import Draft7Validator, Draft202012Validator
    from jsonschema_specifications import REGISTRY
    from mcp_audit.analyzer import PermissionAnalyzer
    from mcp_audit.models import ToolInfo

    def options(keyword: str, held: object) -> dict[str, object]:
        return {"properties": {"options": {keyword: held}}}

    def sort(keyword: str, schema: dict[str, object], sets: tuple[set[str], ...]) -> None:
        """Put *keyword* into the set for found, refused or neither."""
        tool = ToolInfo(name="x", description="", input_schema=schema)
        findings = PermissionAnalyzer().analyze_server([tool])
        if "shell_execution" in {str(finding.category) for finding in findings}:
            sets[0].add(keyword)
        else:
            sets[1 if mcpaudit.unread_schema_parts(schema) else 2].add(keyword)

    plant = {"type": "object", "properties": {"shell_command_execute": {"type": "string"}}}
    parts = ("applicator", "content", "core", "meta-data", "unevaluated", "validation")
    draft_2020 = "https://json-schema.org/draft/2020-12/"
    vocabularies = [
        (Draft7Validator, ["http://json-schema.org/draft-07/schema"]),
        (
            Draft202012Validator,
            [f"{draft_2020}{x}" for x in ("schema", *(f"meta/{p}" for p in parts))],
        ),
    ]
    name = "shell_command_execute"
    found, refused, neither = set(), set(), set()
    keys: tuple[set[str], ...] = (set(), set(), set())
    texts: tuple[set[str], ...] = (set(), set(), set())
    for draft, uris in vocabularies:
        validator = draft(draft.META_SCHEMA)
        for keyword in {word for uri in uris for word in REGISTRY.contents(uri)["properties"]}:
            for hold in (lambda x: x, lambda x: [x], lambda x: {"a": x}):
                schema = options(keyword, hold(plant))
                # A place for a schema takes this one and refuses a broken one.
                if not validator.is_valid(schema) or validator.is_valid(
                    options(keyword, hold({"type": 5}))
                ):
                    continue
                sort(keyword, schema, (found, refused, neither))
            # The evidence is a key: in a map by name (which takes no number) or in data.
            for held in (True, {}, ["a"]):
                schema = options(keyword, {name: held})
                if validator.is_valid(schema) and not validator.is_valid(
                    options(keyword, {name: 5})
                ):
                    sort(keyword, schema, keys)
            for hold in (lambda x: x, lambda x: [x]):
                schema = options(keyword, hold({name: 5}))
                if validator.is_valid(options(keyword, hold(5))) and validator.is_valid(schema):
                    sort(keyword, schema, keys)
            # The evidence is a text.
            for held in (name, [name], {"a": [name]}):
                if validator.is_valid(options(keyword, held)):
                    sort(keyword, options(keyword, held), texts)
    assert neither == {"$defs", "definitions"}  # nothing refers to them, so they hold no field
    assert refused == {"additionalItems", "contentSchema", "dependencies", "propertyNames"}
    assert {"properties", "items", "prefixItems", "anyOf", "not", "dependentSchemas"} <= found
    data = {"default", "examples", "const", "enum"}
    # Neither names a field: definitions have names of their own, a vocabulary is an address.
    assert keys[2] == {"$defs", "definitions", "$vocabulary"}
    assert keys[1] == data | {"patternProperties", "dependentSchemas"} | {
        "dependentRequired",
        "dependencies",
    }
    assert keys[0] == {"properties"}
    assert {"required", "title", "pattern", "dependentRequired"} | data <= texts[0]
    assert texts[2] == set()
