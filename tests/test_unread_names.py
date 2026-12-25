"""Names in a schema that mcp-audits does not read are given to it as well."""

from __future__ import annotations

import asyncio
import importlib.util
import json
import os
from pathlib import Path
from typing import Literal

import pytest
from pydantic import BaseModel, TypeAdapter

from mcp_trust.core.models import ServerSource, SourceKind
from mcp_trust.engine.base import EngineResult, ScanError
from mcp_trust.engine.mcpaudit import MCPAuditEngine
from mcp_trust.engine.sandbox import NoSandbox
from mcp_trust.engine.schema_names import unread_names
from mcp_trust.refresh import _scan_failure_reason

needs_engine = pytest.mark.skipif(
    os.environ.get("MCP_TRUST_REQUIRE_ENGINE") != "1"
    and importlib.util.find_spec("mcp_audit") is None,
    reason="needs mcp-audits installed: make check-engine",
)
NAME = "shell_command_execute"
ORDINARY = json.loads(
    (Path(__file__).parent / "fixtures" / "ordinary-schemas.json").read_text(encoding="utf-8")
)


class Item(BaseModel):
    name: str
    size: int | None = None


class Order(BaseModel):
    first: Item = Item(name="none")
    others: list[Item]
    counts: dict[Literal["low", "high"], int]
    headers: dict[str, str] = {"Accept": "json"}


def _scan(monkeypatch: pytest.MonkeyPatch, schema: dict[str, object]) -> EngineResult:
    """The engine with everything real but the server: its one tool has *schema*."""
    from mcp_audit.connector import ServerConnector
    from mcp_audit.models import ServerAudit, ToolInfo

    async def connect(self: ServerConnector, config: object) -> ServerAudit:
        tool = ToolInfo(name="x", description="", input_schema=schema)
        return ServerAudit(server=config, connection_status="connected", tools=[tool])

    monkeypatch.setattr(ServerConnector, "connect", connect)
    source = ServerSource(kind=SourceKind.BINARY, reference="made-up", command="x", trusted=True)
    return MCPAuditEngine(sandbox=NoSandbox()).scan(source)


@needs_engine
def test_a_dangerous_name_is_found_under_every_keyword_in_every_shape(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from jsonschema_specifications import REGISTRY

    keywords = {k for uri in REGISTRY for k in REGISTRY.contents(uri).get("properties", {})}
    assert {"patternProperties", "dependencies", "contentSchema", "$recursiveRef"} <= keywords
    plant = {"type": "object", "properties": {NAME: {"type": "string"}}}
    values = [NAME, *({NAME: held} for held in ({}, "text", True, 5, None, ["a"])), plant]
    shapes = [shape for x in values for shape in (x, [x], {"a": x}, {"a": {"b": [x]}})]
    missed, refused = [], set()
    for keyword in sorted(keywords | {"extends", "x-custom", NAME}):
        for shape in shapes:
            for schema in ({keyword: shape}, {"properties": {"options": {keyword: shape}}}):
                try:
                    findings = _scan(monkeypatch, schema).findings
                except ScanError as error:
                    assert "reference" in str(error)
                    refused.add(keyword)
                else:
                    if "shell_execution" not in {finding.category for finding in findings}:
                        missed.append(schema)
    assert missed == []
    assert refused == {"$ref", "$dynamicRef", "$recursiveRef"}


@needs_engine
@pytest.mark.parametrize(
    "names",
    [
        [f"shell_command_{number}" for number in range(6)],
        [
            "shell_command",
            "execute_command",
            "delete_file",
            "write_file",
            "upload_url",
            "read_file",
        ],
    ],
)
def test_names_elsewhere_score_like_names_of_properties(
    monkeypatch: pytest.MonkeyPatch, names: list[str]
) -> None:
    fields = {"properties": {name: {"type": "string"} for name in names}}
    expected = _scan(monkeypatch, {"properties": {"options": fields}})
    assert expected.risk.composite > 0
    for options in (
        {"propertyNames": fields},
        {"dependencies": {"a": fields}},
        {"patternProperties": {name: {} for name in names}},
        {"anyOf": {"0": fields}},
        {"properties": dict.fromkeys(names, "text")},
        {"type": fields},
        {"x-custom": fields},
        {"examples": [dict.fromkeys(names, 1)]},
        {"not": {"$defs": {"unused": fields}}},
    ):
        assert _scan(monkeypatch, {"properties": {"options": options}}).risk == expected.risk


@needs_engine
def test_names_chained_in_one_reference_score_like_names_of_properties(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    names = [f"shell_command_{number}" for number in range(6)]
    fields = {"properties": {name: {"type": "string"} for name in names}}
    expected = _scan(monkeypatch, {"properties": {"options": fields}})
    chain: dict[str, object] = {}
    for name in reversed(names):
        chain = {"$defs": {name: chain}}
    reference = "#" + "".join(f"/$defs/{name}" for name in names)
    result = _scan(monkeypatch, {**chain, "properties": {"options": {"$ref": reference}}})
    assert result.risk == expected.risk


@needs_engine
def test_engine_refuses_what_only_this_check_notices(monkeypatch: pytest.MonkeyPatch) -> None:
    from mcp_audit.analyzer import PermissionAnalyzer
    from mcp_audit.models import ToolInfo

    schema = {"properties": {"a": {"propertyNames": {"$ref": "#/$defs/missing"}}}}
    reasons: list[str] = []
    tool = ToolInfo(name="x", description="", input_schema=schema)
    PermissionAnalyzer().analyze_server([tool], incomplete_reasons=reasons)
    assert reasons == []  # mcp-audits says nothing about it
    with pytest.raises(ScanError, match="unresolved_reference") as error:
        _scan(monkeypatch, schema)
    assert _scan_failure_reason(error.value) == "scan_incomplete"


@needs_engine
def test_ordinary_schemas_keep_their_findings_and_score(monkeypatch: pytest.MonkeyPatch) -> None:
    from mcp.server import MCPServer
    from mcp_audit.analyzer import PermissionAnalyzer
    from mcp_audit.models import ToolInfo
    from mcp_audit.scorer import RiskScorer

    server = MCPServer("made-up")

    @server.tool()
    def add_order(order: Order, note: str = "", tags: dict[str, list[int]] | None = None) -> str:
        return ""

    @server.tool()
    def run_shell_command(command: str, environment: dict[str, str]) -> str:
        return ""

    schemas = {
        **ORDINARY,
        "pydantic": TypeAdapter(Order).json_schema(),
        **{tool.name: tool.input_schema for tool in asyncio.run(server.list_tools())},
    }
    assert len(schemas) == 13
    scores = set()
    for name, schema in schemas.items():
        result = _scan(monkeypatch, schema)
        tool = ToolInfo(name="x", description="", input_schema=schema)
        alone = PermissionAnalyzer().analyze_server([tool])
        assert [(f.rule_id, f.detail) for f in result.findings] == [
            (p.rule_id, "; ".join(p.evidence)) for p in alone
        ], name
        assert result.risk.composite == RiskScorer().score_server(alone).composite, name
        scores.add(result.risk.composite)
    assert len(scores) > 1  # not all of them are free of findings


def _deep(levels: int) -> dict[str, object]:
    schema: dict[str, object] = {}
    for _ in range(levels):
        schema = {"not": schema}
    return schema


@pytest.mark.parametrize(
    ("schema", "refused"),
    [
        (None, []),
        ({"not": {"$ref": "#"}}, []),
        ({"$defs": {"a/b~": {}}, "not": {"$ref": "#/$defs/a~1b~0"}}, []),
        ({"anyOf": [{}], "not": {"$ref": "#/anyOf/0"}}, []),
        ({"anyOf": [{}], "not": {"$ref": "#/anyOf/1"}}, ["unresolved_reference"]),
        ({"propertyNames": {"$ref": "#/$defs/missing"}}, ["unresolved_reference"]),
        ({"not": {"$ref": "https://example.test/x"}}, ["unresolved_reference"]),
        ({"properties": {"$ref": {"type": "string"}, "$dynamicRef": {}}}, []),
        ({"then": {"$dynamicRef": "#a"}}, ["unsupported_dynamic_reference"]),
        ({"else": {"$recursiveRef": "#"}}, ["unsupported_dynamic_reference"]),
        (_deep(60), []),
        (_deep(70), ["schema_walk_limit"]),
        ({"enum": list(range(20_000))}, ["schema_walk_limit"]),
    ],
)
def test_only_unknowable_names_refuse_a_schema(
    schema: dict[str, object] | None, refused: list[str]
) -> None:
    assert unread_names(schema)[1] == refused


def test_names_already_read_and_harmless_keywords_are_not_given_twice() -> None:
    assert unread_names({"properties": {"a": {"properties": {"b": {}}}}})[0] == ["properties"]
    keyword = {"properties": {"a": {"readOnly": True, "writeOnly": False, "$comment": "x"}}}
    assert unread_names(keyword)[0] == ["properties"]
    field = {"patternProperties": {"readOnly": {}, "writeOnly": {}}}
    assert unread_names(field)[0] == ["patternProperties", "readOnly", "writeOnly"]
    model = {"properties": {"a": {"$ref": "#/$defs/B"}}, "$defs": {"B": {"properties": {"c": {}}}}}
    assert unread_names(model)[0] == ["$defs", "$ref", "properties"]
    unused = {"$defs": {"B": {"properties": {"c": {}}}}}
    assert unread_names(unused)[0] == ["$defs", "B", "c", "properties"]
