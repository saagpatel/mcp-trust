"""Drive the MCP server with a real in-memory MCP client.

The expected tool names, input schemas and JSON text were captured from the
pre-port server (MCP SDK 1.x ``FastMCP``) and must stay the same for clients.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any

from mcp.client import Client
from mcp.types import TextContent

from mcp_trust import __version__, mcp_server

_VOLATILE = {"scan_age_days", "stale"}


def _stable(value: Any) -> Any:
    """Drop clock-derived fields so two reads taken moments apart compare equal."""
    if isinstance(value, dict):
        return {k: _stable(v) for k, v in value.items() if k not in _VOLATILE}
    if isinstance(value, list):
        return [_stable(v) for v in value]
    return value


async def _call(client: Client, name: str, args: dict[str, Any]) -> str:
    result = await client.call_tool(name, args)
    assert not result.is_error
    assert len(result.content) == 1
    block = result.content[0]
    assert isinstance(block, TextContent)
    return block.text


async def _session() -> dict[str, Any]:
    async with Client(mcp_server.build_server()) as client:
        tools = (await client.list_tools()).tools
        listed = await _call(client, "list_servers", {})
        slug = json.loads(listed)["servers"][0]["slug"]
        return {
            "tools": {t.name: t for t in tools},
            "server_info": client.server_info,
            "listed": listed,
            "slug": slug,
            "checked": await _call(client, "check_server", {"slug": slug}),
            "missing": await _call(client, "check_server", {"slug": "no-such-server"}),
            "methodology": await _call(client, "get_methodology", {}),
        }


_TEXT_OUTPUT = {
    "type": "object",
    "properties": {"result": {"type": "string"}},
    "required": ["result"],
}


def test_client_sees_same_tools_and_schemas_as_before_the_port() -> None:
    session = asyncio.run(_session())
    tools = session["tools"]
    assert sorted(tools) == ["check_server", "get_methodology", "list_servers"]
    assert tools["list_servers"].input_schema == {"type": "object", "properties": {}}
    assert tools["get_methodology"].input_schema == {"type": "object", "properties": {}}
    assert tools["check_server"].input_schema == {
        "type": "object",
        "properties": {"slug": {"type": "string"}},
        "required": ["slug"],
    }
    for tool in tools.values():
        assert tool.output_schema == _TEXT_OUTPUT
    assert tools["list_servers"].description.startswith("List every graded MCP server")
    assert tools["check_server"].description.startswith("Look up the full trust grade")
    assert tools["get_methodology"].description.startswith("Explain how trust grades")
    assert session["server_info"].name == "mcp-trust"
    assert session["server_info"].version == __version__


def test_client_tool_text_matches_payload_functions() -> None:
    session = asyncio.run(_session())
    assert _stable(json.loads(session["listed"])) == _stable(
        json.loads(mcp_server.list_servers_payload())
    )
    assert _stable(json.loads(session["checked"])) == _stable(
        json.loads(mcp_server.check_server_payload(session["slug"]))
    )
    assert session["missing"] == mcp_server.check_server_payload("no-such-server")
    assert session["methodology"] == mcp_server._METHODOLOGY
    assert "known_slugs" in json.loads(session["missing"])
