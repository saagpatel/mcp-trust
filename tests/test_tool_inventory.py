"""Check the public tool inventory against MCP discovery."""

import asyncio
from pathlib import Path

from mcp_trust.mcp_server import build_server

ROOT = Path(__file__).resolve().parents[1]


def test_published_tool_inventory_matches_discovery() -> None:
    tools = asyncio.run(build_server().list_tools())
    rows = ["| Tool | Description |", "|---|---|"]
    for tool in tools:
        required = tool.input_schema.get("required", [])
        assert set(tool.input_schema.get("properties", {})) == set(required)
        description = " ".join(tool.description.split())
        signature = f"{tool.name}({', '.join(required)})"
        rows.append(f"| `{signature}` | {description} |")

    readme = (ROOT / "README.md").read_text()
    table = readme[readme.index(rows[0]) :].split("\n\n", 1)[0]
    assert table.splitlines() == rows
