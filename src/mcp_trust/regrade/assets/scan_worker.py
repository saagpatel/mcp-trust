"""Grade one saved raw tool list with whatever mcp-audits is installed.

Runs inside an isolated environment that has only mcp-audits. It never starts a
server and never touches the network: it builds the tool models from the saved
JSON and runs the scanner's own analyzer and scorer. Prints one JSON object.
"""

import hashlib
import importlib.metadata
import inspect
import json
import platform
import sys


def analyze(tools: list, names: list[list[str]]) -> tuple[list, list[str] | None]:
    """The findings, and why a tool was not read to its end (empty when all was read).

    ``names`` holds for each tool the names in its schema that the scanner does not read
    itself; they are given to it like the engine does. ``None`` instead of a list of reasons
    means that this scanner (2.x) cannot say, and it takes no names either.
    """
    from mcp_audit.analyzer import PermissionAnalyzer

    analyzer = PermissionAnalyzer()
    if "incomplete_reasons" not in inspect.signature(analyzer.analyze_server).parameters:
        return analyzer.analyze_server(tools), None
    from mcp_audit.agent_text import TextField, agent_visible_text

    permissions: list = []
    unread: list[str] = []
    for tool, others in zip(tools, names, strict=True):
        text = agent_visible_text(tool)
        unread += text.incomplete
        text.fields += [TextField(f"/unread_names/{name}", name) for name in others]
        permissions += analyzer.analyze_server(
            [tool], incomplete_reasons=unread, agent_texts=[text]
        )
    return permissions, sorted(set(unread))


def main(path: str) -> None:
    from mcp_audit.models import ToolAnnotations, ToolInfo
    from mcp_audit.scorer import RiskScorer

    raw = json.loads(open(path, encoding="utf-8").read())
    tools = []
    annotated = 0
    for t in raw["tools"]:
        ann = t.get("annotations")
        if ann is not None:
            annotated += 1
            ann = ToolAnnotations(
                title=ann.get("title"),
                read_only_hint=ann.get("readOnlyHint"),
                destructive_hint=ann.get("destructiveHint"),
                idempotent_hint=ann.get("idempotentHint"),
                open_world_hint=ann.get("openWorldHint"),
            )
        tools.append(
            ToolInfo(
                name=t["name"],
                description=t.get("description"),
                input_schema=t.get("inputSchema"),
                annotations=ann,
                title=t.get("title"),
                output_schema=t.get("outputSchema"),
            )
        )
    digest = hashlib.sha256(
        json.dumps(raw["tools"], sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    permissions, incomplete_reasons = analyze(tools, raw["unread_names"])
    risk = RiskScorer().score_server(permissions)
    print(
        json.dumps(
            {
                "scanner_version": importlib.metadata.version("mcp-audits"),
                "input_sha256": digest,
                "python": platform.python_version(),
                "dependencies": {
                    d.metadata["Name"]: d.version for d in importlib.metadata.distributions()
                },
                "dimensions": {
                    "file_access": risk.file_access,
                    "network_access": risk.network_access,
                    "shell_execution": risk.shell_execution,
                    "destructive": risk.destructive,
                    "exfiltration": risk.exfiltration,
                },
                "composite": risk.composite,
                "incomplete_reasons": incomplete_reasons,
                "annotation_coverage": annotated / len(tools) if tools else 0.0,
                "findings": [
                    {
                        "rule_id": p.rule_id,
                        "category": str(p.category),
                        "confidence": str(p.confidence),
                        "tool": p.tool_name,
                        "evidence": [str(e) for e in p.evidence],
                    }
                    for p in permissions
                ],
            },
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main(sys.argv[1])
