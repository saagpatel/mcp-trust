"""Grade one saved raw tool list with whatever mcp-audits is installed.

Runs inside an isolated environment that has only mcp-audits. It never starts a
server and never touches the network: it builds the tool models from the saved
JSON and runs the scanner's own analyzer and scorer. Prints one JSON object.
"""

import importlib.metadata
import json
import sys


def main(path: str) -> None:
    from mcp_audit.analyzer import PermissionAnalyzer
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
    permissions = PermissionAnalyzer().analyze_server(tools)
    risk = RiskScorer().score_server(permissions)
    print(
        json.dumps(
            {
                "scanner_version": importlib.metadata.version("mcp-audits"),
                "dimensions": {
                    "file_access": risk.file_access,
                    "network_access": risk.network_access,
                    "shell_execution": risk.shell_execution,
                    "destructive": risk.destructive,
                    "exfiltration": risk.exfiltration,
                },
                "composite": risk.composite,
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
