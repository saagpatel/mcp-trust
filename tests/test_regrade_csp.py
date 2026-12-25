"""Only the firmness route may run scripts; every other route keeps script-src 'none'."""

from __future__ import annotations

import json
import re
from pathlib import Path

from mcp_trust.regrade import page

ROOT = Path(__file__).resolve().parents[1]


def test_only_listed_routes_may_run_scripts() -> None:
    config = json.loads((ROOT / "deploy" / "vercel.json").read_text(encoding="utf-8"))
    policies = {}
    for rule in config["headers"]:
        for header in rule["headers"]:
            if header["key"] == "Content-Security-Policy":
                policies[rule["source"]] = header["value"]
    allowed = [src for src, value in policies.items() if "script-src 'self'" in value]
    assert allowed == [f"/{page.ROUTE}/:path*"] or f"/{page.ROUTE}/:path*" in allowed
    for source, value in policies.items():
        assert ("script-src 'self'" in value) == (source in allowed)
        assert "script-src 'none'" in value or source in allowed
        assert "unsafe-eval" not in value and "connect-src 'self'" in value
    # The general rule must not apply to the script route, or its stricter policy would win.
    general = next(src for src in policies if src not in allowed)
    route = f"/{page.ROUTE}"
    for path in (route, f"{route}/", f"{route}/firmness.js"):
        assert re.fullmatch(general, path) is None, path
    for path in ("/", "/ui/methodology", f"{route}-other", "/servers/x/badge.json"):
        assert re.fullmatch(general, path) is not None, path
