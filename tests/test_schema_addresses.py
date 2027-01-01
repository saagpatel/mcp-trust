"""Schema files may only name hosts on this list."""

from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
ALLOWED_HOSTS = {"json-schema.org", "github.com", "saagarpatel.dev"}


def test_schemas_name_only_listed_hosts() -> None:
    files = sorted((ROOT / "contracts").rglob("*.schema.json"))
    assert files

    refused = [
        (path.name, address)
        for path in files
        for address in re.findall(r"https?://[^\s\"'<>)\\]+", path.read_text(encoding="utf-8"))
        if urlsplit(address).hostname not in ALLOWED_HOSTS
    ]

    assert refused == []
