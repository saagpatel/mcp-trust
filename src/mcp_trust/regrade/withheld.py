"""Entries that have no published grade. Nothing new may be written about them."""

from __future__ import annotations

from mcp_trust.regrade import baseline as bl


def withheld_slugs() -> set[str]:
    """Operator-masked entries plus every "keep masked" disposition."""
    masked = set(bl._load_json(bl.MASKED_PATH))
    disposition = {e["slug"] for e in bl._load_json(bl.DISPOSITION_POLICY_PATH)["entries"]}
    return masked | disposition
