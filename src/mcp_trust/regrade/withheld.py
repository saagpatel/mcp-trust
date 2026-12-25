"""Entries that have no published grade. Nothing new may be written about them."""

from __future__ import annotations

from mcp_trust.regrade import baseline as bl


def withheld_slugs() -> set[str]:
    """Operator-masked entries plus every "keep masked" disposition."""
    masked = set(bl._load_json(bl.MASKED_PATH))
    disposition = {e["slug"] for e in bl._load_json(bl.DISPOSITION_POLICY_PATH)["entries"]}
    return masked | disposition


def catalog_slugs() -> set[str]:
    """Every entry in the seed catalog, published or withheld."""
    return {e["slug"] for e in bl._load_json(bl.SEED_PATH)}


def rescannable_published() -> set[str]:
    """Published entries the refresh policy allows to be scanned in a container (18)."""
    published = {s["slug"] for s in bl._load_json(bl.BASELINE_PATH)["servers"]}
    return published & set(bl._load_json(bl.REFRESH_POLICY_PATH)["scannable"])
