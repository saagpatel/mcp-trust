"""Synthetic registry rows for the replay page: no real names, no network."""

from __future__ import annotations

import random
from datetime import UTC, datetime, timedelta
from typing import Any


def synthetic_rows(servers: int = 4000, weeks: int = 60, seed: int = 11) -> list[dict[str, Any]]:
    rng = random.Random(seed)
    start = datetime(2025, 9, 8, tzinfo=UTC)
    rows: list[dict[str, Any]] = []
    for i in range(servers):
        # arrivals speed up over time, like a boom
        offset = weeks * 7 * 24 * (rng.random() ** 0.45)
        born = start + timedelta(hours=offset)
        pub = f"org{rng.randrange(0, 40) if rng.random() < 0.6 else rng.randrange(0, 900)}"
        if i % 97 == 0:
            pub = "<img src=x onerror=alert(1)>"
        name = f"{pub}/server-{i}"
        status = "active"
        changed = born.strftime("%Y-%m-%dT%H:%M:%SZ")
        if rng.random() < 0.15:
            status = "deleted"
            changed = (born + timedelta(days=rng.randrange(1, 60))).strftime("%Y-%m-%dT%H:%M:%SZ")
        for version in range(rng.randrange(1, 3)):
            rows.append(
                {
                    "name": name,
                    "version": f"1.{version}.0",
                    "published": (born + timedelta(days=version)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "updated": changed,
                    "status": status,
                    "status_changed": changed,
                    "latest": version == 0,
                    "kinds": ["npm"],
                    "transports": ["stdio"],
                }
            )
    return rows


SYNTHETIC_META = {
    "complete": True,
    "schema": 3,
    "stop_reason": "end",
    "started_at": "2026-12-15T12:00:00Z",
    "ended_at": "2026-12-15T12:20:00Z",
    "pages": 40,
    "rows": 0,
}
