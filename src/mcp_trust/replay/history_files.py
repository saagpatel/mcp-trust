"""Row files and the atomic write of a history folder.

A history is written into a new sibling folder and renamed into place at the end, so a
failure partway leaves no half-written output. An output folder that exists and is not empty
is refused: nothing already there is ever replaced. The only thing removed on failure is the
sibling folder this run created.
"""

from __future__ import annotations

import json
import os
import shutil
from bisect import bisect_left
from datetime import datetime
from pathlib import Path
from typing import Any

from mcp_trust.replay.history import (
    HistoryError,
    Life,
    build_history,
    build_lives,
    parse_time,
    publisher_of,
    read_started,
)


def row_files(lives: list[Life], frames: list[datetime], top: list[str]) -> dict[str, Any]:
    """Small on-demand files: arrivals and departures per frame, and servers per publisher."""
    files: dict[str, Any] = {}
    a_rows: list[list[list[Any]]] = [[] for _ in frames]
    d_rows: list[list[list[Any]]] = [[] for _ in frames]
    by_pub: dict[str, list[list[Any]]] = {p: [] for p in top}
    for life in sorted(lives, key=lambda x: (x.birth, x.name)):
        k = bisect_left(frames, life.birth)
        a_rows[k].append([life.name, life.birth.strftime("%Y-%m-%d"), life.versions])
        dk = -1
        if life.departure is not None:
            dk = bisect_left(frames, life.departure)
            d_rows[dk].append(
                [
                    life.name,
                    life.departure.strftime("%Y-%m-%d"),
                    "estimated" if life.departure_estimated else "recorded",
                ]
            )
        pub = publisher_of(life.name)
        if pub in by_pub:
            by_pub[pub].append([life.name[len(pub) + 1 :] if "/" in life.name else "", k, dk])
    for k in range(len(frames)):
        files[f"rows/week-{k:03d}.json"] = {"arrivals": a_rows[k], "departures": d_rows[k]}
    for i, pub in enumerate(top):
        files[f"rows/pub-{i:03d}.json"] = {"publisher": pub, "servers": by_pub[pub]}
    return files


def _new_sibling(out_dir: Path) -> Path:
    for counter in range(1, 1000):
        sibling = out_dir.with_name(f"{out_dir.name}.building-{os.getpid()}-{counter}")
        try:
            sibling.mkdir(parents=True, exist_ok=False)
        except FileExistsError:
            continue
        return sibling
    raise HistoryError("could not allocate a working folder")


def write_history(
    rows: list[dict[str, Any]],
    meta: dict[str, Any],
    out_dir: Path,
    *,
    with_rows: bool = True,
    comparison: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    if out_dir.exists() and (not out_dir.is_dir() or any(out_dir.iterdir())):
        raise HistoryError("the output folder exists and is not empty; nothing was written")
    history = build_history(rows, meta)
    sibling = _new_sibling(out_dir)
    try:
        (sibling / "history.json").write_text(
            json.dumps(history, separators=(",", ":"), sort_keys=True) + "\n", encoding="utf-8"
        )
        if comparison is not None:
            (sibling / "comparison.json").write_text(
                json.dumps(comparison, indent=1) + "\n", encoding="utf-8"
            )
        if with_rows:
            as_of = read_started(meta)
            assert as_of is not None
            lives = build_lives(rows, as_of).lives
            frames = [parse_time(f["t"]) for f in history["frames"]]
            top = [g["id"] for g in history["groups"][:-1]]
            for rel, payload in row_files(lives, [f for f in frames if f], top).items():
                path = sibling / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(json.dumps(payload, separators=(",", ":")) + "\n", encoding="utf-8")
        os.rename(sibling, out_dir)  # replaces only an empty folder; a late file makes it fail
    except BaseException:
        shutil.rmtree(sibling, ignore_errors=True)
        raise
    return history
