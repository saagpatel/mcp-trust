"""Row files and the atomic write of a history folder.

A history is written into a new sibling folder, ``<out>.building-<pid>-<n>``, and renamed into
place at the end, so a failure partway leaves no half-written output. Every file and both
folders are flushed before the rename. An output folder that exists and is not empty is
refused: nothing already there is ever replaced. An empty one is filled in place (history.json
last), so it keeps its permission bits. The only thing removed on a failure
this run survives is the sibling folder it created. A run that is killed leaves its sibling
folder behind; ``leftover_working_folders`` names such folders and nothing deletes them.
"""

from __future__ import annotations

import glob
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
    read_end,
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


def _fsync_dir(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _write_synced(path: Path, text: str) -> None:
    with path.open("w", encoding="utf-8") as handle:
        handle.write(text)
        handle.flush()
        os.fsync(handle.fileno())


def _new_sibling(out_dir: Path) -> Path:
    for counter in range(1, 1000):
        sibling = out_dir.with_name(f"{out_dir.name}.building-{os.getpid()}-{counter}")
        try:
            sibling.mkdir(parents=True, exist_ok=False)
        except FileExistsError:
            continue
        return sibling
    raise HistoryError("could not allocate a working folder")


def leftover_working_folders(out_dir: Path) -> list[Path]:
    """Working folders a killed run left next to ``out_dir``. Named for the user, never deleted."""
    out_dir = Path(os.path.abspath(out_dir))
    try:
        return sorted(
            p
            for p in out_dir.parent.glob(glob.escape(out_dir.name) + ".building-*")
            if p.is_dir() and not p.is_symlink()
        )
    except OSError:
        return []


def _fill_empty(sibling: Path, out_dir: Path) -> None:
    """Move the finished files into an existing empty folder, history.json last.

    The folder itself stays, so its permission bits survive and a relative ``.`` keeps working.
    If a move fails, the files already moved (ours) are removed again.
    """
    if any(out_dir.iterdir()):
        raise HistoryError("the output folder was filled by someone else meanwhile")
    moved: list[Path] = []
    try:
        for child in sorted(sibling.iterdir(), key=lambda p: (p.name == "history.json", p.name)):
            os.rename(child, out_dir / child.name)
            moved.append(out_dir / child.name)
    except BaseException:
        for done in moved:
            shutil.rmtree(done) if done.is_dir() else done.unlink()
        raise
    _fsync_dir(out_dir)
    sibling.rmdir()


def write_history(
    rows: list[dict[str, Any]],
    meta: dict[str, Any],
    out_dir: Path,
    *,
    with_rows: bool = True,
    comparison: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    out_dir = Path(os.path.abspath(out_dir))
    if out_dir.exists() and (not out_dir.is_dir() or any(out_dir.iterdir())):
        raise HistoryError("the output folder exists and is not empty; nothing was written")
    history = build_history(rows, meta)
    mode = out_dir.stat().st_mode if out_dir.exists() else None  # None: out_dir is new
    sibling = _new_sibling(out_dir)
    try:
        _write_synced(
            sibling / "history.json",
            json.dumps(history, separators=(",", ":"), sort_keys=True, allow_nan=False) + "\n",
        )
        if comparison is not None:
            _write_synced(
                sibling / "comparison.json",
                json.dumps(comparison, indent=1, allow_nan=False) + "\n",
            )
        if with_rows:
            as_of = read_started(meta)
            assert as_of is not None
            lives = build_lives(rows, as_of, read_end(meta)).lives
            frames = [parse_time(f["t"]) for f in history["frames"]]
            top = [g["id"] for g in history["groups"][:-1]]
            (sibling / "rows").mkdir()
            for rel, payload in row_files(lives, [f for f in frames if f], top).items():
                text = json.dumps(payload, separators=(",", ":"), allow_nan=False) + "\n"
                _write_synced(sibling / rel, text)
            _fsync_dir(sibling / "rows")
        _fsync_dir(sibling)
        if mode is None:
            os.rename(sibling, out_dir)
        else:
            _fill_empty(sibling, out_dir)
        _fsync_dir(out_dir.parent)
    except BaseException:
        shutil.rmtree(sibling, ignore_errors=True)
        raise
    return history
