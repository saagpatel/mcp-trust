"""Row files and the atomic write of a history folder.

What is renamed: the whole working folder ``<out>.building-<pid>-<n>``, made next to the output
and written completely first (every file and folder flushed), is renamed onto the output in
one step. If the output exists it must be an empty folder (not a link, not the current folder):
the rename then replaces it, and the working folder first gets that folder's permission bits.
The rename refuses a folder that is not empty, so a file that appears there meanwhile is never
replaced or lost, and two runs cannot mix their histories.

What is ever removed: only the working folder this run created, and only when this run fails.
Nothing already in the output is touched. A run that is killed leaves its working folder behind;
``leftover_working_folders`` names such folders (exact name, owner process not running) and
nothing deletes them.
"""

from __future__ import annotations

import errno
import glob
import json
import os
import re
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


_WORKING = re.compile(r".+\.building-(\d+)-\d+")


def process_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except (ProcessLookupError, OverflowError, ValueError):
        return False  # no such process (a number too large for a pid is no process either)
    except OSError:
        return True  # exists but is not ours to signal
    return True


def leftover_working_folders(out_dir: Path) -> list[Path]:
    """Working folders a killed run left next to ``out_dir``. Named for the user, never deleted.

    Only the exact pattern ``<out name>.building-<digits>-<digits>`` counts, and a folder whose
    process is still running is not a leftover.
    """
    out_dir = Path(os.path.abspath(out_dir))
    found: list[Path] = []
    try:
        for p in sorted(out_dir.parent.glob(glob.escape(out_dir.name) + ".building-*")):
            m = _WORKING.fullmatch(p.name)
            if m and p.is_dir() and not p.is_symlink() and not process_alive(int(m.group(1))):
                found.append(p)
    except OSError:
        return []
    return found


def write_history(
    rows: list[dict[str, Any]],
    meta: dict[str, Any],
    out_dir: Path,
    *,
    with_rows: bool = True,
    comparison: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    out_dir = Path(os.path.abspath(out_dir))
    if out_dir.is_symlink():
        raise HistoryError("the output folder is a link; give a real folder")
    if out_dir.exists():
        if not out_dir.is_dir() or any(out_dir.iterdir()):
            raise HistoryError("the output folder exists and is not empty; nothing was written")
        if os.path.samefile(out_dir, os.getcwd()):
            raise HistoryError("the output folder is the current folder; give a new folder name")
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
        if mode is not None:
            os.chmod(sibling, mode & 0o7777)
        try:
            os.rename(sibling, out_dir)  # refuses a folder that is not empty
        except OSError as exc:
            if exc.errno not in (errno.ENOTEMPTY, errno.EEXIST):
                raise  # any other failure is reported as it is
            raise HistoryError(
                "the output folder was filled meanwhile; nothing was replaced"
            ) from None
        _fsync_dir(out_dir.parent)
    except BaseException:
        try:
            os.chmod(sibling, 0o700)  # it may carry the output's mode; make it removable
        except OSError:
            pass
        shutil.rmtree(sibling, ignore_errors=True)
        raise
    return history
