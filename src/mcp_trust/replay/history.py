"""Weekly history of the public MCP server list, rebuilt from one complete read.

Unit: one server name. A name is born at the earliest publish time of any of its
versions. It leaves when every one of its versions has a deleted status; the time
is the latest status change. Edits to an entry can be lost, and a rename looks
like one name leaving and another arriving. Both are limits of the data.

One more limit: a name whose versions were all deleted and that later got a new version is
counted as listed for the whole gap, because only the latest status of each version is kept.
This holds whether or not the name has left again since, and a name is counted once however
many gaps it had. Those names are counted in the notes
(``servers_listed_through_a_gap_with_every_version_deleted``).
Names first published while the read was running are left out and counted separately
(``servers_published_during_the_read``).

In the history document, ``servers`` is how many distinct names were ever seen with a usable
publish time (names that have since left included); ``listed_at_read`` is how many of them
were still listed at the moment of the read, the same as the last count in ``total.c``.
``publishers`` holds, for every frame, how many distinct publishers had a listed name, and
``other_publishers`` how many of them are not named in ``groups`` (they are the last group,
"everyone else", taken together). The named groups are the 200 publishers with the most names
ever, plus every publisher that was among the 20 largest (ties included) in any frame, so the
largest publishers of every frame are always named.

Frames are Sunday 00:00 UTC. A frame holds the count at that instant. The balance
rule is exact for every pair of frames i < j::

    count[j] == count[i] + sum(arrivals[i+1..j]) - sum(departures[i+1..j])

where arrivals[k] are births in (frame[k-1], frame[k]] and departures[k] are
departures in the same span. Frame 0 counts everything from the start of time.
A last partial frame at the moment of the read keeps the history up to date. The rule is
checked for the total, for each named publisher (every group in ``groups`` but the last; 459 on
the live read) and for everyone else as one group.
"""

from __future__ import annotations

import heapq
from bisect import bisect_left
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from mcp_trust.replay.snapshot import READABLE

SCHEMA = 2  # 2: other_publishers is a list with one number per frame (it was one number)
HISTORY_FLOOR = datetime(2025, 1, 1, tzinfo=UTC)
TOP_PUBLISHERS = 200
WEEKLY_TOP = 20  # every week's largest publishers are named, whatever their total
OTHERS = "(everyone else)"


class HistoryError(ValueError):
    """The rows cannot make a history."""


def parse_time(value: object) -> datetime | None:
    """A timezone-aware UTC time, or None for anything missing, naive or unreadable."""
    if not isinstance(value, str):
        return None
    try:
        moment = datetime.fromisoformat(value.strip())
    except ValueError:
        return None
    if moment.tzinfo is None:
        return None
    try:
        return moment.astimezone(UTC)
    except (OverflowError, ValueError):
        return None


def read_started(meta: dict[str, Any]) -> datetime | None:
    """When the read began, to the whole second (frames and files carry whole seconds)."""
    moment = parse_time(meta.get("started_at"))
    return moment.replace(microsecond=0) if moment else None


def publisher_of(name: str) -> str:
    return name.split("/", 1)[0]


@dataclass(frozen=True)
class Life:
    name: str
    birth: datetime
    departure: datetime | None
    departure_estimated: bool
    versions: int


@dataclass
class Lives:
    lives: list[Life]
    notes: Counter[str] = field(default_factory=Counter)


def _encodable(text: str) -> bool:
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def _usable(moment: datetime | None, as_of: datetime) -> datetime | None:
    if moment is None or moment < HISTORY_FLOOR or moment > as_of:
        return None
    return moment


def has_publish_time(row: dict[str, Any], as_of: datetime) -> bool:
    """Whether a history can use this row's publish time in a read made at ``as_of``."""
    return _usable(parse_time(row.get("published")), as_of) is not None


def _has_gap(versions: list[dict[str, Any]], as_of: datetime) -> bool:
    """True when a later version appeared after every earlier version had been deleted."""
    dated = sorted(
        (
            (p, row)
            for row in versions
            if (p := _usable(parse_time(row.get("published")), as_of)) is not None
        ),
        key=lambda pair: pair[0],
    )
    for i, (stamp, _row) in enumerate(dated):
        earlier = [row for p, row in dated[:i] if p < stamp]
        if not earlier:
            continue
        gone = [
            _usable(parse_time(r.get("status_changed")), as_of)
            if r.get("status") == "deleted"
            else None
            for r in earlier
        ]
        if all(g is not None and g <= stamp for g in gone):
            return True
    return False


def read_end(meta: dict[str, Any]) -> datetime:
    """When the read ended (whole seconds, never before it began): the end of 'during the read'."""
    began = read_started(meta)
    assert began is not None
    moment = parse_time(meta.get("ended_at"))
    return max(began, moment.replace(microsecond=0)) if moment else began


def build_lives(
    rows: list[dict[str, Any]], as_of: datetime, until: datetime | None = None
) -> Lives:
    """One life per server name; every row set aside is counted in ``notes``.

    ``until`` is when the read ended: dates between ``as_of`` and ``until`` happened while the
    read was running and get their own notes. Without it, nothing counts as during the read.
    """
    limit = until if until is not None and until > as_of else as_of
    latest: dict[tuple[str, str], dict[str, Any]] = {}
    notes: Counter[str] = Counter()
    for row in rows:
        name, version = row.get("name"), row.get("version")
        if (
            not isinstance(name, str)
            or not name
            or not isinstance(version, str)
            or not _encodable(name)
        ):
            notes["rows_without_name_or_version"] += 1
            continue
        key = (name, version)
        if key in latest:
            notes["duplicate_versions"] += 1
        latest[key] = row
    by_name: dict[str, list[dict[str, Any]]] = {}
    for (name, _version), row in sorted(latest.items()):
        by_name.setdefault(name, []).append(row)
    lives: list[Life] = []
    for name, versions in by_name.items():
        births: list[datetime] = []
        during = 0
        for row in versions:
            stamp = parse_time(row.get("published"))
            moment = _usable(stamp, as_of)
            if moment is not None:
                births.append(moment)
            elif stamp is not None and as_of < stamp <= limit:
                during += 1
                notes["version_dates_during_the_read_ignored"] += 1
            else:
                notes["version_dates_ignored"] += 1
        if not births:
            key = (
                "servers_published_during_the_read"
                if during
                else "servers_without_usable_publish_time"
            )
            notes[key] += 1
            continue
        birth = min(births)
        deleted = [r for r in versions if r.get("status") == "deleted"]
        departure: datetime | None = None
        estimated = False
        if len(deleted) == len(versions):
            times: list[datetime] = []
            kept_listed = unusable = False
            for row in deleted:
                stamp = parse_time(row.get("status_changed"))
                if stamp is not None and stamp > as_of:
                    kept_listed = True  # deleted after the read began: listed at its start
                    break
                recorded = _usable(stamp, as_of)
                fallback = _usable(parse_time(row.get("updated")), as_of)
                if recorded is not None:
                    times.append(recorded)
                elif fallback is not None:
                    times.append(fallback)
                    estimated = True
                else:
                    unusable = True
                    break
            if kept_listed:
                notes["deletions_after_read_start_kept_listed"] += 1
                estimated = False
            elif unusable:
                notes["deleted_servers_without_usable_time"] += 1
                continue
            else:
                departure = max(times)
                if departure < birth:
                    notes["departure_before_birth_set_to_birth"] += 1
                    departure = birth
                if estimated:
                    notes["departures_dated_by_update_time"] += 1
        unknown = sum(1 for r in versions if r.get("status") is None)
        if unknown:
            notes["versions_without_status_counted_as_listed"] += unknown
        if _has_gap(versions, as_of):
            notes["servers_listed_through_a_gap_with_every_version_deleted"] += 1
        lives.append(Life(name, birth, departure, estimated, len(versions)))
    return Lives(lives, notes)


def frame_times(first: datetime, as_of: datetime) -> list[tuple[datetime, bool]]:
    """Sunday 00:00 UTC boundaries from the first birth, then a partial frame at ``as_of``."""
    day = first.replace(hour=0, minute=0, second=0, microsecond=0)
    if first > day:
        day += timedelta(days=1)
    day += timedelta(days=(6 - day.weekday()) % 7)
    frames: list[tuple[datetime, bool]] = []
    while day <= as_of:
        frames.append((day, False))
        day += timedelta(days=7)
    if not frames or frames[-1][0] < as_of:
        frames.append((as_of, True))
    return frames


def count_at(lives: list[Life], moment: datetime) -> int:
    """Servers born at or before ``moment`` that had not left by then (direct count)."""
    return sum(
        1
        for life in lives
        if life.birth <= moment and (life.departure is None or life.departure > moment)
    )


@dataclass(frozen=True)
class Series:
    arrivals: list[int]
    departures: list[int]
    counts: list[int]


def series_for(lives: list[Life], times: list[datetime]) -> Series:
    """Counts by direct pass; arrivals and departures by bucket. Independent of each other."""
    arrivals = [0] * len(times)
    departures = [0] * len(times)
    for life in lives:
        arrivals[bisect_left(times, life.birth)] += 1
        if life.departure is not None:
            departures[bisect_left(times, life.departure)] += 1
    counts = [count_at(lives, t) for t in times]
    return Series(arrivals, departures, counts)


def check_balance(series: Series) -> None:
    """The rule for every pair of frames, not only neighbours. Raises when it fails."""
    n = len(series.counts)
    for i in range(n):
        gained = lost = 0
        for j in range(i + 1, n):
            gained += series.arrivals[j]
            lost += series.departures[j]
            if series.counts[j] != series.counts[i] + gained - lost:
                raise HistoryError(f"balance fails between frames {i} and {j}")
    if series.counts and series.counts[0] != series.arrivals[0] - series.departures[0]:
        raise HistoryError("balance fails at the first frame")


def check_meta(meta: dict[str, Any]) -> None:
    """A history is only built from a read that is complete, current and ended at the end."""
    if meta.get("complete") is not True:
        raise HistoryError("only a complete read makes a history")
    if isinstance(meta.get("schema"), bool) or meta.get("schema") not in READABLE:
        raise HistoryError("this read has an unknown format version")
    if meta.get("stop_reason") != "end":
        raise HistoryError("this read did not stop at the end of the registry")


def weekly_leaders(
    lives: list[Life], times: list[datetime], keep: int
) -> tuple[set[str], list[int]]:
    """Publishers among the ``keep`` largest in any frame (ties included), and publishers per frame.

    Counts are of names listed at each frame, walked forward from arrivals and departures.
    """
    events: list[list[tuple[str, int]]] = [[] for _ in times]
    for life in lives:
        pub = publisher_of(life.name)
        events[bisect_left(times, life.birth)].append((pub, 1))
        if life.departure is not None:
            events[bisect_left(times, life.departure)].append((pub, -1))
    counts: Counter[str] = Counter()
    named: set[str] = set()
    publishers: list[int] = []
    for frame in events:
        for pub, step in frame:
            counts[pub] += step
            if counts[pub] == 0:
                del counts[pub]
        publishers.append(len(counts))
        if counts:
            threshold = heapq.nlargest(keep, counts.values())[-1]
            named.update(p for p, c in counts.items() if c >= threshold)
    return named, publishers


def _iso(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def build_history(rows: list[dict[str, Any]], meta: dict[str, Any]) -> dict[str, Any]:
    """The history document. ``meta`` is the finished read's meta, which must be complete."""
    check_meta(meta)
    as_of = read_started(meta)
    if as_of is None:
        raise HistoryError("the read has no valid start time")
    built = build_lives(rows, as_of, read_end(meta))
    skipped = meta.get("skipped_entries")
    if isinstance(skipped, int) and not isinstance(skipped, bool) and skipped > 0:
        built.notes["registry_entries_skipped_by_the_reader"] = skipped
    if not built.lives:
        raise HistoryError("no server has a usable publish time")
    lives = built.lives
    frames = frame_times(min(life.birth for life in lives), as_of)
    times = [t for t, _ in frames]
    total = series_for(lives, times)
    check_balance(total)

    ever: Counter[str] = Counter(publisher_of(life.name) for life in lives)
    leaders, publishers = weekly_leaders(lives, times, WEEKLY_TOP)
    top = sorted(
        {*sorted(ever, key=lambda p: (-ever[p], p))[:TOP_PUBLISHERS], *leaders},
        key=lambda p: (-ever[p], p),
    )
    index = {p: i for i, p in enumerate(top)}
    members: list[list[Life]] = [[] for _ in range(len(top) + 1)]
    for life in lives:
        members[index.get(publisher_of(life.name), len(top))].append(life)
    groups: list[dict[str, Any]] = []
    for i, group in enumerate(members):
        part = series_for(group, times)
        check_balance(part)
        groups.append(
            {
                "id": top[i] if i < len(top) else OTHERS,
                "servers": len(group),
                "a": part.arrivals,
                "d": part.departures,
            }
        )
    for k in range(len(times)):
        if sum(g["a"][k] for g in groups) != total.arrivals[k]:
            raise HistoryError("group arrivals do not add up to the total")
        if sum(g["d"][k] for g in groups) != total.departures[k]:
            raise HistoryError("group departures do not add up to the total")
    named_listed = [0] * len(times)
    for g in groups[:-1]:
        running = 0
        for k in range(len(times)):
            running += g["a"][k] - g["d"][k]
            named_listed[k] += 1 if running > 0 else 0
    return {
        "schema": SCHEMA,
        "read": {k: meta[k] for k in ("started_at", "ended_at", "pages", "rows") if k in meta},
        "frames": [{"t": _iso(t), "partial": p} for t, p in frames],
        "total": {"c": total.counts, "a": total.arrivals, "d": total.departures},
        "groups": groups,
        "publishers": publishers,
        "other_publishers": [p - n for p, n in zip(publishers, named_listed, strict=True)],
        "notes": dict(sorted(built.notes.items())),
        "servers": len(lives),
        "listed_at_read": total.counts[-1],
    }
