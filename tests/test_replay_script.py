"""The replay page's own script, run on a built page: its numbers against the saved rows."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest

from mcp_trust.replay.history import build_lives, publisher_of
from mcp_trust.replay.history_files import write_history
from mcp_trust.replay.page import write_page
from tests.replay_fixture import SYNTHETIC_META, synthetic_rows

RUNNER = Path(__file__).parent / "js" / "replay_runner.js"
SCRIPT = Path(__file__).parents[1] / "src" / "mcp_trust" / "replay" / "static" / "replay.js"
ROWS = synthetic_rows(servers=600, weeks=20)
# Every week's numbers are compared; the lists behind them in these weeks.
OPENED = [0, 9, 18, 19]


@pytest.fixture(scope="module")
def site(tmp_path_factory: pytest.TempPathFactory) -> Path:
    folder = tmp_path_factory.mktemp("replay")
    write_history(ROWS, SYNTHETIC_META, folder / "history")
    write_page(folder / "history", folder / "site")
    return folder / "site"


def shown(site: Path) -> Any:
    node = shutil.which("node")
    assert node, "node is required to test the page's script"
    command = [node, str(RUNNER), str(site), json.dumps(OPENED)]
    done = subprocess.run(command, capture_output=True, text=True, timeout=120, check=False)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


def expected(site: Path) -> list[tuple[datetime, dict[str, Any]]]:
    """Every week's end and what it must show, counted from when servers arrived and left."""
    history = json.loads((site / "boom" / "history.json").read_text(encoding="utf-8"))
    times = [datetime.fromisoformat(frame["t"]) for frame in history["frames"]]
    named = [group["id"] for group in history["groups"][:-1]]
    lives = build_lives(ROWS, times[-1]).lives
    weeks = []
    for k, now in enumerate(times):
        before = times[k - 1] if k else None

        def fresh(moment: datetime | None, now: Any = now, before: Any = before) -> bool:
            return moment is not None and moment <= now and (before is None or moment > before)

        groups = {name: ([], [], []) for name in [*named, None]}
        for life in lives:
            publisher = publisher_of(life.name)
            present, arrived, left = groups[publisher if publisher in named else None]
            if life.birth <= now and (life.departure is None or life.departure > now):
                present.append(life.name)
            if fresh(life.birth):
                arrived.append(life.name)
            if fresh(life.departure):
                left.append(life.name)
        weeks.append((now, groups))
    return weeks


def day(moment: datetime) -> str:
    return f"{moment:%b} {moment.day}, {moment.year}"


def check(site: Path) -> None:
    weeks = expected(site)
    pages = shown(site)
    assert len(pages) == len(weeks) > max(OPENED)
    lists = 0
    for k, (page, (now, groups)) in enumerate(zip(pages, weeks, strict=True)):
        partial = f"{day(now)}, {now:%H:%M} (partial week, the time of the read)"
        assert page["text"][0] == (partial if k == len(weeks) - 1 else f"Sunday {day(now)}, 00:00")
        lengths = {name: [len(part) for part in parts] for name, parts in groups.items()}
        assert page["total"] == [sum(column) for column in zip(*lengths.values(), strict=True)], k
        for kind, opened in enumerate(page["headline"], start=1):
            everyone = [name for parts in groups.values() for name in parts[kind]]
            assert sorted(opened["names"]) == sorted(everyone), (k, kind)
            assert int(opened["title"].split()[0].replace(",", "")) == len(everyone)
        assert len(page["headline"]) == (2 if k in OPENED else 0)
        others = {publisher_of(name) for name in groups[None][0]}
        for row in page["rows"]:
            if row["label"].startswith("Other publishers ("):
                assert row["label"] == f"Other publishers ({len(others):,}), together", k
                if row["opened"] and row["opened"][0]:
                    assert f" from {len(others):,} other publishers," in row["opened"][0]["title"]
        rows = {
            None if row["label"].startswith("Other publishers (") else row["label"]: row
            for row in page["rows"]
        }
        assert len(rows) == len(page["rows"])
        assert {name: row["numbers"] for name, row in rows.items()} == {
            name: counts for name, counts in lengths.items() if any(counts)
        }, k
        listed = [row["numbers"][0] for row in page["rows"]]
        assert listed == sorted(listed, reverse=True), k
        for name, row in rows.items():
            for kind, opened in enumerate(row["opened"]):
                if opened is None:
                    assert row["numbers"][kind] == 0
                    continue
                lists += 1
                count = re.match(r"([\d,]+) servers ", opened["title"])
                assert count and int(count[1].replace(",", "")) == row["numbers"][kind]
                if name is None and kind == 0:
                    assert opened["names"] == []  # The page says where to find them instead.
                else:
                    assert sorted(opened["names"]) == sorted(groups[name][kind]), (k, name, kind)
    assert lists > 100
    # The totals were compared with the rows above.
    (first, *_), (last, *_) = pages[0]["total"], pages[-1]["total"]
    start, before, end = weeks[0][0], weeks[-2][0], weeks[-1][0]
    span = f"From {first:,} servers on {day(start)} to {last:,} on {day(end)}."
    hours = f"{(end - before).days} days and {(end - before).seconds // 3600} hours."
    assert page["text"][1] == span and page["text"][2].endswith(f" covers only {hours}")


def test_the_page_matches_the_rows(site: Path) -> None:
    check(site)


@pytest.mark.parametrize(
    ("right", "wrong"),
    [
        ("(d < 0 || d > k0)", "(d < 0 || d >= k0)"),
        ("run += g.a[j] - g.d[j]", "run += g.a[j] + g.d[j]"),
        ("b <= k0", "b < k0"),
        ("make('span', 'zero', '0')", "make('span', 'zero', '1')"),
        ("cell.zero.hidden = v !== 0", "cell.zero.hidden = true"),
        ("H.other_publishers[k])}), together", "H.publishers[k])}), together"),
        ("openRows('arrived', null, b)", "openRows('left', null, b)"),
        ("C[y][k] - C[x][k]", "C[x][k] - C[y][k]"),
        ("H.total.c[0])} servers on", "H.total.c[1])} servers on"),
        ("Math.floor(hours / 24)", "Math.ceil(hours / 24)"),
        ("Sunday ${day(f.t)}", "Sunday ${day(H.frames[0].t)}"),
        ("${fmt(v)} ${wording", "${fmt(v + 1)} ${wording"),
    ],
)
def test_a_planted_mistake_is_noticed(right: str, wrong: str, site: Path, tmp_path: Path) -> None:
    script = SCRIPT.read_text(encoding="utf-8")
    assert script.count(right) == 1
    copy = tmp_path / "site"
    shutil.copytree(site, copy)
    (copy / "boom" / "replay.js").write_text(script.replace(right, wrong), encoding="utf-8")
    with pytest.raises(AssertionError):
        check(copy)
