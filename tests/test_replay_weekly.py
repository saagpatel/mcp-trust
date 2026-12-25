"""The weekly job on a fake registry: dated copies, truncation and the diff."""

from __future__ import annotations

import json
import os
import shlex
import shutil
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from mcp_trust.replay.collector import baseline, collect, earlier_copies
from mcp_trust.replay.compare import Check
from mcp_trust.replay.fetcher import CollectError, Transient
from mcp_trust.replay.history import HistoryError
from mcp_trust.replay.snapshot import read_run
from mcp_trust.replay.weekly import diff_runs, render_changes, run_weekly

REG = "https://registry.example.test"
CHECK = Check("jan 20", datetime(2026, 1, 20, tzinfo=UTC), 2, "test")


def entry(name: str, version: str = "1.0.0", status: str = "active", at: str = "2026-01-10") -> Any:
    return {
        "server": {"name": name, "version": version},
        "_meta": {
            "io.modelcontextprotocol.registry/official": {
                "status": status,
                "publishedAt": f"{at}T00:00:00Z",
                "updatedAt": f"{at}T00:00:00Z",
                "statusChangedAt": f"{at}T00:00:00Z",
                "isLatest": True,
            }
        },
    }


def fake(entries: list[Any], fail_after: int | None = None) -> Any:
    calls = {"n": 0}

    def fetch(url: str) -> Any:
        calls["n"] += 1
        if fail_after is not None and calls["n"] > fail_after:
            raise Transient("http 503")
        index = int(url.split("cursor=c")[1]) if "cursor=c" in url else 0
        chunk = entries[index * 2 : index * 2 + 2]
        body: dict[str, Any] = {"servers": chunk, "metadata": {}}
        if (index + 1) * 2 < len(entries):
            body["metadata"]["nextCursor"] = f"c{index + 1}"
        return body

    return fetch


def at(moment: str) -> Any:
    return lambda: datetime.fromisoformat(moment)


def read(tmp: Path, entries: list[Any], start: str) -> Path:
    out = collect(
        tmp, fetch=fake(entries), registry_url=REG, pause=0, sleep=lambda _s: None, now=at(start)
    )
    assert out.complete
    return out.run_dir


FIRST = [entry("a/one"), entry("a/two"), entry("b/three"), entry("c/four", status="deleted")]
SECOND = [
    entry("a/one"),
    entry("a/two", status="deleted", at="2026-02-01"),
    entry("b/three"),
    entry("b/five", at="2026-02-02"),
    entry("b/six", at="2026-02-03"),
    entry("c/four", status="deleted"),
    entry("c/four", "2.0.0", at="2026-02-03"),
]
LATER = datetime(2099, 1, 1, tzinfo=UTC)
T1, T2 = "2026-01-15T00:00:00+00:00", "2026-02-05T00:00:00+00:00"


def weekly(tmp: Path, entries: list[Any], start: str, **kw: Any) -> int:
    return run_weekly(
        tmp,
        [CHECK],
        fetch=fake(entries, **kw),
        registry_url=REG,
        pause=0,
        sleep=lambda _s: None,
        now=at(start),
    )


def test_diff_counts_arrivals_departures_and_publishers(tmp_path: Path) -> None:
    old = read_run(read(tmp_path, FIRST, T1))
    new = read_run(read(tmp_path, SECOND, T2))
    changes = diff_runs(old, new)
    assert (changes.listed_old, changes.listed_new) == (3, 5)
    assert (changes.arrived, changes.left) == (3, 1)
    # a/two is stamped as published on Feb 1 in the second read, so four versions fall in the window
    assert changes.new_versions == 4 and changes.newly_deleted_versions == 1
    assert changes.gainers[0] == ("b", 2) and changes.losers[0] == ("a", -1)
    text = render_changes(changes)
    assert "+1" in text and "one name leaving and one arriving" in text


def test_diff_refuses_wrong_order_and_incomplete(tmp_path: Path) -> None:
    old = read_run(read(tmp_path, FIRST, T1))
    new = read_run(read(tmp_path, SECOND, T2))
    with pytest.raises(HistoryError, match="before"):
        diff_runs(new, old)
    with pytest.raises(HistoryError, match="before"):
        diff_runs(old, old)
    broken = type(new)({**new.meta, "complete": False}, new.rows)
    with pytest.raises(HistoryError, match="complete"):
        diff_runs(old, broken)


def test_weekly_writes_history_comparison_and_changes(tmp_path: Path) -> None:
    assert weekly(tmp_path, FIRST, T1) == 0
    assert weekly(tmp_path, SECOND, T2) == 0
    assert len(list(tmp_path.glob("registry-*/rows.jsonl.gz"))) == 2
    newest = sorted(tmp_path.glob("registry-*"))[-1]
    assert (newest / "history" / "history.json").exists()
    comparison = json.loads((newest / "history" / "comparison.json").read_text())
    assert comparison[0]["label"] == "jan 20"
    assert (
        comparison[0]["their_unit"] == "unit not confirmed"
        and "distinct" in comparison[0]["our_unit"]
    )
    _, changes = sorted(tmp_path.glob("changes-*.md"))
    assert "Servers listed" in changes.read_text()


def test_truncated_read_is_marked_and_never_compared(tmp_path: Path) -> None:
    first = read(tmp_path, FIRST, T1)
    assert weekly(tmp_path, SECOND, T2, fail_after=1) == 3
    assert not list(tmp_path.glob("changes-*.md")) and not list(tmp_path.glob("registry-*/history"))
    bad = sorted(tmp_path.glob("registry-*"))[-1]
    assert json.loads((bad / "meta.json").read_text())["complete"] is False
    assert baseline(tmp_path, LATER, REG).folder == first


def test_next_weekly_run_starts_over_and_leaves_an_unfinished_folder_alone(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    leftover = tmp_path / "registry-20260101T000000Z"
    leftover.mkdir()
    (leftover / "rows.jsonl.gz").write_bytes(b"half")
    assert weekly(tmp_path, SECOND, T2) == 0
    assert leftover.exists() and "1 unfinished reads in" in capsys.readouterr().out
    done = [p for p in tmp_path.glob("registry-*") if (p / "meta.json").exists()]
    assert len(done) == 1 and len(read_run(done[0]).rows) == len(SECOND)


def test_a_short_read_is_not_compared_and_the_old_copy_stays_the_baseline(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    servers = [entry(f"a/s{i:03}") for i in range(300)]

    def cut(url: str) -> Any:
        page = fake(servers)(url)
        return {"servers": [], "metadata": {"count": 0}} if "cursor=c40" in url else page

    assert weekly(tmp_path, servers, T1) == 0
    (first,) = tmp_path.glob("registry-*")
    stop = {"registry_url": REG, "pause": 0, "sleep": lambda _s: None}
    assert run_weekly(tmp_path, [CHECK], fetch=cut, now=at(T2), **stop) == 3
    out = capsys.readouterr().out
    assert f"220 of the 300 names in {first.name} are gone" in out and "nothing was compared" in out
    assert len(list(tmp_path.glob("changes-*"))) == 1  # Only that of the first week.
    assert baseline(tmp_path, LATER, REG).folder == first
    # Three of 300 names is still one percent.
    assert weekly(tmp_path, servers[3:], "2026-02-12T00:00:00+00:00") == 0
    _, note = sorted(tmp_path.glob("changes-*"))
    assert "2026-01-15T00:00:00Z" in note.read_text(encoding="utf-8")


def test_weekly_deletes_nothing_it_did_not_make(tmp_path: Path) -> None:
    foreign = tmp_path / "history-latest"
    foreign.mkdir()
    (foreign / "keep.txt").write_text("mine")
    assert weekly(tmp_path, FIRST, T1) == 0
    assert (foreign / "keep.txt").read_text() == "mine"


def _marked(folder: Path, **change: Any) -> Path:
    """Change what a copy says about itself."""
    path = folder / "meta.json"
    path.write_text(json.dumps({**json.loads(path.read_text()), **change}))
    return folder


def test_a_copy_in_the_older_format_is_never_a_baseline(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # A full copy and a short one that the old rules called complete.
    _marked(read(tmp_path, SECOND, T1), schema=3)
    short = _marked(read(tmp_path, FIRST[:1], "2026-01-22T00:00:00+00:00"), schema=3)
    assert len(read_run(short).rows) == 1
    assert weekly(tmp_path, FIRST[:2], T2) == 0
    (note,) = tmp_path.glob("changes-*.md")
    assert "No comparison yet" in note.read_text() and "registry-" not in note.read_text()
    assert "no comparison yet" in capsys.readouterr().out
    # From here on there is a baseline, and a shorter read is refused.
    assert weekly(tmp_path, FIRST[:1], "2026-02-12T00:00:00+00:00") == 3


def test_only_a_copy_of_the_same_registry_is_a_baseline(tmp_path: Path) -> None:
    def week(entries: list[Any], url: str, start: str) -> int:
        stop = {"pause": 0, "sleep": lambda _s: None}
        fetch = fake(entries)
        return run_weekly(tmp_path, [], fetch=fetch, registry_url=url, now=at(start), **stop)

    other = [entry("z/other")]
    assert week(FIRST, REG, T1) == 0
    assert week(other, "https://other.example.test", "2026-01-22T00:00:00+00:00") == 0
    # The same address with a slash at the end is the same registry.
    assert week(SECOND, REG + "/", T2) == 0
    first, second, third = sorted(tmp_path.glob("changes-*.md"))
    assert "No comparison yet" in first.read_text() and "No comparison yet" in second.read_text()
    assert "2026-01-15T00:00:00Z" in third.read_text() and "z" not in third.read_text().split("`")
    assert week(FIRST[:1], REG, "2026-02-12T00:00:00+00:00") == 3


def test_odd_folders_are_no_baseline_and_no_trouble(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    good = read(tmp_path, FIRST, T1)
    text = (good / "meta.json").read_text()
    for day, meta in (
        *(("16", ""), ("17", "[]"), ("18", "[" * 200_000), ("19", '{"complete": true}')),
        *(
            ("20", text.replace("2026-01-15", "soon")),
            ("21", text.replace("2026-01-15", "2027-01-15")),
        ),
    ):
        shutil.copytree(good, tmp_path / f"registry-202601{day}T000000Z")
        (tmp_path / f"registry-202601{day}T000000Z" / "meta.json").write_text(meta)
    (tmp_path / "registry-20260122T000000Z").mkdir()
    (tmp_path / "registry-20260123T000000Z").write_text("a file")
    (tmp_path / "registry-20260124T000000Z").symlink_to(good)
    no_rows = shutil.copytree(good, tmp_path / "registry-20260125T000000Z")
    (no_rows / "rows.jsonl.gz").unlink()
    (no_rows / "rows.jsonl.gz").mkdir()
    # A copy with an older number at the end, and one under a name from the future.
    shutil.copytree(good, tmp_path / f"{good.name}-2")
    shutil.copytree(good, tmp_path / "registry-20990101T000000Z")
    (tmp_path / "registry-notes").mkdir()
    before = datetime.fromisoformat(T2)
    earlier = earlier_copies(tmp_path, before, REG)
    found = [folder.name for folder in earlier.folders]
    assert found == ["registry-20990101T000000Z", no_rows.name, f"{good.name}-2", good.name]
    assert earlier.unreadable == tuple(f"registry-202601{day}T000000Z" for day in (16, 17, 18, 20))
    assert earlier.future == ("registry-20260121T000000Z",)
    (tmp_path / found[0] / "rows.jsonl.gz").write_bytes(b"damaged")
    assert weekly(tmp_path, SECOND, T2) == 0
    out = capsys.readouterr().out
    for name in (*found[:2], *earlier.unreadable):
        assert out.count(f"copy {name} could not be used") == 1
    assert out.count("copy registry-20260121T000000Z is left out: its start is in the future") == 1
    assert f"compared with {found[2]}" in out


@pytest.mark.parametrize("part", ["rows.jsonl.gz", "meta.json"])
def test_a_read_that_no_copy_can_check_is_not_complete(
    part: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert weekly(tmp_path, SECOND, T1) == 0
    (only,) = tmp_path.glob("registry-*")
    (only / part).write_bytes((only / part).read_bytes()[:-20])
    assert weekly(tmp_path, FIRST[:1], T2) == 3
    out = capsys.readouterr().out
    assert "no earlier copy can be read" in out and f"copy {only.name} could not be used" in out
    assert "move what cannot be used to another folder" in out
    # Once it is moved away, the next read starts over.
    only.rename(tmp_path / "moved")
    assert weekly(tmp_path, FIRST, "2026-02-12T00:00:00+00:00") == 0


def test_lost_versions_are_noticed_when_every_name_is_still_there(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    versions = [entry("a/one", f"1.0.{number:03}") for number in range(200)]
    assert weekly(tmp_path, versions, T1) == 0
    assert weekly(tmp_path, versions[:150], T2) == 3
    assert "50 of the 200 versions in registry-" in capsys.readouterr().out
    assert weekly(tmp_path, versions[2:], "2026-02-12T00:00:00+00:00") == 0


def test_a_second_weekly_run_in_the_same_second_leaves_the_first_alone(tmp_path: Path) -> None:
    assert weekly(tmp_path, FIRST, T1) == 0
    before = {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
    with pytest.raises(CollectError, match="exists already"):
        weekly(tmp_path, SECOND, T1)
    assert {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()} == before


def test_the_page_command_uses_the_history_comparison_and_refuses_bad_input(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "registry_history_cli3", Path(__file__).parents[1] / "scripts" / "registry_history.py"
    )
    assert spec and spec.loader
    cli = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cli)
    cli.__dict__["CHECKS"] = (CHECK,)
    assert weekly(tmp_path, SECOND, T2) == 0
    run_dir = sorted(tmp_path.glob("registry-*"))[-1]
    site = tmp_path / "site"
    assert cli.main(["page", "--data", str(run_dir / "history"), "--out", str(site)]) == 0
    html = (site / "boom" / "index.html").read_text()
    assert "unit not confirmed" in html and "distinct server names" in html
    leftover = tmp_path / "site.building-999999999-1"
    leftover.mkdir()
    assert cli.main(["page", "--data", str(run_dir / "history"), "--out", str(site)]) == 5
    captured = capsys.readouterr()
    assert "already exists" in captured.err
    assert "left over from an earlier killed build" in captured.out and leftover.exists()
    assert cli.main(["page", "--data", str(tmp_path), "--out", str(tmp_path / "s2")]) == 5
    assert "build" in capsys.readouterr().err
    monkeypatch.chdir(tmp_path / "site")
    assert cli.main(["page", "--data", str(run_dir / "history"), "--out", "."]) == 5
    assert "current folder" in capsys.readouterr().err
    doc = cli.__doc__ or ""
    assert "page --data HISTORY_DIR --out SITE_DIR\n" in doc and "[--run" not in doc


def test_the_change_note_counts_versions_by_their_own_times_and_marks_names() -> None:
    from mcp_trust.replay.snapshot import Run
    from mcp_trust.replay.weekly import code, visible

    def run(rows: list[dict[str, object]], started: str) -> Run:
        meta = {"complete": True, "schema": 3, "stop_reason": "end", "started_at": started}
        return Run(meta, rows)  # type: ignore[arg-type]

    def row(
        name: str, version: str, status: str, changed: str, published: str
    ) -> dict[str, object]:
        return {
            "name": name,
            "version": version,
            "status": status,
            "status_changed": changed,
            "published": published,
            "updated": changed,
        }

    old_rows = [
        row(f"p/s{i}", "1", "active", "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z")
        for i in range(12)
    ]
    new_rows = [
        row(f"p/s{i}", "1", "deleted", "2026-01-20T00:00:00Z", "2026-01-01T00:00:00Z")
        for i in range(10)
    ] + old_rows[10:]
    changes = diff_runs(
        run(old_rows, "2026-01-10T00:00:00Z"), run(new_rows, "2026-02-01T00:00:00Z")
    )
    assert changes.newly_deleted_versions == 10 and changes.new_versions == 0
    assert visible("a\u202eb\u200dc") == "a<U+202E>b<U+200D>c"
    assert code("x`y") == "``x`y``" and code("`a") == "`` `a ``"
    text = render_changes(type(changes)("a", "b", 1, 2, 3, 4, 5, 6, [("evil\u202e`name", 2)], []))
    assert "<U+202E>" in text and "\u202e" not in text and "``evil<U+202E>`name``" in text


def test_an_unreadable_newest_copy_falls_back_to_the_one_before(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert weekly(tmp_path, FIRST, T1) == 0
    middle = read(tmp_path, SECOND, "2026-01-29T00:00:00+00:00")
    (middle / "rows.jsonl.gz").write_bytes(b"damaged")
    assert weekly(tmp_path, SECOND, "2026-02-12T00:00:00+00:00") == 0
    out = capsys.readouterr().out
    assert f"copy {middle.name} could not be used" in out
    (note,) = tmp_path.glob("changes-registry-20260212*.md")
    assert "2026-01-15T00:00:00Z" in note.read_text()
    assert not list(tmp_path.glob("*.tmp-*"))


def test_the_job_prints_the_comparison_and_names_reads_without_history(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    old = read(tmp_path, FIRST, T1)
    assert (old / "history").exists() is False
    assert weekly(tmp_path, SECOND, T2) == 0
    out = capsys.readouterr().out
    assert "jan 20: ours" in out and "theirs 2" in out
    assert f"complete read {old.name} has no history" in out and "registry_history.py build" in out


def test_the_printed_build_command_can_be_pasted_when_the_folder_has_a_space(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    folder = tmp_path / "Application Support"
    old = read(folder, FIRST, T1)
    assert weekly(folder, SECOND, T2) == 0
    (line,) = [x for x in capsys.readouterr().out.splitlines() if "build one with: " in x]
    command = shlex.split(line.partition("build one with: ")[2])
    assert command == [
        *("uv", "run", "--no-sync", "python", "scripts/registry_history.py", "build"),
        *("--run", str(old), "--out", str(old / "history")),
    ]


def test_an_unfinished_change_note_is_named_and_kept(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    name = "changes-registry-20260101T000000Z.md.tmp-"
    left = tmp_path / f"{name}999999999"
    others = [tmp_path / f"{name}{os.getpid()}", tmp_path / "changes-mine.md.tmp-999999999"]
    others.append(tmp_path / f"{name}0999999999")
    for path in (left, *others):
        path.write_text("half", encoding="utf-8")
    link = tmp_path / f"{name}999999998"
    link.symlink_to(left)
    others.append(link)
    assert weekly(tmp_path, FIRST, T1) == 0
    out = capsys.readouterr().out
    assert f"left over from an earlier killed run, can be deleted by hand: {left}\n" in out
    assert not any(str(path) in out for path in others)
    assert all(path.exists() for path in (left, *others))
