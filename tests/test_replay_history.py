"""Registry history and comparison on synthetic rows."""

from __future__ import annotations

import random
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from mcp_trust.replay.compare import Check, compare
from mcp_trust.replay.history import (
    HistoryError,
    Series,
    build_history,
    build_lives,
    check_balance,
    count_at,
    frame_times,
    parse_time,
)

META = {
    "complete": True,
    "schema": 3,
    "stop_reason": "end",
    "started_at": "2026-03-04T12:00:00Z",
    "ended_at": "2026-03-04T12:20:00Z",
    "pages": 3,
    "rows": 1,
}
_started = parse_time(META["started_at"])
assert _started is not None
AS_OF: datetime = _started


def row(
    name: str,
    published: str | None,
    version: str = "1.0.0",
    status: str | None = "active",
    changed: str | None = None,
    updated: str | None = None,
) -> dict[str, Any]:
    return {
        "name": name,
        "version": version,
        "published": published,
        "updated": updated,
        "status": status,
        "status_changed": changed,
        "latest": True,
        "kinds": [],
        "transports": [],
    }


def history(rows: list[dict[str, Any]]) -> dict[str, Any]:
    return build_history(rows, META)


def test_sunday_boundaries_and_partial_last_frame() -> None:
    first = datetime(2025, 9, 10, 8, 0, tzinfo=UTC)  # Wednesday
    frames = frame_times(first, AS_OF)
    assert frames[0][0] == datetime(2025, 9, 14, tzinfo=UTC)
    assert all(t.weekday() == 6 and (t.hour, t.minute) == (0, 0) for t, p in frames if not p)
    assert frames[-1] == (AS_OF, True)
    sunday = datetime(2025, 9, 14, tzinfo=UTC)
    assert frame_times(sunday, AS_OF)[0][0] == sunday


def test_birth_on_a_boundary_belongs_to_the_week_that_ends_there() -> None:
    h = history([row("a/x", "2025-09-14T00:00:00Z"), row("a/y", "2025-09-14T00:00:01Z")])
    assert h["total"]["a"][:2] == [1, 1] and h["total"]["c"][:2] == [1, 2]


def test_balance_holds_for_every_pair_on_random_data() -> None:
    rng = random.Random(7)
    base = datetime(2025, 9, 1, tzinfo=UTC)
    rows: list[dict[str, Any]] = []
    for i in range(400):
        born = base + timedelta(hours=rng.randrange(0, 24 * 150))
        r = row(f"p{i % 17}/s{i}", born.strftime("%Y-%m-%dT%H:%M:%SZ"))
        if rng.random() < 0.3:
            gone = born + timedelta(hours=rng.randrange(-5, 24 * 60))
            r["status"] = "deleted"
            r["status_changed"] = gone.strftime("%Y-%m-%dT%H:%M:%SZ")
        rows.append(r)
    h = history(rows)
    c, a, d = h["total"]["c"], h["total"]["a"], h["total"]["d"]
    for i in range(len(c)):
        for j in range(i + 1, len(c)):
            assert c[j] == c[i] + sum(a[i + 1 : j + 1]) - sum(d[i + 1 : j + 1])
    assert c[-1] == count_at(build_lives(rows, AS_OF).lives, AS_OF)


def test_check_balance_catches_a_broken_series() -> None:
    check_balance(Series([2, 1, 0], [0, 0, 1], [2, 3, 2]))
    with pytest.raises(HistoryError, match="balance"):
        check_balance(Series([2, 1, 0], [0, 0, 1], [2, 3, 3]))
    with pytest.raises(HistoryError, match="first frame"):
        check_balance(Series([2], [0], [3]))


def test_server_leaves_only_when_every_version_is_deleted() -> None:
    rows = [
        row("a/x", "2026-01-01T00:00:00Z", "1", "deleted", "2026-02-01T00:00:00Z"),
        row("a/x", "2026-01-02T00:00:00Z", "2", "active"),
        row("a/y", "2026-01-01T00:00:00Z", "1", "deleted", "2026-02-01T00:00:00Z"),
        row("a/y", "2026-01-05T00:00:00Z", "2", "deleted", "2026-02-10T00:00:00Z"),
    ]
    lives = {x.name: x for x in build_lives(rows, AS_OF).lives}
    assert lives["a/x"].departure is None and lives["a/x"].versions == 2
    assert lives["a/y"].departure == datetime(2026, 2, 10, tzinfo=UTC)
    assert lives["a/y"].birth == datetime(2026, 1, 1, tzinfo=UTC)


def test_two_versions_with_the_same_date_make_one_server() -> None:
    rows = [row("a/x", "2026-01-01T00:00:00Z", "1"), row("a/x", "2026-01-01T00:00:00Z", "2")]
    h = history(rows)
    assert h["servers"] == 1 and h["total"]["c"][-1] == 1


def test_deleted_without_a_time_uses_update_time_or_is_set_aside() -> None:
    rows = [
        row("a/est", "2026-01-01T00:00:00Z", status="deleted", updated="2026-01-20T00:00:00Z"),
        row("a/none", "2026-01-01T00:00:00Z", status="deleted"),
        row("a/ok", "2026-01-01T00:00:00Z"),
    ]
    built = build_lives(rows, AS_OF)
    names = {x.name: x for x in built.lives}
    assert names["a/est"].departure_estimated and "a/none" not in names
    assert built.notes["deleted_servers_without_usable_time"] == 1
    assert history(rows)["total"]["c"][-1] == 1


def test_odd_dates_are_set_aside_and_counted() -> None:
    rows = [
        row("a/none", None),
        row("a/junk", "yesterday"),
        row("a/naive", "2026-01-01T00:00:00"),
        row("a/future", "2027-01-01T00:00:00Z"),
        row("a/ancient", "1970-01-01T00:00:00Z"),
        row("a/back", "2026-02-01T00:00:00Z", status="deleted", changed="2026-01-01T00:00:00Z"),
        row("a/fine", "2026-01-01T00:00:00+02:00"),
    ]
    built = build_lives(rows, AS_OF)
    names = {x.name: x for x in built.lives}
    assert set(names) == {"a/back", "a/fine"}
    assert names["a/back"].departure == names["a/back"].birth
    assert built.notes["servers_without_usable_publish_time"] == 5
    assert names["a/fine"].birth == datetime(2025, 12, 31, 22, tzinfo=UTC)
    assert history(rows)["notes"]["departure_before_birth_set_to_birth"] == 1


def test_any_deletion_stamped_after_the_read_began_keeps_the_server_listed() -> None:
    rows = [
        row("a/far", "2026-01-01T00:00:00Z", status="deleted", changed="2030-01-01T00:00:00Z"),
        row("a/just", "2026-01-01T00:00:00Z", status="deleted", changed="2026-03-04T12:20:00.4Z"),
        row("a/ok", "2026-01-01T00:00:00Z"),
    ]
    h = build_history(rows, META)  # the read ended 12:20:00
    assert h["listed_at_read"] == 3 and h["servers"] == 3
    assert h["notes"]["deletions_after_read_start_kept_listed"] == 2


def test_missing_status_counts_as_listed_with_a_note() -> None:
    built = build_lives([row("a/x", "2026-01-01T00:00:00Z", status=None)], AS_OF)
    assert built.lives[0].departure is None
    assert built.notes["versions_without_status_counted_as_listed"] == 1


def test_duplicates_rows_without_names_and_markup_names() -> None:
    rows = [
        row("a/x", "2026-01-01T00:00:00Z"),
        row("a/x", "2026-01-01T00:00:00Z"),
        {"name": None, "version": "1"},
        {"version": "1"},
        row("<img src=x onerror=alert(1)>/<b>", "2026-01-01T00:00:00Z"),
    ]
    built = build_lives(rows, AS_OF)
    assert (
        built.notes["duplicate_versions"] == 1 and built.notes["rows_without_name_or_version"] == 2
    )
    assert len(built.lives) == 2
    h = history(rows)
    assert any(g["id"].startswith("<img") for g in h["groups"])


def test_incomplete_or_empty_reads_make_no_history() -> None:
    for meta in ({**META, "complete": False}, {**META, "complete": 1}, {**META, "complete": None}):
        with pytest.raises(HistoryError, match="complete"):
            build_history([row("a/x", "2026-01-01T00:00:00Z")], meta)
    with pytest.raises(HistoryError, match="usable publish time"):
        history([row("a/x", None)])
    with pytest.raises(HistoryError):
        history([])
    with pytest.raises(HistoryError, match="start time"):
        build_history([row("a/x", "2026-01-01T00:00:00Z")], {**META, "started_at": "soon"})


def test_top_publishers_and_everyone_else_add_up() -> None:
    rows = [
        row(f"p{i}/s{j}", "2026-01-01T00:00:00Z") for i in range(230) for j in range(1 + (i % 3))
    ]
    h = history(rows)
    assert len(h["groups"]) == 201 and h["groups"][-1]["id"] == "(everyone else)"
    assert h["other_publishers"][-1] == 30 and h["publishers"][-1] == 230
    assert sum(g["servers"] for g in h["groups"]) == h["servers"]
    assert [sum(g["a"][k] for g in h["groups"]) for k in range(len(h["frames"]))] == h["total"]["a"]


def test_compare_counts_the_instant_and_refuses_truncated_reads() -> None:
    rows = [row(f"a/s{i}", f"2026-01-{i + 1:02d}T00:00:00Z") for i in range(10)]
    check = Check("jan 5", datetime(2026, 1, 5, 12, tzinfo=UTC), 5, "test")
    (res,) = compare(rows, META, [check])
    assert res.ours == 5 and res.within and res.difference == 0
    (off,) = compare(rows, META, [Check("jan 5", check.instant, 4, "test")])
    assert not off.within and off.difference == pytest.approx(0.25)
    with pytest.raises(HistoryError, match="complete"):
        compare(rows, {**META, "complete": False}, [check])
    with pytest.raises(HistoryError, match="outside"):
        compare(rows, META, [Check("early", datetime(2025, 6, 1, tzinfo=UTC), 5, "t")])
    with pytest.raises(HistoryError, match="positive"):
        compare(rows, META, [Check("zero", check.instant, 0, "t")])


def test_deleted_while_the_read_runs_stays_listed_then() -> None:
    meta = {**META, "started_at": "2026-03-04T12:00:00Z"}
    rows = [
        row("a/x", "2025-09-10T00:00:00Z", status="deleted", changed="2026-03-04T12:10:00Z"),
        row("a/y", "2025-09-10T00:00:00Z"),
    ]
    h = build_history(rows, meta)
    assert h["total"]["c"][-1] == 2 and h["notes"]["deletions_after_read_start_kept_listed"] == 1
    (res,) = compare(rows, meta, [Check("t", datetime(2026, 3, 4, 12, tzinfo=UTC), 2, "t")])
    assert res.ours == 2


def test_version_status_and_skipped_notes_count_versions_and_entries() -> None:
    rows = [row("a/x", "2026-01-01T00:00:00Z", str(v), status=None) for v in range(5)]
    h = build_history(rows, {**META, "skipped_entries": 99})
    assert h["notes"]["versions_without_status_counted_as_listed"] == 5
    assert h["notes"]["registry_entries_skipped_by_the_reader"] == 99


def test_a_read_in_an_old_format_or_cut_short_makes_no_history_and_no_comparison() -> None:
    rows = [row("a/x", "2026-01-01T00:00:00Z")]
    check = Check("t", datetime(2026, 2, 1, tzinfo=UTC), 1, "t")
    for change in ({"schema": 2}, {"schema": True}, {"schema": None}, {"stop_reason": "page_cap"}):
        with pytest.raises(HistoryError):
            build_history(rows, {**META, **change})
        with pytest.raises(HistoryError):
            compare(rows, {**META, **change}, [check])


def test_names_first_published_while_the_read_ran_have_their_own_note() -> None:
    rows = [
        row("a/now", "2026-03-04T12:10:00Z"),
        row("a/never", "yesterday"),
        row("a/ok", "2026-01-01T00:00:00Z"),
    ]
    notes = build_history(rows, META)["notes"]
    assert notes["servers_published_during_the_read"] == 1
    assert notes["servers_without_usable_publish_time"] == 1
    assert notes["version_dates_during_the_read_ignored"] == 1


def test_a_server_that_came_back_after_a_gap_is_counted_in_the_notes() -> None:
    rows = [
        row("a/back", "2026-01-01T00:00:00Z", "1", "deleted", "2026-01-10T00:00:00Z"),
        row("a/back", "2026-02-01T00:00:00Z", "2"),
        row("a/steady", "2026-01-01T00:00:00Z", "1", "deleted", "2026-02-10T00:00:00Z"),
        row("a/steady", "2026-02-01T00:00:00Z", "2"),
    ]
    h = build_history(rows, META)
    assert h["notes"]["servers_listed_through_a_gap_with_every_version_deleted"] == 1
    assert h["servers"] == 2 and h["listed_at_read"] == 2 == h["total"]["c"][-1]


def test_a_name_that_left_twice_is_still_counted_once_for_its_gap() -> None:
    rows = [
        row("a/twice", "2026-01-01T00:00:00Z", "1", "deleted", "2026-01-10T00:00:00Z"),
        row("a/twice", "2026-02-01T00:00:00Z", "2", "deleted", "2026-02-10T00:00:00Z"),
        row("a/twice", "2026-03-01T00:00:00Z", "3", "deleted", "2026-03-02T00:00:00Z"),
        row("a/once", "2026-01-01T00:00:00Z", "1", "deleted", "2026-01-10T00:00:00Z"),
        row("a/once", "2026-02-01T00:00:00Z", "2", "deleted", "2026-02-10T00:00:00Z"),
        row("a/none", "2026-01-01T00:00:00Z", "1", "deleted", "2026-01-10T00:00:00Z"),
    ]
    h = build_history(rows, META)
    assert h["notes"]["servers_listed_through_a_gap_with_every_version_deleted"] == 2
    assert h["listed_at_read"] == 0


def test_published_during_the_read_is_limited_by_the_end_of_the_read() -> None:
    rows = [
        row("a/ok", "2026-01-01T00:00:00Z"),
        row("a/soon", "2026-03-04T12:10:00Z"),
        row("a/late", "2026-03-04T14:00:00Z"),
    ]
    notes = build_history(rows, META)["notes"]  # read ended 12:20
    assert notes["servers_published_during_the_read"] == 1
    assert notes["servers_without_usable_publish_time"] == 1


def test_servers_and_listed_at_read_differ_when_names_have_left() -> None:
    rows = [
        row("a/x", "2026-01-01T00:00:00Z"),
        row("a/y", "2026-01-01T00:00:00Z", status="deleted", changed="2026-02-01T00:00:00Z"),
    ]
    h = build_history(rows, META)
    assert (h["servers"], h["listed_at_read"]) == (2, 1)


def test_comparison_states_its_unit_and_does_not_confirm_the_other() -> None:
    rows = [row("a/x", "2026-01-01T00:00:00Z")]
    (res,) = compare(rows, META, [Check("t", datetime(2026, 2, 1, tzinfo=UTC), 1, "t")])
    assert "distinct server names" in res.our_unit and res.notes == {}
    assert res.check.their_unit == "unit not confirmed"


def test_every_weeks_largest_publishers_are_named_and_counted_per_week(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from mcp_trust.replay import history as module

    monkeypatch.setattr(module, "TOP_PUBLISHERS", 3)
    monkeypatch.setattr(module, "WEEKLY_TOP", 2)
    rows: list[dict[str, Any]] = []
    start = datetime(2026, 1, 4, tzinfo=UTC)  # a Sunday
    for week in range(12):
        when = (start + timedelta(weeks=week, hours=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
        gone = (start + timedelta(weeks=week + 1, hours=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
        for f in range(10):
            rows.append(row(f"fill{f}/s{week}", when))
        for n in range(30):
            rows.append(row(f"burst{week}/s{n}", when, status="deleted", changed=gone))
    meta = {**META, "started_at": "2026-04-30T00:00:00Z", "ended_at": "2026-04-30T00:10:00Z"}
    h = build_history(rows, meta)
    lives = build_lives(rows, parse_time(meta["started_at"]) or AS_OF).lives
    times = [parse_time(f["t"]) for f in h["frames"]]
    named = {g["id"]: g for g in h["groups"][:-1]}
    for k, moment in enumerate(times):
        assert moment is not None
        direct: dict[str, int] = {}
        for life in lives:
            if life.birth <= moment and (life.departure is None or life.departure > moment):
                pub = life.name.split("/")[0]
                direct[pub] = direct.get(pub, 0) + 1
        top2 = sorted(direct.values(), reverse=True)[:2]
        for pub, count in direct.items():
            if count >= top2[-1]:
                assert pub in named, (k, pub)
        for pub, g in named.items():
            assert sum(g["a"][: k + 1]) - sum(g["d"][: k + 1]) == direct.get(pub, 0)
        assert h["publishers"][k] == len(direct)
        listed_named = sum(1 for pub in named if direct.get(pub, 0) > 0)
        assert h["other_publishers"][k] == len(direct) - listed_named
