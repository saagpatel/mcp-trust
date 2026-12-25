"""The cause table on recorded receipts, made-up servers and the July baseline."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from mcp_trust.regrade import baseline as bl
from mcp_trust.regrade import cause as cz
from mcp_trust.regrade import harness as h
from mcp_trust.regrade import withheld

FIX = Path(__file__).parent / "fixtures" / "regrade"
RAW = sorted(FIX.glob("raw-*.json"))
NEVER_GRADED = {"made-up-never-ran", "made-up-no-tools"}


def receipt(server: str) -> dict[str, Any]:
    return json.loads((FIX / "recorded" / f"{server}.json").read_text(encoding="utf-8"))


def entry(server: str, label: str) -> dict[str, Any]:
    r = receipt(server)
    return cz.entry_from_run(server, r["runs"][label], input_sha256=r["input_sha256"])


def test_cause_table_for_two_seven_to_three_zero() -> None:
    slugs = [h.load_raw(p)["server_id"] for p in RAW]
    olds = {s: entry(s, "v2_7") for s in slugs}
    news = {s: entry(s, "v3_0") for s in slugs}
    rows = {r["slug"]: r for r in cz.build_table(olds, news)}
    clock = rows["made-up-clock"]
    assert (clock["old_letter"], clock["new_letter"], clock["changed"]) == ("B", "A", True)
    assert "scanner changed from 2.7.0 to 3.0.0 on the same tool list" in clock["cause"]
    assert "resting on missing labels" in clock["cause"]
    ro = rows["made-up-delete-readonly"]
    assert ro["changed"] and "critical findings 0 to 1" in ro["cause"]
    assert rows["made-up-reader"]["changed"] is False
    for slug in NEVER_GRADED:
        r = rows[slug]
        assert r["new_letter"] == r["old_letter"] == h.NOT_TESTED and r["changed"] is None
        assert r["cause"].startswith("Not tested:") and r["new_danger"] is None
    for r in rows.values():
        assert r["cause"]
    assert "| made-up-clock | B | A | 2.10 | 0.00 |" in cz.render_markdown(list(rows.values()))


def test_a_change_without_any_measured_cause_is_an_error() -> None:
    old = entry("made-up-clock", "v2_7")
    new = {**old, "grade": "C", "danger_score": 4.0}
    with pytest.raises(cz.CauseError):
        cz.explain(old, new)
    unknown_input = {**new, "input_sha256": None}
    with pytest.raises(cz.CauseError):
        cz.explain({**old, "input_sha256": None}, unknown_input)


def test_a_bridge_run_separates_tool_changes_from_scanner_changes() -> None:
    old = entry("made-up-clock", "v2_7")
    old = {**old, "input_sha256": None}
    bridge = entry("made-up-clock", "v2_7")
    new = entry("made-up-clock", "v3_0")
    text = cz.explain(old, new, bridge)
    assert "scanner changed from 2.7.0 to 3.0.0 on the same list" in text
    assert "tool list changed" not in text
    no_bridge = cz.explain(old, new)
    assert "cannot be told apart" in no_bridge


def july_entries() -> dict[str, dict[str, Any]]:
    data = json.loads(bl.BASELINE_PATH.read_text(encoding="utf-8"))
    return {s["slug"]: cz.entry_from_baseline(s) for s in data["servers"]}


def fresh(olds: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {k: {**copy.deepcopy(v), "input_sha256": "f" * 64} for k, v in olds.items()}


def test_without_a_fresh_result_the_july_letter_is_never_shown_as_new() -> None:
    olds = july_entries()
    rows = cz.build_table(olds, {}, reasons=cz.policy_reasons())
    assert len(rows) == 23
    for r in rows:
        assert r["new_letter"] == h.NOT_TESTED and r["changed"] is None
        assert r["old_letter"] in {"A", "B", "C", "D", "F"}
        assert r["cause"].startswith("Not tested:")
    archived = next(r for r in rows if r["slug"] == "mcp-archived-sqlite")
    assert "archived upstream, unsupported" in archived["cause"]
    assert "credentials" not in archived["cause"]
    assert (
        "needs credentials"
        in next(r for r in rows if r["slug"] == "mcp-archived-brave-search")["cause"]
    )


def test_unchanged_july_results_show_no_change_and_changed_ones_need_a_cause() -> None:
    olds = july_entries()
    same = cz.build_table(olds, fresh(olds))
    assert {r["cause"] for r in same} == {"No change."}
    moved = fresh(olds)
    victim = "mcp-reference-time"
    moved[victim]["dimensions"]["file_access"] = 6.0
    moved[victim]["danger_score"] = 7.4
    moved[victim]["grade"] = "D"
    with pytest.raises(cz.CauseError):
        cz.build_table(olds, moved)
    moved[victim]["scanner_version"] = "3.0.0"
    row = next(r for r in cz.build_table(olds, moved) if r["slug"] == victim)
    assert row["changed"] and "2.4.0 to 3.0.0" in row["cause"] and "file access" in row["cause"]


def test_policy_reasons_cover_the_nine_excluded_entries() -> None:
    reasons = cz.policy_reasons()
    assert len(reasons) == 9 and all(reasons.values())


def test_withheld_entries_never_get_a_row() -> None:
    old = entry("made-up-clock", "v2_7")
    with pytest.raises(cz.CauseError, match="withheld"):
        cz.row(old, old, slug=sorted(withheld.withheld_slugs())[0])


def test_a_bridge_that_does_not_match_is_an_error_not_ignored() -> None:
    old = entry("made-up-clock", "v2_7")
    new = entry("made-up-clock", "v3_0")
    same_engine = {**old, "grade": "C", "danger_score": 4.5}
    with pytest.raises(cz.CauseError, match="bridge"):
        cz.explain(old, same_engine, old)
    wrong_version = {**old, "scanner_version": "2.4.0"}
    with pytest.raises(cz.CauseError, match="bridge"):
        cz.explain(old, new, wrong_version)
    other_list = {**old, "input_sha256": "0" * 64}
    with pytest.raises(cz.CauseError, match="bridge"):
        cz.explain(old, new, other_list)


def test_a_rounded_score_is_not_a_change() -> None:
    old = {**entry("made-up-reader", "v2_7"), "danger_score": 1.2, "scanner_version": "2.4.0"}
    new = {**entry("made-up-reader", "v2_7"), "danger_score": 1.2004, "scanner_version": "2.4.0"}
    assert cz.explain(old, new) == "No change."
    old5 = {**old, "danger_score": 5.15}
    new5 = {**new, "danger_score": 5.145}
    assert cz.explain(old5, new5) == "No change."


def test_unusable_results_are_not_tested_rows() -> None:
    old = entry("made-up-clock", "v2_7")
    for bad in (float("nan"), None, "3", True):
        new = {**entry("made-up-clock", "v3_0"), "danger_score": bad}
        r = cz.row(old, new, slug="made-up-clock")
        assert r["new_letter"] == h.NOT_TESTED and r["changed"] is None
    no_hash = {**entry("made-up-clock", "v3_0"), "input_sha256": None}
    with pytest.raises(cz.CauseError, match="hash"):
        cz.row(old, no_hash, slug="made-up-clock")
    with pytest.raises(cz.CauseError, match="no tools"):
        cz.entry_from_baseline({"slug": "x", "tool_count": 0})


def test_markdown_cells_cannot_forge_rows_or_html() -> None:
    row = {
        "slug": "a|b",
        "old_letter": "B",
        "new_letter": "A",
        "old_danger": 2.1,
        "new_danger": 0.0,
        "cause": "x |\n| forged | F | A | 9.00 | 0.00 | <img src=x onerror=alert(1)>",
    }
    text = cz.render_markdown([row])
    assert len(text.strip().split("\n")) == 3
    assert "<img" not in text and "a\\|b" in text
