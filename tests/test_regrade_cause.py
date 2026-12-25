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

FIX = Path(__file__).parent / "fixtures" / "regrade"
RAW = sorted(FIX.glob("raw-*.json"))
NEVER_GRADED = {"made-up-never-ran", "made-up-no-tools"}


def receipt(server: str) -> dict[str, Any]:
    return json.loads((FIX / "receipts" / f"{server}.json").read_text(encoding="utf-8"))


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
    same = cz.build_table(olds, copy.deepcopy(olds))
    assert {r["cause"] for r in same} == {"No change."}
    moved = copy.deepcopy(olds)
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
