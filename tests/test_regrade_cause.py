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
    return cz.entry_from_receipt(receipt(server), label, slug=server)


def calibrated(e: dict[str, Any]) -> dict[str, Any]:
    """The same numbers treated as calibrated, to test the cause text itself."""
    return {**e, "calibrated": True}


def test_cause_table_shows_three_point_scanner_letters_as_not_comparable() -> None:
    slugs = [h.load_raw(p)["server_id"] for p in RAW]
    olds = {s: entry(s, "v2_7") for s in slugs}
    news = {s: entry(s, "v3_0") for s in slugs}
    rows = {r["slug"]: r for r in cz.build_table(olds, news)}
    clock = rows["made-up-clock"]
    assert (clock["old_letter"], clock["new_letter"], clock["changed"]) == (
        "B",
        cz.NOT_COMPARABLE,
        None,
    )
    assert clock["new_danger"] is None and "not calibrated" in clock["cause"]
    assert rows["made-up-reader"]["new_letter"] == cz.NOT_COMPARABLE
    for slug in NEVER_GRADED:
        r = rows[slug]
        assert r["new_letter"] == r["old_letter"] == h.NOT_TESTED and r["changed"] is None
        assert r["cause"].startswith("Not tested:") and r["new_danger"] is None
    text = cz.render_markdown(list(rows.values()))
    assert text.startswith("**Not for publication.**")
    assert "| made-up-clock | B | not comparable | 2.10 | - |" in text
    assert "6.12" not in text and "1.08" not in text  # the 3.x numbers stay in the receipts


def test_cause_text_names_the_measured_changes_between_calibrated_results() -> None:
    old, new = entry("made-up-clock", "v2_7"), calibrated(entry("made-up-clock", "v3_0"))
    row = cz.row(old, new, slug="made-up-clock")
    assert (row["old_letter"], row["new_letter"], row["changed"]) == ("B", "A", True)
    assert "scanner changed from 2.7.0 to 3.0.0 on the same tool list" in row["cause"]
    assert "resting on missing labels" in row["cause"]
    ro = cz.row(
        entry("made-up-delete-readonly", "v2_7"),
        calibrated(entry("made-up-delete-readonly", "v3_0")),
        slug="made-up-delete-readonly",
    )
    assert ro["changed"] and "critical findings 0 to 1" in ro["cause"]
    same = cz.row(
        entry("made-up-reader", "v2_7"), entry("made-up-reader", "v2_7"), slug="made-up-reader"
    )
    assert same["changed"] is False and same["cause"] == "Same letter and score."


def test_a_change_without_any_measured_cause_is_an_error() -> None:
    old = entry("made-up-clock", "v2_7")
    new = {**old, "grade": "C", "danger_score": 4.0}
    with pytest.raises(cz.CauseError):
        cz.explain(old, new)
    unknown_input = {**new, "input_sha256": None}
    with pytest.raises(cz.CauseError):
        cz.explain({**old, "input_sha256": None}, unknown_input)


def test_a_bridge_run_separates_tool_changes_from_scanner_changes() -> None:
    old = {**entry("made-up-clock", "v2_7"), "input_sha256": None}
    bridge = entry("made-up-clock", "v2_7")
    new = calibrated(entry("made-up-clock", "v3_0"))
    text = cz.explain(old, new, bridge)
    assert "scanner changed from 2.7.0 to 3.0.0 on the same list" in text
    assert "tool list changed" not in text
    assert "cannot be told apart" in cz.explain(old, new)
    moved = {**bridge, "grade": "C", "danger_score": 4.2}
    assert "Scanner 2.7.0 scores the new list differently" in cz.explain(old, new, moved)
    july = {**old, "source": "baseline", "scanner_version": "2.7.0"}
    assert "The July scanner (2.7.0) scores the new list differently" in cz.explain(
        july, new, moved
    )


def test_a_result_cannot_appear_under_another_servers_name() -> None:
    sql = entry("made-up-sql", "v2_7")
    with pytest.raises(cz.CauseError, match="put on this row"):
        cz.row(entry("made-up-reader", "v2_7"), sql, slug="made-up-reader")
    with pytest.raises(cz.CauseError, match="belongs to"):
        cz.entry_from_receipt(receipt("made-up-sql"), "v2_7", slug="made-up-reader")
    with pytest.raises(cz.CauseError, match="put on this row"):
        cz.build_table({"made-up-reader": entry("made-up-reader", "v2_7")}, {"made-up-reader": sql})


def test_receipts_for_real_entries_need_a_recorded_list_and_a_fresh_scan() -> None:
    base = receipt("made-up-reader")
    for slug, source, message in (
        ("mcp-reference-time", "made-up", "made-up list under a real"),
        ("mcp-archived-sqlite", "recorded", "policy blocks"),
    ):
        forged = {**base, "server_id": slug, "source": source}
        with pytest.raises(cz.CauseError, match=message):
            cz.entry_from_receipt(forged, "v2_7", slug=slug)
    ok = {**base, "server_id": "mcp-reference-time", "source": "recorded"}
    assert cz.entry_from_receipt(ok, "v2_7", slug="mcp-reference-time")["grade"] == "A"
    wrong = {**base, "schema": "other"}
    with pytest.raises(cz.CauseError, match="not a side-by-side"):
        cz.entry_from_receipt(wrong, "v2_7", slug="made-up-reader")


def test_a_letter_that_does_not_follow_from_the_numbers_is_refused() -> None:
    forged = receipt("made-up-sql")
    forged["runs"]["v2_7"]["grade"] = "A"
    with pytest.raises(cz.CauseError, match="does not follow"):
        cz.entry_from_receipt(forged, "v2_7", slug="made-up-sql")
    forged = receipt("made-up-sql")
    forged["runs"]["v2_7"]["danger_score"] = 1.0
    with pytest.raises(cz.CauseError, match="does not follow"):
        cz.entry_from_receipt(forged, "v2_7", slug="made-up-sql")
    forged = receipt("made-up-sql")
    del forged["runs"]["v2_7"]["dimensions"]["exfiltration"]
    with pytest.raises(cz.CauseError, match="worked out again"):
        cz.entry_from_receipt(forged, "v2_7", slug="made-up-sql")


def test_only_the_order_changing_is_the_same_letter_and_score(tmp_path: Path) -> None:
    raw = json.loads((FIX / "raw-made-up-clock.json").read_text(encoding="utf-8"))
    flipped = {**raw, "tools": list(reversed(raw["tools"]))}
    paths = []
    for name, data in (("a", raw), ("b", flipped)):
        p = tmp_path / f"{name}.json"
        p.write_text(json.dumps(data), encoding="utf-8")
        paths.append(p)

    def scanner(path: Path) -> dict[str, Any]:
        out = receipt("made-up-clock")["runs"]["v2_7"]
        return {
            "scanner_version": "2.7.0",
            "dimensions": out["dimensions"],
            "annotation_coverage": out["annotation_coverage"],
            "findings": [
                {k: f[k] for k in ("rule_id", "category", "confidence", "tool", "evidence")}
                for f in out["findings"]
            ],
            "input_sha256": h.tools_sha256(json.loads(path.read_text())["tools"]),
            "incomplete_reasons": None,
            "python": "3.15",
            "dependencies": {},
        }

    a, b = (h.side_by_side(p, {"x": (scanner, None)}) for p in paths)
    assert a["input_sha256"] == b["input_sha256"]
    old, new = (cz.entry_from_receipt(r, "x", slug="made-up-clock") for r in (a, b))
    row = cz.row(old, new, slug="made-up-clock")
    assert row["cause"] == "Same letter and score." and row["changed"] is False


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
    assert {r["cause"] for r in same} == {"Same letter and score."}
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
    assert cz.explain(old, new) == "Same letter and score."
    old5 = {**old, "danger_score": 5.15}
    new5 = {**new, "danger_score": 5.145}
    assert cz.explain(old5, new5) == "Same letter and score."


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


def test_markdown_cells_escape_every_special_character() -> None:
    row = {
        "slug": "a",
        "old_letter": "B",
        "new_letter": "A",
        "old_danger": 1.0,
        "new_danger": 1.0,
        "cause": "back\\slash [link](x) ![img](y) `code` a|b",
    }
    line = cz.render_markdown([row]).strip().split("\n")[-1]
    for raw_char in ("\\\\", "\\[", "\\]", "\\!", "\\`", "\\|"):
        assert raw_char in line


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
    assert len(text.strip().split("\n")) == 5  # note, blank, header, separator, one row
    assert "<img" not in text and "a\\|b" in text


def test_a_recorded_list_outside_the_rescannable_set_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(withheld, "rescannable_published", lambda: {"mcp-reference-fetch"})
    forged = {**receipt("made-up-reader"), "server_id": "mcp-reference-time", "source": "recorded"}
    with pytest.raises(cz.CauseError, match="may not be rescanned"):
        cz.entry_from_receipt(forged, "v2_7", slug="mcp-reference-time")


def test_the_calibrated_flag_is_never_trusted() -> None:
    forged = receipt("made-up-sql")
    forged["runs"]["v3_0"]["calibrated"] = True
    with pytest.raises(cz.CauseError, match="calibrated flag"):
        cz.entry_from_receipt(forged, "v3_0", slug="made-up-sql")
    forged = receipt("made-up-sql")
    forged["runs"]["v2_7"]["calibrated"] = False
    with pytest.raises(cz.CauseError, match="calibrated flag"):
        cz.entry_from_receipt(forged, "v2_7", slug="made-up-sql")
    del forged["runs"]["v2_7"]["calibrated"]
    with pytest.raises(cz.CauseError, match="calibrated flag"):
        cz.entry_from_receipt(forged, "v2_7", slug="made-up-sql")
    # the version decides, so a three point scanner is never shown as a letter
    ok = cz.entry_from_receipt(receipt("made-up-sql"), "v3_0", slug="made-up-sql")
    assert ok["calibrated"] is False


def test_a_receipt_whose_list_hash_and_run_hash_differ_is_refused() -> None:
    forged = receipt("made-up-sql")
    forged["runs"]["v2_7"]["input_sha256"] = "0" * 64
    with pytest.raises(cz.CauseError, match="list hash"):
        cz.entry_from_receipt(forged, "v2_7", slug="made-up-sql")


def test_markdown_escapes_emphasis_and_breaks_up_links() -> None:
    row = {
        "slug": "a",
        "old_letter": "B",
        "new_letter": "A",
        "old_danger": 1.0,
        "new_danger": 1.0,
        "cause": "*bold* _it_ see https://example.invalid/x",
    }
    line = cz.render_markdown([row]).strip().split("\n")[-1]
    assert "\\*bold\\*" in line and "\\_it\\_" in line and "://" not in line


def test_a_grade_moved_by_the_critical_cap_says_so_against_the_july_baseline() -> None:
    frozen = json.loads(bl.BASELINE_PATH.read_text(encoding="utf-8"))
    server = next(s for s in frozen["servers"] if s["grade"] == "A")
    old = cz.entry_from_baseline(server)
    new = {**old, "scanner_version": "2.7.0", "grade": "D", "input_sha256": "0" * 64}
    row = cz.row(old, {**new, "critical_findings": 1}, slug=server["slug"])
    assert row["changed"] and "critical findings 0 to 1" in row["cause"]
    for bad in (None, True, -1, "0"):
        with pytest.raises(cz.CauseError, match="critical"):
            cz.entry_from_baseline({**server, "critical_findings": bad})
