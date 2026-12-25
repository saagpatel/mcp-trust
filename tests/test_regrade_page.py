"""The firmness page: freshness, escaping, withheld entries, controls and wording."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime, timedelta
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

import pytest

from mcp_trust.regrade import baseline as bl
from mcp_trust.regrade import firmness as fm
from mcp_trust.regrade import page

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 12, 25, 12, 0, tzinfo=UTC)
JS = ROOT / "src" / "mcp_trust" / "regrade" / "assets" / "firmness.js"
RUNNER = ROOT / "tests" / "js" / "firmness_runner.js"


def test_page_data_counts_are_the_experiment_and_sorted_solid_to_shaky() -> None:
    data = page.build_data(now=NOW)
    steady = [e["steady"] for e in data["servers"]]
    assert steady == sorted(steady, reverse=True)
    assert [e["slug"] for e in data["servers"] if e["steady"] == 1.0] and sum(
        e["steady"] == 1.0 for e in data["servers"]
    ) == 6
    for e in data["servers"]:
        assert sum(e["counts"].values()) == fm.NUDGE_DRAWS
        assert e["published_grade"] == fm.letter(e["dimensions"], e["critical"], data["weights"])


class _Tags(HTMLParser):
    """Every start tag with its attributes; the parser lower-cases both names."""

    def __init__(self, html: str) -> None:
        super().__init__()
        self.tags: list[tuple[str, dict[str, str | None]]] = []
        self.feed(html)
        self.close()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append((tag, dict(attrs)))


def _inline_code(html: str) -> list[str]:
    found = []
    for tag, attrs in _Tags(html).tags:
        if tag == "script" and "src" not in attrs and attrs.get("type") != "application/json":
            found.append("script")
        found += [name for name in attrs if name.startswith("on")]
    return found


def test_inline_code_is_found_in_any_spelling() -> None:
    assert _inline_code("<SCRIPT>x()</SCRIPT>") == ["script"]
    assert _inline_code('<p ONCLICK="x()">a</p>') == ["onclick"]
    assert _inline_code('<script src="/a.js"></script><p class="on">a</p>') == []


def test_page_has_no_inline_script_and_names_its_source() -> None:
    html = page.render(page.build_data(now=NOW))
    assert [tag for tag, _ in _Tags(html).tags].count("script") == 3
    assert _inline_code(html) == []
    assert "http://" not in html and "https://" not in html
    assert "2026-07-04" in html and "MCPAudit 2.4.0" in html
    assert "A steady grade is not proof of a true one." in html
    # No motion at all, so there is nothing for reduced-motion users to switch off.
    assert "transition" not in html and "animation" not in html


def test_page_never_names_a_withheld_entry() -> None:
    html = page.render(page.build_data(now=NOW))
    seed = json.loads(bl.SEED_PATH.read_text(encoding="utf-8"))
    published = {s["slug"] for s in bl.load_snapshot()["servers"]}
    for entry in seed:
        if entry["slug"] not in published:
            assert entry["slug"] not in html
            assert entry["name"] not in html


def test_build_refuses_withheld_toolless_or_ungradeable_entries() -> None:
    def snap() -> dict[str, Any]:
        return bl.load_snapshot()

    s = snap()
    s["servers"][0]["slug"] = sorted(page.withheld_slugs())[0]
    with pytest.raises(page.PageDataError, match="withheld"):
        page.build_data(s)
    s = snap()
    s["servers"][0]["evidence"]["tool_count"] = 0
    with pytest.raises(page.PageDataError, match="never tested"):
        page.build_data(s)
    s = snap()
    s["servers"][0]["grade"] = "A"
    with pytest.raises(page.PageDataError, match="published letter"):
        page.build_data(s)


def test_written_page_matches_the_render_and_ships_the_tested_scripts(tmp_path: Path) -> None:
    # A fixed clock: the page prints the day it was built on.
    target = page.write_page(tmp_path, page.build_data(now=NOW))
    assert target.name == "how-firm-are-these-grades"
    assert (target / "index.html").read_text(encoding="utf-8") == page.render(
        page.build_data(now=NOW)
    )
    for name in ("firmness.js", "firmness-page.js"):
        assert (target / name).read_bytes() == (JS.parent / name).read_bytes()


def test_embedded_data_cannot_swallow_the_scripts() -> None:
    data = page.build_data(now=NOW)
    data["servers"][0]["name"] = "<!--<script>alert(1)</script>&"
    html = page.render(data)
    block = html.split('id="firmness-data">')[1].split("</script>")[0]
    assert "<" not in block and ">" not in block
    assert json.loads(block)["servers"][0]["name"] == data["servers"][0]["name"]
    assert html.count("<script") == 3


def test_build_refuses_non_numeric_published_values() -> None:
    for field, bad in (
        ("danger_score", float("nan")),
        ("danger_score", "9"),
        ("danger_score", None),
    ):
        s = bl.load_snapshot()
        s["servers"][0][field] = bad
        with pytest.raises(ValueError):
            page.build_data(s)
    s = bl.load_snapshot()
    s["servers"][0]["evidence"]["tool_count"] = float("nan")
    with pytest.raises(page.PageDataError):
        page.build_data(s)


def test_zero_weight_note_mentions_the_cap() -> None:
    html = page.render(page.build_data(now=NOW))
    assert "stay capped at D" in html


def test_the_sentence_about_lowering_file_access_is_true() -> None:
    data = page.build_data(now=NOW)
    weights = {**data["weights"], "file_access": 0.4}
    turned = [
        e["name"]
        for e in data["servers"]
        if e["published_grade"] == "B" and fm.letter(e["dimensions"], e["critical"], weights) == "A"
    ]
    assert turned
    html = page.render(data)
    assert "lowering file access makes some B grades into A" in html
    assert "small changes around the published weights" in html


def test_stale_grades_are_grey_labelled_and_say_not_rescanned() -> None:
    data = page.build_data(now=NOW)
    assert {e["freshness"] for e in data["servers"]} == {"STALE"}
    assert min(e["valid_through"] for e in data["servers"]) == "2026-10-02"
    html = page.render(data)
    assert "Not current." in html and "not been re-scanned since" in html
    assert "23 of 23 grades are stale" in html and "built on 2026-12-25" in html
    assert "was valid through 2026-10-02" in html
    assert html.count(" (stale)</span>") == 23 * 2  # a pill in the list and one beside each bar
    published = re.findall(r'<span class="pill (?:g-[A-F]|stale)">[A-F]', html)
    assert published and all("stale" in p for p in published)
    assert 'class="pill now stale"' in html and "pill now g-" not in html


def test_fresh_grades_keep_their_colours_and_show_no_banner() -> None:
    day_one = datetime(2026, 7, 10, tzinfo=UTC)
    data = page.build_data(now=day_one)
    assert {e["freshness"] for e in data["servers"]} == {"FRESH"}
    html = page.render(data)
    assert "Not current." not in html and "(stale)" not in html
    assert "valid through 2026-10" in html and 'class="pill g-' in html


def test_the_ninetieth_day_is_fresh_and_the_next_is_stale() -> None:
    snap = bl.load_snapshot()
    scanned = datetime.fromisoformat(snap["servers"][0]["scanned_at"])
    on_day = page.build_data(now=scanned + timedelta(days=90))
    after = page.build_data(now=scanned + timedelta(days=90, seconds=1))
    first = snap["servers"][0]["slug"]
    state = lambda d: next(e for e in d["servers"] if e["slug"] == first)["freshness"]  # noqa: E731
    assert (state(on_day), state(after)) == ("FRESH", "STALE")


def test_a_missing_or_bad_scan_date_is_unknown_not_fresh() -> None:
    for bad in (None, "not a date", "2999-01-01T00:00:00+00:00"):
        snap = bl.load_snapshot()
        snap["servers"][0]["scanned_at"] = bad
        entry = page.build_data(snap, now=NOW)["servers"]
        first = next(e for e in entry if e["slug"] == snap["servers"][0]["slug"])
        assert first["freshness"] == "UNKNOWN"
        assert "(freshness unknown)" in page.render(page.build_data(snap, now=NOW))


def test_controls_are_off_until_the_script_runs_and_the_note_is_not_noscript() -> None:
    html = page.render(page.build_data(now=NOW))
    assert html.count("disabled>") >= 6 and "<noscript" not in html
    assert 'id="needs-js"' in html and 'aria-live="off"' in html
    js = (JS.parent / "firmness-page.js").read_text(encoding="utf-8")
    assert "needs-js" in js and "disabled = false" in js and "status.textContent !== text" in js


def test_wording_and_range_numbers() -> None:
    data = page.build_data(now=NOW)
    assert data["spread_check"] == {"10": 13, "20": 6, "30": 2}
    html = page.render(data)
    assert "Grades that moved least come first." in html
    assert "A steady A does not mean safe, and a steady F is not a stronger accusation." in html
    assert "The 20 percent range is our choice; a wider range moves more letters." in html
    assert (
        "With 10 percent, 13 of 23 grades did not move in any of the 20,000 draws; "
        "with 20, 6; with 30, 2." in html
    )
