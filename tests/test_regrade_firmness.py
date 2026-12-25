"""The JavaScript grading copy gives the same answers as the Python function."""

from __future__ import annotations

import json
import math
import random
import re
import shutil
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from mcp_trust.core.grading import danger_score, grade
from mcp_trust.core.models import Severity
from mcp_trust.regrade import baseline as bl
from mcp_trust.regrade import firmness as fm
from mcp_trust.regrade import page

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 12, 25, 12, 0, tzinfo=UTC)
JS = ROOT / "src" / "mcp_trust" / "regrade" / "assets" / "firmness.js"
RUNNER = ROOT / "tests" / "js" / "firmness_runner.js"


def run_js(payload: dict[str, Any]) -> dict[str, Any]:
    node = shutil.which("node")
    assert node, "node is required to test the JavaScript grading copy"
    done = subprocess.run(
        [node, str(RUNNER), str(JS)],
        input=json.dumps(payload),
        capture_output=True,
        text=True,
        timeout=120,
        check=True,
    )
    return json.loads(done.stdout)


def py_case(case: dict[str, Any]) -> dict[str, Any]:
    try:
        return {
            "letter": fm.letter(case["dims"], case["critical"], case["weights"]),
            "danger": fm.danger(case["dims"], case["weights"]),
        }
    except ValueError:
        return {"error": True}


def agree(cases: list[dict[str, Any]]) -> None:
    js = run_js({"cases": cases})["cases"]
    for case, got in zip(cases, js, strict=True):
        want = py_case(case)
        if "error" in want:
            assert "error" in got, case
        else:
            assert got == want, case


def snapshot_cases() -> list[dict[str, Any]]:
    return [
        {
            "dims": {d: s["dimensions"][d] for d in fm.DIMENSIONS},
            "critical": bl.risk_from_server(s).count(Severity.CRITICAL) > 0,
            "slug": s["slug"],
        }
        for s in bl.load_snapshot()["servers"]
    ]


def test_python_copy_equals_the_registry_function_on_all_entries() -> None:
    for s in bl.load_snapshot()["servers"]:
        risk = bl.risk_from_server(s)
        dims = {d: s["dimensions"][d] for d in fm.DIMENSIONS}
        critical = risk.count(Severity.CRITICAL) > 0
        assert fm.letter(dims, critical, fm.default_weights()) == str(grade(risk))
        assert fm.danger(dims, fm.default_weights()) == danger_score(risk)


def test_javascript_equals_python_on_all_entries_at_rest() -> None:
    cases = [{**c, "weights": fm.default_weights()} for c in snapshot_cases()]
    agree(cases)
    published = {s["slug"]: s["grade"] for s in bl.load_snapshot()["servers"]}
    js = run_js({"cases": cases})["cases"]
    assert [r["letter"] for r in js] == [published[c["slug"]] for c in cases]


def test_javascript_equals_python_on_entries_under_nudged_weights() -> None:
    sets = fm.nudged_weight_sets(300)
    cases = [{**c, "weights": w} for w in sets for c in snapshot_cases()]
    agree(cases)


def test_javascript_equals_python_on_random_weights_and_scores() -> None:
    rng = random.Random(7)
    cases = []
    for _ in range(6000):
        dims = {d: round(rng.uniform(0, 10), rng.choice([1, 2, 3, 12])) for d in fm.DIMENSIONS}
        for d in fm.DIMENSIONS:
            if rng.random() < 0.3:
                dims[d] = 0.0
        weights = {
            d: rng.choice([0.0, 0.05, 0.3, 0.4, 1.0, 1.2, 2.0, round(rng.uniform(0, 5), 2)])
            for d in fm.DIMENSIONS
        }
        cases.append({"dims": dims, "critical": rng.random() < 0.3, "weights": weights})
    agree(cases)


def test_javascript_equals_python_on_and_around_every_border() -> None:
    w = fm.default_weights()
    cases = []
    for border in (2.0, 3.5, 5.0, 7.5):
        for dim in fm.DIMENSIONS:
            exact = border / w[dim]
            if exact > 10:
                continue
            for value in (exact, math.nextafter(exact, 0), math.nextafter(exact, 11)):
                dims = dict.fromkeys(fm.DIMENSIONS, 0.0)
                dims[dim] = value
                cases.append({"dims": dims, "critical": False, "weights": w})
                cases.append({"dims": dims, "critical": True, "weights": w})
    # Sums that are not exact in plain floating point; compensated sum decides them.
    rng = random.Random(11)
    for _ in range(4000):
        dims = {d: round(rng.uniform(0, 4), 2) for d in fm.DIMENSIONS}
        cases.append({"dims": dims, "critical": False, "weights": w})
    agree(cases)
    py = [py_case(c)["letter"] for c in cases[:48]]
    assert {"A", "B", "C", "D", "F"} >= set(py)


def test_the_border_cases_are_sensitive_to_compensated_summing() -> None:
    w = fm.default_weights()
    rng = random.Random(11)
    differ = 0
    for _ in range(4000):
        dims = {d: round(rng.uniform(0, 4), 2) for d in fm.DIMENSIONS}
        naive = 0.0
        for d in fm.DIMENSIONS:
            naive += w[d] * dims[d]
        differ += naive != fm.danger(dims, w)
    assert differ > 0


def test_a_critical_finding_with_score_zero_is_capped_in_both() -> None:
    zero = dict.fromkeys(fm.DIMENSIONS, 0.0)
    case = {"dims": zero, "critical": True, "weights": fm.default_weights()}
    assert fm.letter(**{"dims": zero, "critical": True, "weights": fm.default_weights()}) == "D"
    agree([case, {**case, "critical": False}])
    assert run_js({"cases": [case]})["cases"][0]["letter"] == "D"


def test_weights_all_zero_grade_a_in_both_unless_critical() -> None:
    zeros = dict.fromkeys(fm.DIMENSIONS, 0.0)
    dims = dict.fromkeys(fm.DIMENSIONS, 9.0)
    cases = [
        {"dims": dims, "critical": False, "weights": zeros},
        {"dims": dims, "critical": True, "weights": zeros},
    ]
    agree(cases)
    assert [py_case(c)["letter"] for c in cases] == ["A", "D"]


def test_bad_input_is_an_error_in_both_never_a_letter() -> None:
    w = fm.default_weights()
    ok = dict.fromkeys(fm.DIMENSIONS, 1.0)
    bad = [
        {"dims": {**ok, "file_access": float("nan")}, "critical": False, "weights": w},
        {"dims": {**ok, "file_access": float("inf")}, "critical": False, "weights": w},
        {"dims": {**ok, "file_access": -0.1}, "critical": False, "weights": w},
        {"dims": {**ok, "file_access": 10.5}, "critical": False, "weights": w},
        {"dims": {**ok, "file_access": None}, "critical": False, "weights": w},
        {"dims": {**ok, "file_access": "3"}, "critical": False, "weights": w},
        {
            "dims": {k: v for k, v in ok.items() if k != "exfiltration"},
            "critical": False,
            "weights": w,
        },
        {"dims": ok, "critical": False, "weights": {**w, "shell_execution": float("nan")}},
        {"dims": ok, "critical": False, "weights": {**w, "shell_execution": -1.0}},
        {
            "dims": ok,
            "critical": False,
            "weights": {k: v for k, v in w.items() if k != "file_access"},
        },
        {"dims": ok, "critical": None, "weights": w},
    ]
    for case in bad:
        assert "error" in py_case(case), case
    # JSON cannot carry NaN or infinity, so those travel as null, which is also an error.
    sendable = []
    for case in bad:
        text = json.dumps(case).replace("NaN", "null").replace("Infinity", "null")
        sendable.append(json.loads(text))
    for got in run_js({"cases": sendable})["cases"]:
        assert "error" in got
    with pytest.raises(ValueError):
        fm.danger({**ok, "file_access": True}, w)


def test_nudge_list_is_identical_in_both_languages() -> None:
    servers = [
        {"slug": c["slug"], "dimensions": c["dims"], "critical": c["critical"]}
        for c in snapshot_cases()
    ]
    nudge = {
        "draws": fm.NUDGE_DRAWS,
        "seed": fm.NUDGE_SEED,
        "spread": fm.NUDGE_SPREAD,
        "keep": 200,
        "servers": servers,
    }
    js = run_js({"nudge": nudge})
    sets = fm.nudged_weight_sets()
    assert js["first_sets"] == sets[:200]
    assert js["counts"] == fm.letter_counts(servers, sets)
    assert len(sets) == 20_000
    for weights in sets[:2000]:
        for dim, base in fm.default_weights().items():
            assert 0.8 * base <= weights[dim] < 1.2 * base + 1e-12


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


def test_page_has_no_inline_script_and_names_its_source() -> None:
    html = page.render(page.build_data(now=NOW))
    scripts = re.findall(r"<script\b[^>]*>", html)
    assert scripts
    for tag in scripts:
        assert "src=" in tag or 'type="application/json"' in tag
    assert not re.search(r"\son[a-z]+=", html)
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
    target = page.write_page(tmp_path)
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


def test_stale_grades_are_grey_labelled_and_say_pending_rescan() -> None:
    data = page.build_data(now=NOW)
    assert {e["freshness"] for e in data["servers"]} == {"STALE"}
    assert min(e["valid_through"] for e in data["servers"]) == "2026-10-02"
    html = page.render(data)
    assert "Not current." in html and "pending a re-scan" in html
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
    assert "With 10 percent, 13 of 23 grades never move; with 20, 6; with 30, 2." in html
