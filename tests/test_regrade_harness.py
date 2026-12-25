"""Side-by-side harness, receipts and the cause table, on made-up and July data."""

from __future__ import annotations

import copy
import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from mcp_trust.core.grading import DANGER_DIMENSIONS
from mcp_trust.regrade import harness as h
from mcp_trust.regrade import withheld

FIX = Path(__file__).parent / "fixtures" / "regrade"
RAW = sorted(FIX.glob("raw-*.json"))
NEVER_GRADED = {"made-up-never-ran", "made-up-no-tools"}


def receipt(server: str) -> dict[str, Any]:
    return json.loads((FIX / "recorded" / f"{server}.json").read_text(encoding="utf-8"))


def entry(server: str, label: str) -> dict[str, Any]:
    r = receipt(server)
    return {**r["runs"][label], "slug": server, "input_sha256": r["input_sha256"]}


def fake_runner(out: dict[str, Any], calls: list[Path] | None = None) -> h.Runner:
    def run(path: Path) -> dict[str, Any]:
        if calls is not None:
            calls.append(path)
        return out

    return run


GOOD = {
    "scanner_version": "3.0.0",
    "dimensions": dict.fromkeys(DANGER_DIMENSIONS, 1.0),
    "annotation_coverage": 0.5,
    "findings": [],
}


def test_recorded_receipts_belong_to_their_raw_lists() -> None:
    assert len(RAW) == 8
    for path in RAW:
        raw = h.load_raw(path)
        r = receipt(raw["server_id"])
        assert r["schema"] == h.RECEIPT_SCHEMA
        assert r["input_sha256"] == h.input_sha256(raw)
        assert r["tool_count"] == len(raw["tools"])
        assert set(r["runs"]) == {"v2_7", "v3_0", "v4_0_local"}


def test_a_server_whose_tools_never_ran_is_never_graded_by_any_scanner() -> None:
    for server in NEVER_GRADED:
        for run in receipt(server)["runs"].values():
            assert run["status"] == h.NOT_TESTED
            assert "grade" not in run and run["reason"]


def test_the_runner_is_not_called_for_lists_that_must_not_be_graded(tmp_path: Path) -> None:
    for path in RAW:
        if h.load_raw(path)["server_id"] in NEVER_GRADED:
            calls: list[Path] = []
            r = h.side_by_side(path, {"x": (fake_runner(GOOD, calls), None)})
            assert calls == [] and r["runs"]["x"]["status"] == h.NOT_TESTED


def test_a_failed_scan_with_tools_present_is_still_not_graded(tmp_path: Path) -> None:
    raw = json.loads((FIX / "raw-made-up-clock.json").read_text(encoding="utf-8"))
    for status in ("failed", "timeout", "not_run"):
        raw["scan_status"] = status
        p = tmp_path / "x.json"
        p.write_text(json.dumps(raw), encoding="utf-8")
        run = h.side_by_side(p, {"x": (fake_runner(GOOD), None)})["runs"]["x"]
        assert run["status"] == h.NOT_TESTED and status in run["reason"]


def test_scanner_failures_become_not_tested_never_clean() -> None:
    path = FIX / "raw-made-up-clock.json"
    raw = h.load_raw(path)

    def boom(_: Path) -> dict[str, Any]:
        raise RuntimeError("worker exited 1")

    def slow(_: Path) -> dict[str, Any]:
        raise subprocess.TimeoutExpired("uv", 1)

    for runner in (boom, slow):
        run = h.run_one(runner, path, raw, expect_version=None)
        assert run["status"] == h.NOT_TESTED and "grade" not in run


@pytest.mark.parametrize(
    "mutate",
    [
        lambda o: o["dimensions"].update(file_access=float("nan")),
        lambda o: o["dimensions"].update(file_access=11.0),
        lambda o: o["dimensions"].update(file_access=True),
        lambda o: o["dimensions"].pop("shell_execution"),
        lambda o: o.pop("findings"),
        lambda o: o.update(findings="none"),
        lambda o: o.update(annotation_coverage=None),
        lambda o: o.update(scanner_version=""),
        lambda o: o.pop("dimensions"),
    ],
)
def test_malformed_scanner_answers_are_not_tested(mutate: Any) -> None:
    out = copy.deepcopy(GOOD)
    mutate(out)
    path = FIX / "raw-made-up-clock.json"
    run = h.run_one(fake_runner(out), path, h.load_raw(path), expect_version=None)
    assert run["status"] == h.NOT_TESTED


def test_the_wrong_scanner_version_is_not_graded() -> None:
    path = FIX / "raw-made-up-clock.json"
    run = h.run_one(fake_runner(GOOD), path, h.load_raw(path), expect_version="2.7.0")
    assert run["status"] == h.NOT_TESTED and "3.0.0" in run["reason"]
    ok = h.run_one(fake_runner(GOOD), path, h.load_raw(path), expect_version="3.0.0")
    assert ok["status"] == "graded" and ok["grade"] == "C"


def test_malformed_raw_lists_are_rejected(tmp_path: Path) -> None:
    good = json.loads((FIX / "raw-made-up-clock.json").read_text(encoding="utf-8"))
    for bad in (
        {**good, "schema": "other"},
        {**good, "server_id": "Bad Slug"},
        {**good, "source": "scraped"},
        {**good, "scan_status": None},
        {**good, "tools": "none"},
        {**good, "tools": [{"description": "no name"}]},
    ):
        p = tmp_path / "bad.json"
        p.write_text(json.dumps(bad), encoding="utf-8")
        with pytest.raises(ValueError):
            h.load_raw(p)


def test_version_three_changes_what_the_same_tool_list_scores() -> None:
    old, new = entry("made-up-clock", "v2_7"), entry("made-up-clock", "v3_0")
    assert (old["grade"], old["danger_score"]) == ("B", 2.1)
    assert (new["grade"], new["danger_score"]) == ("A", 0.0)
    assert old["input_sha256"] == new["input_sha256"]
    sql_old, sql_new = entry("made-up-sql", "v2_7"), entry("made-up-sql", "v3_0")
    assert (sql_old["grade"], sql_old["danger_score"]) == ("F", 7.86)
    assert (sql_new["grade"], sql_new["danger_score"]) == ("D", 6.12)
    shell = entry("made-up-shell", "v2_7"), entry("made-up-shell", "v3_0")
    assert (shell[0]["grade"], shell[1]["grade"]) == ("F", "D")
    ro = entry("made-up-delete-readonly", "v2_7"), entry("made-up-delete-readonly", "v3_0")
    assert (ro[0]["grade"], ro[1]["grade"]) == ("B", "D")


def test_local_four_zero_wheel_agrees_with_three_zero_on_every_made_up_list() -> None:
    for path in RAW:
        slug = h.load_raw(path)["server_id"]
        a, b = receipt(slug)["runs"]["v3_0"], receipt(slug)["runs"]["v4_0_local"]
        for key in ("status", "grade", "danger_score", "dimensions", "critical_findings"):
            assert a.get(key) == b.get(key), (slug, key)


def test_uv_runner_command_runs_outside_any_project(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}

    def fake_run(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        seen["cmd"], seen["cwd"] = cmd, kw["cwd"]
        return subprocess.CompletedProcess(cmd, 0, json.dumps(GOOD), "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    out = h.uv_runner("mcp-audits==3.0.0", offline=True)(FIX / "raw-made-up-clock.json")
    assert out["scanner_version"] == "3.0.0"
    cmd = seen["cmd"]
    assert cmd[:6] == ["uv", "run", "--no-project", "--isolated", "--with", "mcp-audits==3.0.0"]
    assert "--offline" in cmd and "-I" in cmd and str(seen["cwd"]) not in str(FIX)


def test_withheld_entries_never_get_a_receipt(tmp_path: Path) -> None:
    raw = json.loads((FIX / "raw-made-up-clock.json").read_text(encoding="utf-8"))
    raw["server_id"] = sorted(withheld.withheld_slugs())[0]
    p = tmp_path / "x.json"
    p.write_text(json.dumps(raw), encoding="utf-8")
    with pytest.raises(h.RawListError, match="withheld"):
        h.load_raw(p)


def test_unknown_scan_status_is_rejected(tmp_path: Path) -> None:
    raw = json.loads((FIX / "raw-made-up-clock.json").read_text(encoding="utf-8"))
    raw["scan_status"] = "x |\n| forged | F | A | 9.00 | 0.00 | <img src=x>"
    p = tmp_path / "x.json"
    p.write_text(json.dumps(raw), encoding="utf-8")
    with pytest.raises(h.RawListError):
        h.load_raw(p)


@pytest.mark.parametrize(
    "finding",
    [
        {"rule_id": "R", "category": "destructive", "confidence": None, "tool": "t"},
        {"rule_id": "R", "category": "destructive", "confidence": "hgih", "tool": "t"},
        {"rule_id": "R", "category": None, "confidence": "high", "tool": "t"},
        {"rule_id": "R", "category": "madeup", "confidence": "high", "tool": "t"},
        {"rule_id": 5, "category": "destructive", "confidence": "high", "tool": "t"},
        {
            "rule_id": "R",
            "category": "destructive",
            "confidence": "high",
            "tool": "t",
            "evidence": [1],
        },
    ],
)
def test_a_malformed_finding_makes_the_run_not_tested(finding: dict[str, Any]) -> None:
    out = {**GOOD, "findings": [finding]}
    path = FIX / "raw-made-up-clock.json"
    assert (
        h.run_one(fake_runner(out), path, h.load_raw(path), expect_version=None)["status"]
        == h.NOT_TESTED
    )


def test_a_huge_integer_is_not_tested_not_a_crash() -> None:
    out = copy.deepcopy(GOOD)
    out["dimensions"]["file_access"] = 10**400
    path = FIX / "raw-made-up-clock.json"
    run = h.run_one(fake_runner(out), path, h.load_raw(path), expect_version=None)
    assert run["status"] == h.NOT_TESTED


def test_the_withheld_list_is_the_eight_entries_without_a_published_grade() -> None:
    slugs = withheld.withheld_slugs()
    assert len(slugs) == 8
    assert "mcp-reference-time" not in slugs
