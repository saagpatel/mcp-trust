"""Side-by-side harness, receipts and the cause table, on made-up and July data."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import signal
import subprocess
import time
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


CLOCK = FIX / "raw-made-up-clock.json"
GOOD = {
    "scanner_version": "3.0.0",
    "dimensions": dict.fromkeys(DANGER_DIMENSIONS, 1.0),
    "annotation_coverage": 0.5,
    "findings": [],
    "input_sha256": h.input_sha256(h.load_raw(CLOCK)),
    "python": "3.15.0",
    "dependencies": {"mcp-audits": "3.0.0"},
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


def fake_uv(tmp_path: Path, body: str) -> Path:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    exe = bin_dir / "uv"
    exe.write_text("#!/usr/bin/env python3\n" + body, encoding="utf-8")
    exe.chmod(0o755)
    return bin_dir


def test_uv_runner_passes_only_needed_environment_and_never_builds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bin_dir = fake_uv(
        tmp_path,
        "import json, os, sys\n"
        "print(json.dumps({'env': sorted(os.environ), 'argv': sys.argv[1:]}))\n",
    )
    monkeypatch.setenv("PATH", f"{bin_dir}:{os.environ['PATH']}")
    monkeypatch.setenv("SECRET_TOKEN_FOR_TEST", "x")
    wheel = tmp_path / "mcp_audits-9-py3-none-any.whl"
    wheel.write_bytes(b"wheel bytes")
    out = h.uv_runner(str(wheel), offline=True)(CLOCK)
    assert "SECRET_TOKEN_FOR_TEST" not in out["env"] and "PATH" in out["env"]
    argv = out["argv"]
    assert argv[:5] == ["run", "--no-project", "--isolated", "--no-build", "--with"]
    assert "--offline" in argv and "-I" in argv
    assert out["requirement_sha256"] == hashlib.sha256(b"wheel bytes").hexdigest()


def test_a_timeout_ends_the_whole_process_group(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pidfile = tmp_path / "child.pid"
    bin_dir = fake_uv(
        tmp_path,
        "import subprocess, sys, time\n"
        f"c = subprocess.Popen(['sleep', '60']); open({str(pidfile)!r}, 'w').write(str(c.pid))\n"
        "time.sleep(60)\n",
    )
    monkeypatch.setenv("PATH", f"{bin_dir}:{os.environ['PATH']}")
    with pytest.raises(subprocess.TimeoutExpired):
        h.uv_runner("mcp-audits==3.0.0", timeout=1.5)(CLOCK)
    child = int(pidfile.read_text())
    for _ in range(50):
        try:
            os.kill(child, 0)
        except ProcessLookupError:
            break
        time.sleep(0.1)
    else:
        os.kill(child, signal.SIGKILL)
        raise AssertionError("the child of the scanner process survived the timeout")


def clock_variant(tmp_path: Path, **over: Any) -> Path:
    raw = json.loads(CLOCK.read_text(encoding="utf-8"))
    raw.update(over)
    p = tmp_path / "x.json"
    p.write_text(json.dumps(raw), encoding="utf-8")
    return p


@pytest.mark.parametrize(
    "over",
    [
        {"complete": False},
        {"complete": None},
        {"complete": "yes"},
        {"nextCursor": "abc"},
        {"partial": True},
        {"error": "timeout while listing"},
    ],
)
def test_a_cut_off_or_unknown_list_is_not_tested_and_never_sent(
    tmp_path: Path, over: dict[str, Any]
) -> None:
    calls: list[Path] = []
    path = clock_variant(tmp_path, **over)
    run = h.side_by_side(path, {"x": (fake_runner(GOOD, calls), None)})["runs"]["x"]
    assert run["status"] == h.NOT_TESTED and calls == []


def test_a_list_without_the_complete_flag_is_not_tested(tmp_path: Path) -> None:
    raw = json.loads(CLOCK.read_text(encoding="utf-8"))
    del raw["complete"]
    p = tmp_path / "x.json"
    p.write_text(json.dumps(raw), encoding="utf-8")
    assert h.side_by_side(p, {"x": (fake_runner(GOOD), None)})["runs"]["x"]["status"] == (
        h.NOT_TESTED
    )


def test_a_tool_with_fields_the_scanner_does_not_know_is_not_tested(tmp_path: Path) -> None:
    raw = json.loads(CLOCK.read_text(encoding="utf-8"))
    raw["tools"][0]["surprise"] = 1
    p = tmp_path / "x.json"
    p.write_text(json.dumps(raw), encoding="utf-8")
    run = h.side_by_side(p, {"x": (fake_runner(GOOD), None)})["runs"]["x"]
    assert run["status"] == h.NOT_TESTED and "surprise" in run["reason"]


def test_the_list_hash_ignores_order_and_fields_the_scanner_never_reads() -> None:
    raw = json.loads(CLOCK.read_text(encoding="utf-8"))
    base = h.input_sha256(raw)
    flipped = {**raw, "tools": list(reversed(raw["tools"]))}
    assert h.input_sha256(flipped) == base
    iconed = json.loads(json.dumps(raw))
    for t in iconed["tools"]:
        t["icons"] = [{"src": "https://example.invalid/x.png"}]
        t["_meta"] = {"a": 1}
    assert h.input_sha256(iconed) == base
    changed = json.loads(json.dumps(raw))
    changed["tools"][0]["description"] += " and more"
    assert h.input_sha256(changed) != base
    annotated = json.loads(json.dumps(raw))
    annotated["tools"][0]["annotations"] = {}
    assert h.input_sha256(annotated) != base


def test_every_scanner_reads_one_private_copy_and_must_report_its_hash(tmp_path: Path) -> None:
    seen: list[tuple[Path, bytes, int]] = []

    def spy(path: Path) -> dict[str, Any]:
        seen.append((path, path.read_bytes(), path.stat().st_mode & 0o777))
        return GOOD

    r = h.side_by_side(CLOCK, {"a": (spy, None), "b": (spy, None)})
    assert len(seen) == 2 and seen[0][0] == seen[1][0] and seen[0][1] == seen[1][1]
    assert seen[0][0] != CLOCK and not seen[0][0].exists() and seen[0][2] == 0o400
    assert {k: v["status"] for k, v in r["runs"].items()} == {"a": "graded", "b": "graded"}
    lying = {**GOOD, "input_sha256": "0" * 64}
    bad = h.side_by_side(CLOCK, {"a": (fake_runner(lying), None)})["runs"]["a"]
    assert bad["status"] == h.NOT_TESTED and "different tool list" in bad["reason"]
    missing = {k: v for k, v in GOOD.items() if k != "input_sha256"}
    assert h.side_by_side(CLOCK, {"a": (fake_runner(missing), None)})["runs"]["a"]["status"] == (
        h.NOT_TESTED
    )


def test_a_made_up_list_may_not_wear_a_real_entry_name(tmp_path: Path) -> None:
    with pytest.raises(h.RawListError, match="real entry"):
        h.load_raw(clock_variant(tmp_path, server_id="mcp-reference-time"))


def test_recorded_lists_are_only_for_the_eighteen_rescannable_published_entries(
    tmp_path: Path,
) -> None:
    ok = withheld.rescannable_published()
    assert len(ok) == 18
    assert h.load_raw(clock_variant(tmp_path, server_id="mcp-reference-time", source="recorded"))
    for slug in ("mcp-archived-sqlite", "made-up-clock", "io-github-discourse-mcp-0-2-9"):
        with pytest.raises(h.RawListError):
            h.load_raw(clock_variant(tmp_path, server_id=slug, source="recorded"))


def test_receipts_mark_three_point_scanners_uncalibrated_and_record_the_environment() -> None:
    runs = receipt("made-up-clock")["runs"]
    assert (runs["v2_7"]["calibrated"], runs["v3_0"]["calibrated"]) == (True, False)
    assert runs["v4_0_local"]["calibrated"] is False
    env = runs["v4_0_local"]["environment"]
    assert (
        env["requirement_sha256"] and env["python"] and env["dependencies"]["mcp-audits"] == "4.0.0"
    )
    assert runs["v2_7"]["environment"]["requirement"] == "mcp-audits==2.7.0"


def test_cli_never_overwrites_goes_on_after_a_bad_list_and_exits_nonzero(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(h, "uv_runner", lambda req, **k: fake_runner(GOOD))
    bad = tmp_path / "bad.json"
    bad.write_text("{}", encoding="utf-8")
    out = tmp_path / "out"
    code = h.main([str(bad), str(CLOCK), "--out", str(out)])
    assert code == 1 and (out / "made-up-clock.json").exists()
    assert "FAILED bad.json" in capsys.readouterr().out
    before = (out / "made-up-clock.json").read_bytes()
    assert h.main([str(CLOCK), "--out", str(out)]) == 1
    assert (out / "made-up-clock.json").read_bytes() == before
    assert h.main([str(CLOCK), "--out", str(tmp_path / "fresh")]) == 0
