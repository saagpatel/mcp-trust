"""The July baseline reproduces from raw findings, and its counts are explained."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from mcp_trust.core.grading import DANGER_DIMENSIONS, danger_score, grade
from mcp_trust.core.models import RiskSummary, Severity
from mcp_trust.regrade import baseline as bl


def test_frozen_file_is_pinned() -> None:
    assert bl._sha256(bl.BASELINE_PATH) == bl.FROZEN_SHA256


def test_write_refuses_to_overwrite_the_frozen_file(capsys: pytest.CaptureFixture[str]) -> None:
    before = bl.BASELINE_PATH.read_bytes()
    assert bl.main(["write"]) == 1
    assert "already exists" in capsys.readouterr().out
    assert bl.BASELINE_PATH.read_bytes() == before


def test_write_refuses_another_scan_date(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    snapshot = bl.load_snapshot()
    snapshot["generated_from_scan_at"] = "2026-12-20T00:00:00+00:00"
    target = tmp_path / "baseline.json"
    monkeypatch.setattr(bl, "BASELINE_PATH", target)
    monkeypatch.setattr(bl, "load_snapshot", lambda *a, **k: snapshot)
    assert bl.main(["write"]) == 1
    assert not target.exists()
    assert "not the 2026-07-04 scan" in capsys.readouterr().out


def test_check_does_not_invite_an_overwrite_when_the_snapshot_moved(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    moved = tmp_path / "snapshot.json"
    moved.write_text(bl.SNAPSHOT_PATH.read_text(encoding="utf-8") + " ", encoding="utf-8")
    monkeypatch.setattr(bl, "SNAPSHOT_PATH", moved)
    assert bl.main(["check"]) == 0
    out = capsys.readouterr().out
    assert "moved on" in out and "write" not in out


def test_check_rejects_a_forged_file_even_with_a_forged_snapshot_hash(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    data = _baseline()
    data["servers"][0]["danger_score"] = 1.0
    data["snapshot_sha256"] = "0" * 64
    target = tmp_path / "baseline.json"
    target.write_text(json.dumps(data), encoding="utf-8")
    monkeypatch.setattr(bl, "BASELINE_PATH", target)
    assert bl.main(["check"]) == 1
    assert "pinned hash" in capsys.readouterr().out


def test_check_fails_on_a_tampered_frozen_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data = _baseline()
    data["servers"][0]["grade"] = "A"
    target = tmp_path / "baseline.json"
    target.write_text(json.dumps(data), encoding="utf-8")
    monkeypatch.setattr(bl, "BASELINE_PATH", target)
    assert bl.main(["check"]) == 1


def _baseline() -> dict:
    return json.loads(bl.BASELINE_PATH.read_text(encoding="utf-8"))


def test_all_published_letters_recompute_from_raw_findings() -> None:
    rows = bl.recompute(bl.load_snapshot())
    assert len(rows) == 23
    assert [r.slug for r in rows if not r.letter_matches] == []
    assert [r.slug for r in rows if not r.score_matches] == []


def test_frozen_file_recomputes_to_its_own_letters() -> None:
    data = _baseline()
    assert data["schema"] == bl.BASELINE_SCHEMA
    assert len(data["servers"]) == 23
    for server in data["servers"]:
        risk = RiskSummary(
            composite=0,
            annotation_coverage=server["annotation_coverage"],
            findings_by_severity={
                Severity(k): v for k, v in server["findings_by_severity"].items()
            },
            **{d: server["dimensions"][d] for d in DANGER_DIMENSIONS},
        )
        assert str(grade(risk)) == server["grade"], server["slug"]
        assert round(danger_score(risk), 2) == server["danger_score"], server["slug"]
        assert server["critical_findings"] == server["findings_by_severity"].get("critical", 0)


def test_frozen_file_is_current_while_the_snapshot_is_still_july() -> None:
    data = _baseline()
    if bl._sha256(bl.SNAPSHOT_PATH) == data["snapshot_sha256"]:
        assert bl.render(bl.build_baseline()) == bl.BASELINE_PATH.read_text(encoding="utf-8")
    else:
        # The snapshot moved on after new grades were accepted. The frozen file
        # is then the only record of July and must still stand alone.
        assert data["scan_date"] == "2026-07-04"


def test_count_meanings() -> None:
    c = bl.reconcile_counts()
    assert c["seed_entries"] == c["policy_denominator"] == 31
    assert c["published_in_snapshot"] == 23
    assert c["policy_eligible_scannable"] == 22
    assert c["policy_excluded_blocked"] == 9
    assert c["policy_eligible_scannable"] + c["policy_excluded_blocked"] == c["seed_entries"]
    assert c["operator_masked_file"] == 4
    assert c["withheld_union"] == 8
    assert c["published_in_snapshot"] + c["withheld_union"] == c["seed_entries"]
    assert c["published_and_scannable"] + c["published_and_blocked"] == 23
    assert c["published_and_scannable"] + c["scannable_but_withheld"] == 22


def test_baseline_names_no_withheld_entry() -> None:
    text = bl.BASELINE_PATH.read_text(encoding="utf-8")
    seed = json.loads(bl.SEED_PATH.read_text(encoding="utf-8"))
    published = {s["slug"] for s in _baseline()["servers"]}
    for entry in seed:
        if entry["slug"] not in published:
            assert entry["slug"] not in text
            assert entry["name"] not in text


def test_a_mismatch_is_reported_not_hidden(monkeypatch: pytest.MonkeyPatch) -> None:
    snapshot = bl.load_snapshot()
    snapshot["servers"][0]["grade"] = "A"
    monkeypatch.setattr(bl, "load_snapshot", lambda *a, **k: snapshot)
    with pytest.raises(bl.BaselineError, match="do not reproduce"):
        bl.build_baseline()


def test_split_failures_raise(monkeypatch: pytest.MonkeyPatch) -> None:
    real = bl._load_json

    def fake(path):  # type: ignore[no-untyped-def]
        data = real(path)
        if path == bl.REFRESH_POLICY_PATH:
            data = {**data, "blocked": data["blocked"][1:]}
        return data

    monkeypatch.setattr(bl, "_load_json", fake)
    with pytest.raises(bl.BaselineError, match="do not split"):
        bl.reconcile_counts()
