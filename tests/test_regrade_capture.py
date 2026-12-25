"""The capture of raw tool lists, tested with a stand-in for docker (tests/fake_docker.py)."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from mcp_trust.regrade import capture, cause_cli, withheld
from mcp_trust.regrade import harness as h

SLUG = "mcp-reference-time"
IMAGE = "mcp-trust-scan:corpus-2026-07-03"
HOST = "unix:///nowhere/docker.sock"


class Box:
    def __init__(self, tmp_path: Path) -> None:
        self.state, self.out, self.notes = (tmp_path / n for n in ("state", "out", "notes"))
        self.state.mkdir()
        exe, fake = tmp_path / "docker", Path(__file__).parent / "fake_docker.py"
        exe.write_text(f'#!/bin/sh\nexec "{sys.executable}" -I "{fake}" "{self.state}" "$@"\n')
        exe.chmod(0o755)

    def argv(self, *more: str) -> list[str]:
        folders = ["--out", str(self.out), "--notes", str(self.notes)]
        return [*folders, "--docker-host", HOST, "--only", SLUG, *more]

    def plan(self, *servers: str, **faults: Any) -> None:
        (self.state / "plan.json").write_text(json.dumps({"servers": servers, **faults}))

    def run(self, *servers: str, more: tuple[str, ...] = (), **faults: Any) -> int:
        self.plan(*servers, **faults)
        return capture.main(self.argv(*more))

    def calls(self, verb: str) -> list[list[str]]:
        lines = (self.state / "calls.jsonl").read_text().splitlines()
        return [c for c in (json.loads(line)["args"] for line in lines) if verb in c[2:4]]

    def left(self) -> list[Path]:
        return list(self.state.glob("*.box"))

    def note(self) -> str:
        return (self.notes / f"{SLUG}.failed").read_text()


@pytest.fixture
def box(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Box:
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")
    monkeypatch.setattr(capture, "SETTLE_SECONDS", 0.2)
    return Box(tmp_path)


def test_a_list_is_read_to_its_last_page_twice_and_fits_the_harness(
    box: Box, capsys: pytest.CaptureFixture[str]
) -> None:
    assert box.run("good", "reordered") == 0
    assert "{'bridge': 'reached', 'none': 'closed'}" in capsys.readouterr().out
    raw = h.load_raw(box.out / f"{SLUG}.json")
    assert (raw["source"], raw["scan_status"], raw["complete"]) == ("recorded", "connected", True)
    assert [t["name"] for t in raw["tools"]] == ["b", "a", "c"]
    assert raw["tools"][1]["icons"] == []  # every field is kept as it was sent
    attempts = [json.loads(p.read_text()) for p in sorted((box.out / "attempts").glob("*"))]
    assert [a["pages"] for a in attempts] == [2, 2]
    assert len({a["container_identity_digest"] for a in attempts}) == 2
    assert {a["input_sha256"] for a in attempts} == {h.input_sha256(raw)}
    assert all(attempts[0]["controls"].values())
    assert not box.left() and not list(box.notes.iterdir())
    with pytest.raises(h.RawListError):  # one capture alone can't be graded
        h.load_raw(box.out / "attempts" / f"{SLUG}.1.json")


def test_containers_are_closed_never_pulled_labelled_and_removed(box: Box) -> None:
    assert box.run("good", "good", more=("--label", "new-lane=1")) == 0
    assert len(box.calls("create")) == len(box.calls("rm")) == 2
    limits = "--network none|--pull never|--label new-lane=1|--read-only|--cap-drop ALL"
    for call in box.calls("create"):
        text = " ".join(call)
        assert all(f in text for f in [*limits.split("|"), "--user 1000:1000", "no-new-priv"])
        assert "--volume" not in text and "--mount" not in text
    lines = (box.state / "calls.jsonl").read_text().splitlines()
    names = {n for line in lines for n in json.loads(line)["env"]}
    assert not {n for n in names if "TOKEN" in n or "PROXY" in n.upper() or "DOCKER" in n}


@pytest.mark.parametrize(
    ("kind", "reason"),
    [
        ("second-page-error", "with an error"),
        ("second-page-silent", "timeout"),
        ("same-cursor", "repeated cursor"),
        ("empty-cursor", "unusable"),
        ("dies", "the server stopped"),
        ("duplicate-names", "two tools share a name"),
        ("huge", "printed more than"),
        ("not-json", "not valid JSON"),
        ("not-a-number", "not valid JSON"),
        ("tools-not-a-list", "holds no list"),
        ("no-name", "objects with names"),
        ("no-tools", "listed no tools"),
        ("unknown-field", "does not know"),
        ("always-changing", "kept changing"),
    ],
)
def test_a_faulty_list_is_refused_with_a_note(box: Box, kind: str, reason: str) -> None:
    more = ("--timeout", "3") if kind == "second-page-silent" else ()
    assert box.run("good", kind, more=more) == 1
    assert reason in box.note() and box.note().startswith("capture 2: ")
    assert "SECRET" not in box.note()
    assert not (box.out / f"{SLUG}.json").exists() and not box.left()


@pytest.mark.parametrize("kind", ["one-more", "new-text"])
def test_lists_that_differ_between_the_captures_are_not_used(box: Box, kind: str) -> None:
    assert box.run("good", kind) == 1
    assert "different tool lists" in box.note()
    assert not (box.out / f"{SLUG}.json").exists()
    assert len(list((box.out / "attempts").iterdir())) == 2  # both kept, to see why


def test_a_list_that_changes_while_it_is_read_is_read_again(box: Box) -> None:
    assert box.run("late-tool", "late-tool") == 0
    raw = h.load_raw(box.out / f"{SLUG}.json")
    assert [t["name"] for t in raw["tools"]] == ["b", "a", "c", "late"]


def test_another_image_in_the_second_capture_is_refused(box: Box) -> None:
    assert box.run("good", "good", image_ids={"1": "sha256:" + "2" * 64}) == 1
    assert "image changed" in box.note()


@pytest.mark.parametrize(
    "probe",
    # The network is not closed; the probe could not tell; the probe said nothing.
    [{"bridge": b, "none": n} for b, n in (("reached",) * 2, ("closed",) * 2, ("", "closed"))],
)
def test_no_server_starts_unless_the_closed_network_is_proven(box: Box, probe: Any) -> None:
    assert box.run("good", "good", probe=probe) == 2
    assert not box.calls("create") and not list(box.out.glob("*.json"))


@pytest.mark.parametrize(
    ("fault", "control"),
    [
        ({"interfaces": ["eth0", "lo"]}, "network_none"),
        ({"ignored_flags": ["--cap-drop"]}, "capabilities_dropped"),
    ],
)
def test_a_running_container_without_its_limits_gives_no_list(
    box: Box, fault: Any, control: str
) -> None:
    assert box.run("good", "good", **fault) == 1
    assert control in box.note() and not box.left()


def test_a_container_that_stays_stops_everything(box: Box) -> None:
    assert box.run("good", "good", cannot_remove=True) == 2
    assert len(box.calls("create")) == 1 and not list(box.out.glob("*.json"))


def test_a_signal_removes_the_running_container(box: Box) -> None:
    box.plan("second-page-silent")
    command = [sys.executable, "-m", "mcp_trust.regrade.capture", *box.argv()]
    env = {**os.environ, "PYTHONPATH": str(Path(capture.__file__).parents[2])}
    process = subprocess.Popen(command, env=env, stdout=subprocess.PIPE, text=True)
    until = time.monotonic() + 60
    while time.monotonic() < until and not (box.left() and box.calls("start")):
        time.sleep(0.05)
    assert box.left()
    process.send_signal(signal.SIGTERM)
    out, _ = process.communicate(timeout=60)
    assert process.returncode == 130 and "INTERRUPTED" in out and not box.left()


def test_a_finished_list_is_never_overwritten(box: Box) -> None:
    assert box.run("good", "good") == 0
    before = (box.out / f"{SLUG}.json").read_bytes()
    assert box.run("one-more", "one-more") == 1
    assert (box.out / f"{SLUG}.json").read_bytes() == before and len(box.calls("create")) == 2


def test_the_cause_table_shows_the_note(box: Box, tmp_path: Path) -> None:
    assert box.run("dies") == 1
    table = tmp_path / "table.md"
    assert cause_cli.main(["--new-receipts", str(box.notes), "--out", str(table)]) == 0
    row = next(line for line in table.read_text().splitlines() if SLUG in line)
    assert "its scan failed (capture 1: the server stopped" in row


def test_only_the_rescannable_published_entries_are_ever_started(box: Box) -> None:
    everything = capture.targets([], [])
    assert set(everything) == withheld.rescannable_published() and len(everything) == 18
    assert len({image for _, image in everything.values()}) == 5
    assert SLUG in capture.targets([IMAGE], [])
    for name in sorted(withheld.withheld_slugs()) + ["mcp-archived-sqlite", "nobody"]:
        assert capture.main([*box.argv(), "--only", name]) == 2
    assert not (box.state / "calls.jsonl").exists()


def test_the_docker_socket_must_be_named(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.delenv("DOCKER_HOST", raising=False)
    monkeypatch.delenv("MCP_TRUST_DOCKER_HOST", raising=False)
    with pytest.raises(SystemExit):
        capture.main(["--out", str(tmp_path / "x")])
    assert capture.main(["--out", str(tmp_path / "x"), "--docker-host", "tcp://1.2.3.4:1"]) == 2
