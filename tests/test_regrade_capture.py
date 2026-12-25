"""The capture of raw tool lists, tested with a stand-in for docker (tests/fake_docker.py)."""

from __future__ import annotations

import json
import os
import signal
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from mcp_trust.regrade import capture, cause_cli, conversation, withheld
from mcp_trust.regrade import harness as h

SLUG = "mcp-reference-time"
IMAGE = "mcp-trust-scan:corpus-2026-07-03"
HOST = "unix:///nowhere/docker.sock"
LATE = capture.LATE_CREATE_SECONDS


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

    def run(self, *servers: str, more: tuple[str, ...] = (), **faults: Any) -> int:
        (self.state / "plan.json").write_text(json.dumps({"servers": servers, **faults}))
        return capture.main(self.argv(*more))

    def calls(self, verb: str) -> list[list[str]]:
        path = self.state / "calls.jsonl"
        lines = path.read_text().splitlines(keepends=True) if path.exists() else []
        calls = [json.loads(line)["args"] for line in lines if line.endswith("\n")]
        return [call for call in calls if verb in call[2:4]]

    def interrupt(self, number: int, when: Callable[[], bool]) -> None:
        """Send this process a signal as soon as ``when`` is true."""

        def wait() -> None:
            while not when():
                time.sleep(0.01)
            os.kill(os.getpid(), number)

        threading.Thread(target=wait, daemon=True).start()

    def left(self) -> list[Path]:
        return list(self.state.glob("*.box"))

    def note(self) -> str:
        return (self.notes / f"{SLUG}.failed").read_text()


@pytest.fixture
def box(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Box:
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")
    monkeypatch.setattr(conversation, "SETTLE_SECONDS", 0.2)
    monkeypatch.setattr(capture, "LATE_CREATE_SECONDS", 2.5)
    return Box(tmp_path)


def test_a_list_is_read_to_its_last_page_twice_and_fits_the_harness(
    box: Box, capsys: pytest.CaptureFixture[str]
) -> None:
    assert box.run("good", "reordered") == 0
    assert "{'bridge': 'reached', 'none': 'closed'}" in capsys.readouterr().out
    raw = h.load_raw(box.out / f"{SLUG}.json")
    assert (raw["source"], raw["scan_status"], raw["complete"]) == ("recorded", "connected", True)
    assert [t["name"] for t in raw["tools"]] == ["b", "a", "c"]
    attempts = [json.loads(p.read_text()) for p in sorted((box.out / "attempts").glob("*"))]
    assert len({a["container_identity_digest"] for a in attempts}) == 2
    assert {a["input_sha256"] for a in attempts} == {h.input_sha256(raw)}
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
    log = (box.state / "calls.jsonl").read_text()
    names = {n for line in log.splitlines() for n in json.loads(line)["env"]}
    assert not {n for n in names if "TOKEN" in n or "PROXY" in n.upper() or n == "DOCKER_HOST"}
    assert all("--volumes" in call for call in box.calls("rm"))


def test_proxy_settings_of_the_docker_configuration_reach_no_container(
    box: Box, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / ".docker").mkdir()
    settings = {"proxies": {"default": {"httpProxy": "http://proxy.invalid"}}}
    (tmp_path / ".docker" / "config.json").write_text(json.dumps(settings))
    monkeypatch.setenv("HOME", str(tmp_path))
    assert box.run("good", "good") == 0
    probes = [json.loads(p) for p in (box.state / "probes.jsonl").read_text().splitlines()]
    assert len(probes) == 2 and not any("HTTP_PROXY" in probe["env"] for probe in probes)


@pytest.mark.parametrize(
    ("kind", "reason"),
    [
        ("second-page-error", "with an error"),
        ("too-large", "too large"),
        ("duplicate-names", "two tools share a name"),
        ("no-name", "objects with names"),
        ("no-tools", "listed no tools"),
        ("unknown-field", "does not know"),
    ],
)
def test_a_faulty_list_is_refused_with_a_note(box: Box, kind: str, reason: str) -> None:
    assert box.run("good", kind) == 1
    assert reason in box.note() and box.note().startswith("capture 2: ")
    assert not (box.out / f"{SLUG}.json").exists() and not box.left()
    for path in (box.out / "attempts").iterdir():  # valid JSON, without Infinity
        json.loads(path.read_text(), parse_constant=pytest.fail)


@pytest.mark.parametrize("kind", ["one-more", "new-text"])
def test_lists_that_differ_between_the_captures_are_not_used(box: Box, kind: str) -> None:
    assert box.run("good", kind) == 1
    assert "different tool lists" in box.note()
    assert not (box.out / f"{SLUG}.json").exists()
    assert len(list((box.out / "attempts").iterdir())) == 2  # both kept, to see why


def test_a_change_during_the_check_of_the_container_is_refused(box: Box) -> None:
    assert box.run("good", "changes-after-0.5", slow={"exec": 1}) == 1
    assert "changed after it was read" in box.note() and not box.left()


def test_servers_run_from_the_image_whose_network_was_proven(box: Box) -> None:
    assert box.run("good", "good", tag_moves=True) == 0
    attempts = [json.loads(p.read_text()) for p in (box.out / "attempts").glob("*")]
    assert {a["image_id"] for a in attempts} == {"sha256:" + "1" * 64}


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


def test_a_container_that_stays_stops_everything(
    box: Box, capsys: pytest.CaptureFixture[str]
) -> None:
    assert box.run("good", "good", cannot_remove=True) == 2
    assert len(box.calls("create")) == 1 and not list(box.out.glob("*.json"))
    assert "not proven that container mcp-trust-scan-" in capsys.readouterr().out


def test_a_signal_removes_the_running_container(
    box: Box, capsys: pytest.CaptureFixture[str]
) -> None:
    box.interrupt(signal.SIGTERM, lambda: bool(box.left() and box.calls("start")))
    assert box.run("second-page-silent") == 130 and not box.left()
    assert "every container of this run is proven gone" in capsys.readouterr().out


@pytest.mark.parametrize("number", [signal.SIGINT, signal.SIGTERM, signal.SIGHUP])
@pytest.mark.parametrize("verb", ["ls", "inspect", "rm"])
def test_a_first_signal_during_the_removal_waits_for_its_end(
    box: Box, verb: str, number: int
) -> None:
    before: list[int] = []

    def removing() -> bool:
        if not before and box.calls("exec"):  # the check of the container comes last
            before.append(len(box.calls(verb)))
        return bool(before) and len(box.calls(verb)) > before[0]

    box.interrupt(number, removing)
    assert box.run("good", "good", slow={verb: 0.4, "exec": 0.3}) == 130
    assert len(box.calls("create")) == 1 and not box.left()


@pytest.mark.parametrize(
    ("late", "code"),
    [({"late_create": 1.0}, 130), ({"late_create": 4.0}, 2), ({"appears_between_ls": True}, 130)],
)
def test_a_create_that_was_cut_off_is_followed_until_it_is_seen(
    box: Box, capsys: pytest.CaptureFixture[str], late: dict[str, Any], code: int
) -> None:
    assert LATE >= 12  # the engine: 10 s for a create, then 2 s
    box.interrupt(signal.SIGTERM, lambda: bool(box.calls("create")))
    assert box.run("good", **late) == code and not box.left()
    said = capsys.readouterr().out
    assert ("proven gone" in said) == (code == 130)
    assert ("not proven that container mcp-trust-scan-" in said) == (code == 2)


@pytest.mark.parametrize("seconds", ["inf", "nan", "0", "-1", "1e300"])
def test_an_unusable_timeout_is_one_line(
    box: Box, capsys: pytest.CaptureFixture[str], seconds: str
) -> None:
    assert box.run("good", "good", more=(f"--timeout={seconds}",)) == 2
    assert capsys.readouterr().out == "STOPPED: --timeout must be above 0 and at most 3600\n"


def test_a_write_that_fails_leaves_no_file(box: Box, monkeypatch: pytest.MonkeyPatch) -> None:
    dumps = json.dumps

    def broken(value: Any, **options: Any) -> str:
        text = dumps(value, **options)
        return text + "\ud800" if value.get("source") == "recorded" and options else text

    monkeypatch.setattr(capture.json, "dumps", broken)  # the text cannot be written as UTF-8
    monkeypatch.setattr(capture, "check_list", lambda raw: "same")
    assert box.run("good", "good") == 2
    assert [p.name for p in box.out.iterdir()] == ["attempts"]


def test_a_note_of_another_program_is_kept(box: Box) -> None:
    box.notes.mkdir()
    path = box.notes / f"{SLUG}.failed"
    path.write_text("the scanner timed out\n")
    assert box.run("dies") == 1 and box.note() == "the scanner timed out\n"
    (box.state / "count").unlink()
    assert box.run("good", "good") == 0 and box.note() == "the scanner timed out\n"


def test_our_own_note_is_replaced_and_then_cleared(box: Box) -> None:
    for kind, reason in (("dies", "the server stopped"), ("no-tools", "listed no tools")):
        assert box.run(kind) == 1 and reason in box.note().splitlines()[0]
        (normal := box.state / "normal").touch()  # others can read the note as any new file
        assert (box.notes / f"{SLUG}.failed").stat().st_mode == normal.stat().st_mode
        (box.state / "count").unlink()
    assert box.run("good", "good") == 0 and not list(box.notes.iterdir())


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
