"""The isolated runner and the command line, tested with a stand-in for uv."""

from __future__ import annotations

import hashlib
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from mcp_trust.core.grading import DANGER_DIMENSIONS
from mcp_trust.regrade import harness as h
from mcp_trust.regrade import runner

FIX = Path(__file__).parent / "fixtures" / "regrade"
CLOCK = FIX / "raw-made-up-clock.json"
PINS = ["--old", "mcp-audits==3.0.0", "--new", "mcp-audits==3.0.0"]
GOOD = {
    "scanner_version": "3.0.0",
    "dimensions": dict.fromkeys(DANGER_DIMENSIONS, 1.0),
    "annotation_coverage": 0.5,
    "findings": [],
    "incomplete_reasons": [],
    "input_sha256": h.input_sha256(h.load_raw(CLOCK)),
    "python": "3.15.0",
    "dependencies": {"mcp-audits": "3.0.0"},
}


def fake_runner(out: dict[str, Any]) -> h.Runner:
    return lambda path: out


def fake_uv(tmp_path: Path, body: str) -> Path:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    exe = bin_dir / "uv"
    exe.write_text(f"#!{sys.executable}\n" + body, encoding="utf-8")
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
    out = runner.uv_runner(str(wheel), offline=True)(CLOCK)
    assert "SECRET_TOKEN_FOR_TEST" not in out["env"] and "PATH" in out["env"]
    argv = out["argv"]
    assert argv[:5] == ["run", "--no-project", "--isolated", "--no-build", "--with"]
    assert "--offline" in argv and "-I" in argv
    assert out["requirement_sha256"] == hashlib.sha256(b"wheel bytes").hexdigest()
    assert out["requirement"] == wheel.name


@pytest.mark.parametrize("leader_ended", [False, True])
def test_a_timeout_ends_the_whole_process_group(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, leader_ended: bool
) -> None:
    pidfile = tmp_path / "child.pid"
    # leader_ended: uv is gone but a child in a session of its own keeps the output open,
    # so the timeout still comes, and on macOS ending the group then raises PermissionError.
    detach = ", start_new_session=True" if leader_ended else ""
    tail = "" if leader_ended else "time.sleep(60)\n"
    bin_dir = fake_uv(
        tmp_path,
        "import subprocess, sys, time\n"
        f"c = subprocess.Popen(['sleep', '60']{detach}); "
        f"open({str(pidfile)!r}, 'w').write(str(c.pid))\n" + tail,
    )
    monkeypatch.setenv("PATH", f"{bin_dir}:{os.environ['PATH']}")
    if leader_ended:

        def refused(*_args: object) -> None:
            raise PermissionError

        monkeypatch.setattr(runner.os, "killpg", refused)
    with pytest.raises(subprocess.TimeoutExpired):
        # Long enough for the stand-in to write its file on a busy machine.
        runner.uv_runner("mcp-audits==3.0.0", timeout=5)(CLOCK)
    child = int(pidfile.read_text())
    if leader_ended:  # nothing could end it; clean up here
        os.kill(child, signal.SIGKILL)
        return
    for _ in range(50):
        try:
            os.kill(child, 0)
        except ProcessLookupError:
            break
        time.sleep(0.1)
    else:
        os.kill(child, signal.SIGKILL)
        raise AssertionError("the child of the scanner process survived the timeout")


def test_cli_never_overwrites_goes_on_after_a_bad_list_and_exits_nonzero(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(runner, "uv_runner", lambda req, **k: fake_runner(GOOD))
    bad = tmp_path / "bad.json"
    bad.write_text("{}", encoding="utf-8")
    out = tmp_path / "out"
    code = runner.main([str(bad), str(CLOCK), "--out", str(out), *PINS])
    assert code == 1 and (out / "made-up-clock.json").exists()
    assert "FAILED bad.json" in capsys.readouterr().out
    before = (out / "made-up-clock.json").read_bytes()
    assert runner.main([str(CLOCK), "--out", str(out), *PINS]) == 1
    assert (out / "made-up-clock.json").read_bytes() == before
    assert runner.main([str(CLOCK), "--out", str(tmp_path / "fresh"), *PINS]) == 0


def test_a_gradable_list_with_no_scanner_result_fails_and_writes_no_receipt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def broken(path: Path) -> dict[str, Any]:
        raise RuntimeError("worker exited 1")

    monkeypatch.setattr(runner, "uv_runner", lambda req, **k: broken)
    out = tmp_path / "out"
    assert runner.main([str(CLOCK), "--out", str(out), *PINS]) == 1
    assert not (out / "made-up-clock.json").exists()
    assert "no result from scanner run" in capsys.readouterr().out
    monkeypatch.setattr(runner, "uv_runner", lambda req, **k: fake_runner(GOOD))
    assert runner.main([str(CLOCK), "--out", str(out), *PINS]) == 0  # a retry is not blocked
    assert (out / "made-up-clock.json").exists()


def test_a_list_that_cannot_be_graded_still_gets_its_not_tested_receipt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(runner, "uv_runner", lambda req, **k: fake_runner(GOOD))
    out = tmp_path / "out"
    never = FIX / "raw-made-up-never-ran.json"
    assert runner.main([str(never), "--out", str(out), *PINS]) == 0
    written = json.loads((out / "made-up-never-ran.json").read_text(encoding="utf-8"))
    assert {r["status"] for r in written["runs"].values()} == {h.NOT_TESTED}


# The signal comes before ``Popen`` returns: the scanner runs, but nobody holds it yet.
SIGNAL_DURING_START = """
real = runner.subprocess.Popen
def start(*args, **kwargs):
    process = real(*args, **kwargs)
    while not (pid.exists() and pid.read_text()):
        time.sleep(0.05)
    os.kill(os.getpid(), {sig})
    time.sleep(0.2)
    return process
runner.subprocess.Popen = start
"""


@pytest.mark.parametrize("during_start", [False, True])
@pytest.mark.parametrize("sig", [signal.SIGTERM, signal.SIGINT, signal.SIGHUP])
def test_a_signal_ends_the_scanner_process_group_too(
    tmp_path: Path, sig: signal.Signals, during_start: bool
) -> None:
    pidfile = tmp_path / "child.pid"
    bin_dir = fake_uv(
        tmp_path,
        "import subprocess, time\n"
        f"c = subprocess.Popen(['sleep', '60']); open({str(pidfile)!r}, 'w').write(str(c.pid))\n"
        "time.sleep(60)\n",
    )
    code = (
        "import os, time\n"
        "from pathlib import Path\n"
        "from mcp_trust.regrade import runner\n"
        f"pid = Path({str(pidfile)!r})\n"
        + (SIGNAL_DURING_START.format(sig=int(sig)) if during_start else "")
        + f"runner.uv_runner('mcp-audits==3.0.0')(Path({str(CLOCK)!r}))\n"
    )
    env = {**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}"}
    parent = subprocess.Popen([sys.executable, "-c", code], env=env, start_new_session=True)  # noqa: S603, S607
    for _ in range(600):  # two interpreters start here, which takes long on a busy machine
        if pidfile.exists() and pidfile.read_text():
            break
        time.sleep(0.1)
    child = int(pidfile.read_text())
    if not during_start:
        parent.send_signal(sig)
    parent.wait(timeout=60)
    for _ in range(50):
        try:
            os.kill(child, 0)
        except ProcessLookupError:
            return
        time.sleep(0.1)
    os.kill(child, signal.SIGKILL)
    raise AssertionError("the scanner's child survived the signal")


def test_failed_lines_say_why_and_a_note_marks_the_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def slow(path: Path) -> dict[str, Any]:
        raise subprocess.TimeoutExpired("uv", 1)

    def crash(path: Path) -> dict[str, Any]:
        raise RuntimeError("worker exited 1")

    out = tmp_path / "out"
    for fake, reason in ((slow, "the scanner timed out"), (crash, "the scanner run failed")):
        monkeypatch.setattr(runner, "uv_runner", lambda req, f=fake, **k: f)
        assert runner.main([str(CLOCK), "--out", str(out), *PINS]) == 1
        line = capsys.readouterr().out
        assert line.startswith("FAILED raw-made-up-clock.json") and reason in line
        assert "old (" in line and "new (" in line
        assert reason in (out / "made-up-clock.failed").read_text(encoding="utf-8")
    monkeypatch.setattr(runner, "uv_runner", lambda req, **k: fake_runner(GOOD))
    assert runner.main([str(CLOCK), "--out", str(out), *PINS]) == 0
    assert not (out / "made-up-clock.failed").exists()  # a good retry clears the note
    assert runner.main([str(CLOCK), "--out", str(out), *PINS]) == 1  # receipt exists
    assert not (out / "made-up-clock.failed").exists()  # and is not called a failed scan


def test_an_os_error_leaves_only_its_type_in_the_note_and_the_line(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def full_disk(path: Path) -> dict[str, Any]:
        raise OSError(28, "No space left on device: /Users/someone/private/dir/x")

    monkeypatch.setattr(runner, "uv_runner", lambda req, **k: full_disk)
    out = tmp_path / "out"
    assert runner.main([str(CLOCK), "--out", str(out), *PINS]) == 1
    line = capsys.readouterr().out
    note = (out / "made-up-clock.failed").read_text(encoding="utf-8")
    assert "/Users/" not in line and "/Users/" not in note
    assert "OSError" in note and "OSError" in line


def test_reasons_lose_control_and_text_direction_characters() -> None:
    assert h.printable("3.0.0\u202e\x1b[31m\nx") == "3.0.0[31mx"


@pytest.mark.parametrize(
    "version", ["2.7.0\u200b", "2.7.0\u202e", "2.7.0\n", "\x1b2.7.0", "x" * 41, 2.7]
)
def test_a_version_that_cleaning_would_change_is_not_a_version(version: Any) -> None:
    out = {**GOOD, "scanner_version": version}
    run = h.run_one(fake_runner(out), CLOCK, h.load_raw(CLOCK), expect_version=None)
    assert run["status"] == h.NOT_TESTED and "malformed" in run["reason"]
    assert "calibrated" not in run


@pytest.mark.parametrize(
    ("change", "note"),
    [
        ({"tools": "none"}, "made-up-clock.failed"),
        ({"server_id": "../Bad Name"}, "saved.json.failed"),
        (None, "saved.json.failed"),
    ],
)
def test_a_malformed_list_leaves_a_note_until_a_good_retry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, change: dict[str, Any] | None, note: str
) -> None:
    monkeypatch.setattr(runner, "uv_runner", lambda req, **k: fake_runner(GOOD))
    good = CLOCK.read_text(encoding="utf-8")
    saved, out = tmp_path / "saved.json", tmp_path / "out"
    bad = "{" if change is None else json.dumps({**json.loads(good), **change})
    saved.write_text(bad, encoding="utf-8")
    assert runner.main([str(saved), "--out", str(out), *PINS]) == 1
    assert [p.name for p in out.iterdir()] == [note]
    assert (out / note).read_text(encoding="utf-8").strip()
    saved.write_text(good, encoding="utf-8")
    assert runner.main([str(saved), "--out", str(out), *PINS]) == 0
    assert [p.name for p in out.iterdir()] == ["made-up-clock.json"]
