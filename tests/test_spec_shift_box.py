"""The closed box, with a stand-in for colima and docker. Nothing here starts either."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import spec_shift_box as box  # noqa: E402  # pyright: ignore[reportMissingImports]


class StandIn:
    def __init__(self, probe: str = "closed\n") -> None:
        self.commands: list[list[str]] = []
        self.probe = probe

    def __call__(self, command: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        self.commands.append(command)
        out = self.probe if command[:2] == ["colima", "ssh"] else ""
        return subprocess.CompletedProcess(command, 0, stdout=out, stderr="")


def _answers(ok_for: set[str]):
    def fake_trial(command: list[str], way: str, **_kwargs: Any) -> dict[str, Any]:
        answered = way == "old" or any(name in " ".join(command) for name in ok_for)
        return {
            "way": way,
            "status": "answered" if answered else "refused",
            "tools": ["a"] if answered else [],
            "call": {"ok": True, "text": "x"} if answered else None,
            "error": None,
        }

    return fake_trial


def test_the_server_runs_without_network_mounts_or_rights() -> None:
    command = box.run_command(box.SERVERS[0], "p9-everything", "old")
    joined = " ".join(command)
    for flag in ("--network none", "--read-only", "--cap-drop ALL", "--user 65534:65534"):
        assert flag in joined
    assert "--volume" not in command and "-v" not in command and "--mount" not in command


def test_the_fetch_step_runs_no_package_code() -> None:
    for server in (box.CONTROL, *box.SERVERS):
        text = box.dockerfile(server, None)
        wanted = "--ignore-scripts" if server.kind == "npm" else "--only-binary :all:"
        assert wanted in text


def test_a_control_that_fails_twice_stops_every_other_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(box, "trial", _answers(set()))
    results = box.run_all(tmp_path, None, StandIn())
    assert [entry["server"] for entry in results] == ["control-time", "control-time"]


def test_a_passing_control_lets_the_three_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(box, "trial", _answers({"p9-control-time"}))
    results = box.run_all(tmp_path, None, StandIn())
    assert [entry["result"] for entry in results] == ["same"] + ["refuses_new_way"] * 3


def test_nothing_runs_if_the_box_can_see_the_home_folder(tmp_path: Path) -> None:
    stand_in = StandIn(probe="")
    with pytest.raises(SystemExit, match="REFUSED"):
        box.main(["--out", str(tmp_path)], run=stand_in)
    assert not any(command[:1] == ["docker"] for command in stand_in.commands)
    assert stand_in.commands[-1][:2] == ["colima", "delete"]
    assert "none" in stand_in.commands[0]  # no folder is shared into the box
