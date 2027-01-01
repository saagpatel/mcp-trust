"""The closed box, with a stand-in for colima and docker. Nothing here starts either."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import spec_shift_box as box  # noqa: E402  # pyright: ignore[reportMissingImports]


@pytest.fixture(autouse=True)
def cache(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The real image cache is never touched by a test."""
    path = tmp_path / "cache"
    monkeypatch.setattr(box, "CACHE", path)
    return path


class StandIn:
    def __init__(
        self,
        *,
        probe: str = "closed\n",
        existing: tuple[str, ...] = (),
        fail: str | None = None,
    ) -> None:
        self.commands: list[list[str]] = []
        self.probe = probe
        self.profiles = set(existing)
        self.fail = fail  # a word: commands containing it exit 1 ("slow:" times out)

    def __call__(self, command: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        self.commands.append(command)
        out, code = "", 0
        if command[:3] == ["colima", "list", "--json"]:
            out = "".join(json.dumps({"name": name}) + "\n" for name in sorted(self.profiles))
        elif command[:2] == ["colima", "start"]:
            self.profiles.add(command[command.index("--profile") + 1])
            (box.CACHE / "caches").mkdir(parents=True, exist_ok=True)
            (box.CACHE / "caches" / "image").write_text("downloaded")
        elif command[:2] == ["colima", "delete"]:
            self.profiles.discard(command[command.index("--profile") + 1])
        elif command[:2] == ["colima", "ssh"]:
            out = self.probe
        if self.fail and self.fail.removeprefix("slow:") in command:
            if self.fail.startswith("slow:"):
                raise subprocess.TimeoutExpired(command, 1)
            code = 1
        return subprocess.CompletedProcess(command, code, stdout=out, stderr="boom")

    def deleted(self) -> list[str]:
        return [c[c.index("--profile") + 1] for c in self.commands if c[:2] == ["colima", "delete"]]


def _answers(ok_for: set[str]):
    def fake_trial(command: list[str], way: str, **_kwargs: Any) -> dict[str, Any]:
        answered = way == "old" or any(name in " ".join(command) for name in ok_for)
        return {
            "way": way,
            "status": "answered" if answered else "refused",
            "tools": ["a", "convert_time", "get_current_time"] if answered else [],
            "call": {"outcome": "ok", "text": "x"} if answered else None,
            "error": None,
        }

    return fake_trial


def _summary(out: Path) -> list[dict[str, Any]]:
    [path] = out.glob("*/summary.json")
    return json.loads(path.read_text())


def test_the_server_runs_without_network_mounts_or_rights() -> None:
    command = box.run_command("p", box.SERVERS[0], "p9-everything", "old")
    joined = " ".join(command)
    for flag in ("--network none", "--read-only", "--cap-drop ALL", "--user 65534:65534"):
        assert flag in joined
    assert "--volume" not in command and "-v" not in command and "--mount" not in command


def test_the_fetch_step_runs_no_package_code() -> None:
    for server in (box.CONTROL, *box.SERVERS):
        text = box.dockerfile(server, None)
        wanted = "--ignore-scripts" if server.kind == "npm" else "--only-binary :all:"
        assert wanted in text


@pytest.mark.parametrize(
    "text", ["yesterday", "2026-07-18; rm -rf /", "2026-07-18\nRUN x", "2026-13-40", "20260718"]
)
def test_only_a_plain_date_reaches_a_build_command(tmp_path: Path, text: str) -> None:
    stand_in = StandIn()
    with pytest.raises(SystemExit):
        box.main(["--out", str(tmp_path), "--as-of", text], run=stand_in)
    assert stand_in.commands == []


def test_an_existing_profile_is_refused_and_never_deleted(tmp_path: Path) -> None:
    stand_in = StandIn(existing=("mine",))
    with pytest.raises(SystemExit, match="already exists"):
        box.main(["--out", str(tmp_path), "--profile", "mine"], run=stand_in)
    assert [c[:2] for c in stand_in.commands] == [["colima", "list"]]


def test_each_run_makes_its_own_profile_and_deletes_only_that(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(box, "trial", _answers({"p9-"}))
    first, second = StandIn(existing=("p9-box",)), StandIn(existing=("p9-box",))
    assert box.main(["--out", str(tmp_path)], run=first) == 0
    assert box.main(["--out", str(tmp_path)], run=second) == 0
    assert first.deleted() != second.deleted()
    assert first.profiles == second.profiles == {"p9-box"}
    start = next(c for c in first.commands if c[:2] == ["colima", "start"])
    assert "--ssh-config=false" in start and start[start.index("--mount") + 1] == "none"
    assert len(list(tmp_path.glob("*/summary.json"))) == 2


def test_nothing_runs_if_the_box_shares_anything(tmp_path: Path) -> None:
    stand_in = StandIn(probe="")
    with pytest.raises(SystemExit, match="REFUSED"):
        box.main(["--out", str(tmp_path)], run=stand_in)
    assert not any(command[:1] == ["docker"] for command in stand_in.commands)
    assert stand_in.profiles == set()


def test_a_cache_that_was_already_there_is_kept(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, cache: Path
) -> None:
    monkeypatch.setattr(box, "trial", _answers({"p9-"}))
    box.main(["--out", str(tmp_path / "a")], run=StandIn())
    assert not (cache / "caches").exists()  # this run filled it, so this run removed it
    (cache / "caches").mkdir(parents=True)
    (cache / "caches" / "older").write_text("someone else's")
    box.main(["--out", str(tmp_path / "b")], run=StandIn())
    assert (cache / "caches" / "older").exists()


def test_a_control_that_fails_twice_stops_every_other_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(box, "trial", _answers(set()))
    assert box.main(["--out", str(tmp_path)], run=StandIn()) == 1
    assert [entry["server"] for entry in _summary(tmp_path)] == ["control-time"] * 2


def test_a_retried_control_keeps_both_sets_of_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[str] = []

    def flaky(command: list[str], way: str, **kwargs: Any) -> dict[str, Any]:
        calls.append(way)
        return _answers(set() if len(calls) <= 2 else {"p9-control"})(command, way, **kwargs)

    monkeypatch.setattr(box, "trial", flaky)
    assert box.main(["--out", str(tmp_path)], run=StandIn()) == 0
    names = {path.name for path in tmp_path.glob("*/control-time-*")}
    assert {f"control-time-{n}.{way}.json" for n in (1, 2) for way in ("old", "new")} <= names
    results = [entry["result"] for entry in _summary(tmp_path)]
    assert results == ["refuses_new_way", "same"] + ["refuses_new_way"] * 3


@pytest.mark.parametrize("fail", ["freeze", "slow:freeze", "build", "slow:build"])
def test_a_failed_step_is_recorded_not_raised(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fail: str
) -> None:
    monkeypatch.setattr(box, "trial", _answers({"p9-"}))
    stand_in = StandIn(fail=fail)
    assert box.main(["--out", str(tmp_path)], run=stand_in) == 1
    assert [entry["result"] for entry in _summary(tmp_path)] == ["could_not_run"] * 2
    assert stand_in.profiles == set()


def test_a_later_failure_keeps_what_was_already_tried(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(box, "trial", _answers({"p9-"}))
    box.main(["--out", str(tmp_path)], run=StandIn(fail="ls"))  # the npm inventory only
    results = {entry["server"]: entry["result"] for entry in _summary(tmp_path)}
    assert results["everything"] == results["filesystem"] == "could_not_run"
    assert results["control-time"] == results["basic-memory"] == "same"
