"""The closed box, with a stand-in for colima and docker. Nothing here starts either."""

from __future__ import annotations

import json
import signal
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import spec_shift_box as box  # noqa: E402  # pyright: ignore[reportMissingImports]


class StandIn:
    def __init__(
        self,
        *,
        probe: str = "closed\n",
        existing: tuple[str, ...] = (),
        fail: str | None = None,
        probe_code: int = 0,
    ) -> None:
        self.commands: list[list[str]] = []
        self.probe = probe
        self.profiles = set(existing)
        self.fail = fail  # a word: commands containing it exit 1 ("slow:" times out)
        self.probe_code = probe_code

    def __call__(self, command: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        self.commands.append(command)
        out, code = "", 0
        if command[:3] == ["colima", "list", "--json"]:
            out = "".join(json.dumps({"name": name}) + "\n" for name in sorted(self.profiles))
        elif command[:2] == ["colima", "start"]:
            self.profiles.add(command[command.index("--profile") + 1])
        elif command[:2] == ["colima", "delete"]:
            self.profiles.discard(command[command.index("--profile") + 1])
        elif command[:2] == ["colima", "ssh"]:
            out, code = self.probe, self.probe_code
        if self.fail and self.fail.removeprefix("slow:") in command:
            if self.fail.startswith("slow:"):
                raise subprocess.TimeoutExpired(command, 1)
            code = 1
        return subprocess.CompletedProcess(command, code, stdout=out, stderr="boom")

    def deleted(self) -> list[str]:
        return [c[c.index("--profile") + 1] for c in self.commands if c[:2] == ["colima", "delete"]]


_UTC_NOW = '{"timezone": "UTC", "datetime": "2027-01-01T18:00:00+00:00"}'


def _answers(ok_for: set[str], text: str = _UTC_NOW):
    def fake_trial(command: list[str], way: str, **_kwargs: Any) -> dict[str, Any]:
        answered = way == "old" or any(name in " ".join(command) for name in ok_for)
        return {
            "way": way,
            "status": "answered" if answered else "refused",
            "tools": ["a", "convert_time", "get_current_time"] if answered else [],
            "call": {"outcome": "ok", "text": text, "digest": "d"} if answered else None,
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


def test_an_existing_profile_is_refused_and_never_deleted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(box.secrets, "token_hex", lambda _n: "taken")
    stand_in = StandIn(existing=("p9-box-taken",))
    with pytest.raises(SystemExit, match="already exists"):
        box.main(["--out", str(tmp_path)], run=stand_in)
    assert [c[:2] for c in stand_in.commands] == [["colima", "list"]]


def test_a_box_that_failed_to_start_is_left_and_named(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Someone else may have taken the name between the listing and the start."""
    monkeypatch.setattr(box.secrets, "token_hex", lambda _n: "raced")
    stand_in = StandIn(fail="start")
    with pytest.raises(RuntimeError):
        box.main(["--out", str(tmp_path)], run=stand_in)
    assert stand_in.deleted() == []
    assert "colima delete --profile p9-box-raced" in capsys.readouterr().err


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


def test_a_box_that_stays_is_a_failure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(box, "trial", _answers({"p9-"}))
    stuck = StandIn()

    def keep(command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        if command[:2] == ["colima", "delete"]:
            return subprocess.CompletedProcess(command, 1, stdout="", stderr="in use")
        return stuck(command, **kwargs)

    assert box.main(["--out", str(tmp_path / "stuck")], run=keep) == 1
    [state] = (tmp_path / "stuck").glob("*/box.json")
    assert json.loads(state.read_text())["deleted"] is False


def test_a_failed_deletion_is_not_success_even_if_the_profile_is_unlisted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(box, "trial", _answers({"p9-"}))
    assert box.main(["--out", str(tmp_path)], run=StandIn(fail="delete")) == 1
    [state] = tmp_path.glob("*/box.json")
    assert json.loads(state.read_text())["deleted"] is False


def test_the_removal_command_is_said_even_when_the_receipt_cannot_be_written(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(box, "trial", _answers({"p9-"}))
    write = box._write_whole

    def full(path: Path, text: str) -> None:
        if path.name == "box.json":
            raise OSError("disk full")
        write(path, text)

    monkeypatch.setattr(box, "_write_whole", full)
    with pytest.raises(OSError, match="disk full"):
        box.main(["--out", str(tmp_path)], run=StandIn(fail="delete"))
    assert (
        "NOT SHOWN DELETED, remove with: colima delete --profile p9-box-" in capsys.readouterr().out
    )


def test_every_docker_command_gets_only_what_it_is_given(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ("BUILDX_BUILDER", "DOCKER_CONTEXT", "HTTPS_PROXY", "DOCKER_CONFIG"):
        monkeypatch.setenv(name, "set-on-this-mac")
    trials: list[dict[str, Any]] = []

    def trial(command: list[str], way: str, **kwargs: Any) -> dict[str, Any]:
        trials.append({"command": command, "env": kwargs["env"]})
        return _answers({"p9-"})(command, way)

    monkeypatch.setattr(box, "trial", trial)
    seen: list[tuple[list[str], dict[str, str], str]] = []

    class Watching(StandIn):
        def __call__(self, command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            if command[0] == "docker":
                config = Path(kwargs["env"]["DOCKER_CONFIG"], "config.json").read_text()
                seen.append((command, kwargs["env"], config))
            return super().__call__(command, **kwargs)

    assert box.main(["--out", str(tmp_path)], run=Watching()) == 0
    assert seen and trials
    for command, env, config in seen:
        assert command[1:3] == ["--host", env["DOCKER_HOST"]]
        assert set(env) == {"PATH", "HOME", "DOCKER_CONFIG", "DOCKER_HOST"}
        assert env["PATH"] == box.SYSTEM_PATH and env["HOME"] != str(Path.home())
        assert env["DOCKER_HOST"].endswith("/docker.sock") and "/p9-box-" in env["DOCKER_HOST"]
        assert set(json.loads(config)) == {"cliPluginsExtraDirs"}
        if "build" in command:
            assert command[3:7] == ["buildx", "build", "--builder", "default"]
        if "run" in command:
            assert command[command.index("--pull") + 1] == "never"
    for made in trials:
        assert set(made["env"]) == {"PATH", "HOME", "DOCKER_CONFIG", "DOCKER_HOST"}
        assert made["command"][made["command"].index("--pull") + 1] == "never"


@pytest.mark.parametrize("signum", [signal.SIGTERM, signal.SIGHUP])
def test_a_run_that_is_told_to_end_still_deletes_its_box(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, signum: signal.Signals
) -> None:
    def ended(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        signal.raise_signal(signum)
        raise AssertionError("the signal did not end the run")

    monkeypatch.setattr(box, "trial", ended)
    before = signal.getsignal(signum)
    stand_in = StandIn()
    with pytest.raises(SystemExit):
        box.main(["--out", str(tmp_path)], run=stand_in)
    assert len(stand_in.deleted()) == 1
    [state] = tmp_path.glob("*/box.json")
    assert json.loads(state.read_text())["deleted"] is True
    assert signal.getsignal(signum) == before


@pytest.mark.parametrize("fail", ["ls", "slow:ls"])
def test_a_ruling_that_could_not_run_is_not_success(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fail: str
) -> None:
    monkeypatch.setattr(box, "trial", _answers({"p9-"}))
    argv = ["--out", str(tmp_path), "--only", "everything"]
    assert box.main(argv, run=StandIn(fail=fail)) == 1
    assert _summary(tmp_path)[-1]["result"] == "could_not_run"


@pytest.mark.parametrize(("probe", "code"), [("", 0), ("closed\n", 1), ("", 2)])
def test_nothing_runs_unless_the_box_is_shown_closed(tmp_path: Path, probe: str, code: int) -> None:
    stand_in = StandIn(probe=probe, probe_code=code)
    with pytest.raises(SystemExit, match="REFUSED"):
        box.main(["--out", str(tmp_path)], run=stand_in)
    assert not any(command[:1] == ["docker"] for command in stand_in.commands)
    assert stand_in.profiles == set()


@pytest.mark.parametrize(
    ("mounts", "closed"),
    [
        ("/dev/vda1 / ext4 rw 0 0\n", True),
        ("share /x virtiofs rw 0 0\n", False),
        (None, False),  # a mount list that cannot be read
    ],
)
def test_the_probe_tells_no_match_from_an_error(
    tmp_path: Path, mounts: str | None, closed: bool
) -> None:
    """The real shell line, with this Mac's paths swapped for ones in *tmp_path*."""
    stand_in = StandIn()
    box.check_closed("p", stand_in)
    probe = stand_in.commands[0][-1]
    table = tmp_path / "mounts"
    if mounts is not None:
        table.write_text(mounts)
    probe = probe.replace(str(Path.home()), str(tmp_path / "no-home"))
    done = subprocess.run(
        ["sh", "-c", probe.replace("/proc/mounts", str(table))],
        capture_output=True,
        text=True,
        check=False,
    )
    assert (done.returncode == 0 and done.stdout.strip() == "closed") is closed


def test_an_interrupted_write_leaves_the_earlier_summary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "summary.json"
    box._write_whole(path, "first")

    def fail(*_args: Any) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(box.os, "replace", fail)
    with pytest.raises(OSError):
        box._write_whole(path, "second")
    assert path.read_text() == "first"


def test_a_control_that_fails_twice_stops_every_other_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(box, "trial", _answers(set()))
    assert box.main(["--out", str(tmp_path)], run=StandIn()) == 1
    assert [entry["server"] for entry in _summary(tmp_path)] == ["control-time"] * 2


@pytest.mark.parametrize(
    "text",
    [
        'missing field "datetime"',
        '{"datetime":"x"}',
        '{"timezone": "UTC", "datetime": "2027-01-01T18:00:00"}',
        '{"timezone": "Asia/Tokyo", "datetime": "2027-01-02T03:00:00+09:00"}',
        '["datetime"]',
    ],
)
def test_a_control_that_gives_no_utc_time_stops_every_ruling(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, text: str
) -> None:
    monkeypatch.setattr(box, "trial", _answers({"p9-"}, text))
    assert box.main(["--out", str(tmp_path)], run=StandIn()) == 1
    assert [entry["server"] for entry in _summary(tmp_path)] == ["control-time"] * 2
    assert {entry["result"] for entry in _summary(tmp_path)} == {"could_not_run"}


class BadList(StandIn):
    """Lists profiles badly, from the start or only once a box has been deleted."""

    def __init__(self, record: str, *, after_delete: bool) -> None:
        super().__init__()
        self.record, self.after_delete = record, after_delete

    def __call__(self, command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        done = super().__call__(command, **kwargs)
        broken = not self.after_delete or bool(self.deleted())
        if command[:3] == ["colima", "list", "--json"] and broken:
            return subprocess.CompletedProcess(command, 0, stdout=self.record + "\n", stderr="")
        return done


@pytest.mark.parametrize("record", ["null", "[]", "{}", '{"name": null}', '{"name": 7}'])
def test_a_profile_list_that_cannot_be_read_shows_nothing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    record: str,
) -> None:
    monkeypatch.setattr(box, "trial", _answers({"p9-"}))
    before = BadList(record, after_delete=False)
    with pytest.raises(ValueError, match="no name"):
        box.main(["--out", str(tmp_path / "a")], run=before)
    assert not any(command[:2] == ["colima", "start"] for command in before.commands)

    after = BadList(record, after_delete=True)
    assert box.main(["--out", str(tmp_path / "b")], run=after) == 1
    assert "NOT SHOWN DELETED" in capsys.readouterr().out
    [state] = (tmp_path / "b").glob("*/box.json")
    assert json.loads(state.read_text())["deleted"] is False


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


# "-S" is in the Python inventory command and in no other.
@pytest.mark.parametrize("fail", ["-S", "slow:-S", "build", "slow:build"])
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


def _python(code: str) -> list[str]:
    return [sys.executable, "-c", code]


def test_captured_output_is_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(box, "MAX_STDOUT", 10_000)
    monkeypatch.setattr(box, "STDERR_TAIL", 100)
    loud = box.bounded_run(_python("while True: print('x' * 1000)"), timeout=30)
    assert loud.returncode != 0 and len(loud.stdout) <= 10_000
    assert "output limit" in loud.stderr
    noisy = box.bounded_run(
        _python("import sys; sys.stderr.write('y' * 100_000); print('ok')"), timeout=30
    )
    assert (noisy.returncode, noisy.stdout.strip(), len(noisy.stderr)) == (0, "ok", 100)
    with pytest.raises(subprocess.TimeoutExpired):
        box.bounded_run(_python("import time; time.sleep(30)"), timeout=1)


def test_the_inventory_uses_no_tool_a_package_can_replace() -> None:
    for server in (box.CONTROL, *box.SERVERS):
        assert box.parts_command(server)[0].startswith("/usr/local/bin/")
    assert "--log-driver" in box.ISOLATION


def test_the_python_inventory_lists_this_environment() -> None:
    """The listing line itself, run with this interpreter."""
    code = box.parts_command(box.CONTROL)[-1]
    done = subprocess.run(
        [sys.executable, "-I", "-S", "-c", code], capture_output=True, text=True, check=False
    )
    assert done.returncode == 0, done.stderr
