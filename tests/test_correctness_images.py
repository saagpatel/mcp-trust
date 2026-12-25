"""The exam images: every server pinned, every download hashed, nothing run while building."""

from __future__ import annotations

import json
import os
import re
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from scripts import run_correctness_exam as exam

FILES = {path.stem: path for path in sorted(exam.QUESTIONS.glob("*.json"))}


def _questions(slug: str) -> dict[str, Any]:
    return json.loads(FILES[slug].read_text(encoding="utf-8"))


def test_every_questions_file_has_an_image() -> None:
    folders = {path.name for path in exam.IMAGES.iterdir() if path.is_dir()}
    assert set(FILES) == folders == set(exam.servers())


@pytest.mark.parametrize("slug", FILES)
def test_the_image_holds_exactly_the_examined_version(slug: str) -> None:
    questions, folder = _questions(slug), exam.IMAGES / slug
    package, version = questions["package"], questions["version"]
    if questions["registry"] == "npm":
        wanted = json.loads((folder / "package.json").read_text(encoding="utf-8"))
        lock = json.loads((folder / "npm-lock.json").read_text(encoding="utf-8"))["packages"]
        assert wanted["dependencies"] == {package: version}
        assert lock[f"node_modules/{package}"]["version"] == version
        for name, entry in lock.items():
            assert not name or (
                entry["integrity"].startswith("sha512-")
                and entry["resolved"].startswith("https://registry.npmjs.org/")
            )
    else:
        text = (folder / "requirements.txt").read_text(encoding="utf-8")
        assert re.search(rf"^{re.escape(package)}(\[\w+\])?=={re.escape(version)} ", text, re.M)
        pinned = re.findall(r"^[a-z0-9].*$", text, re.M)
        assert all("==" in line and line.endswith("\\") for line in pinned)
        assert text.count("--hash=sha256:") >= len(pinned)


@pytest.mark.parametrize("slug", FILES)
def test_the_libraries_behind_the_answers_are_pinned(slug: str) -> None:
    libraries = exam.servers()[slug]["answers_depend_on"]
    folder = exam.IMAGES / slug
    if _questions(slug)["registry"] == "npm":
        lock = json.loads((folder / "npm-lock.json").read_text(encoding="utf-8"))["packages"]
        found = {
            (name, entry["version"])
            for name in ("mathjs", "culori", "opticquiz-cvd")
            for place, entry in lock.items()
            if place.endswith(f"node_modules/{name}")
        }
    else:
        text = (folder / "requirements.txt").read_text(encoding="utf-8")
        found = set(re.findall(r"^(numpy|mpmath|sympy)==(\S+) ", text, re.M))
        found = {item for item in found if item[0] in libraries}
    assert found == set(libraries.items())


def test_the_math_server_has_what_its_matrix_tools_need() -> None:
    assert "numpy" in exam.servers()["clouatre-labs-math-mcp-learning-server"]["answers_depend_on"]


@pytest.mark.parametrize("slug", FILES)
def test_the_build_labels_the_image_with_the_examined_package(slug: str, tmp_path: Path) -> None:
    questions = _questions(slug)
    command = exam.build_command(slug, questions, tmp_path / "id")
    label = f"{questions['registry']}:{questions['package']}@{questions['version']}"
    assert f"PACKAGE={label}" in command
    assert Path(command[command.index("--file") + 1]).is_file()
    assert command[-1] == str(exam.IMAGES / slug)


def test_builds_run_no_code_of_the_examined_packages() -> None:
    npm = (exam.IMAGES / "npm.Dockerfile").read_text(encoding="utf-8")
    pypi = (exam.IMAGES / "pypi.Dockerfile").read_text(encoding="utf-8")
    assert "npm ci --ignore-scripts" in npm
    assert re.search(r"RUN npm ci [^\n]*\\\n    && npm cache clean --force\n", npm)
    assert "--only-binary :all: --require-hashes" in pypi
    for text in (npm, pypi):
        assert re.search(r"^FROM \S+@sha256:[0-9a-f]{64}$", text, re.M)


@pytest.mark.parametrize(
    ("control", "closed", "problem"),
    [
        ({}, {}, "proves nothing"),
        ({"answer": False}, {"verdict": "right"}, "proves nothing"),
        ({"answer": True}, {"verdict": "wrong"}, "not shown to be closed"),
        ({"answer": True}, {"verdict": "not tested"}, "not shown to be closed"),
        ({"answer": True}, {"verdict": "right"}, None),
    ],
)
def test_the_exam_stops_unless_the_closed_network_is_shown(
    control: dict[str, Any],
    closed: dict[str, Any],
    problem: str | None,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    (tmp_path / "homemade.id").write_text("sha256:a", encoding="utf-8")
    monkeypatch.setattr(exam, "build", lambda command, what: None)
    answers = iter([(0, {"results": [control]}), (0, {"results": [closed]})])
    monkeypatch.setattr(exam, "_exam", lambda *args: next(answers))
    monkeypatch.setattr(exam, "remove_container", lambda name: None)
    if problem is None:
        exam.prove_no_way_out(tmp_path, tmp_path)
    else:
        with pytest.raises(exam.ExamError, match=problem):
            exam.prove_no_way_out(tmp_path, tmp_path)


@pytest.fixture
def stand_ins(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A docker, a runner and a clean checkout that only pretend. Results in tmp_path/out."""
    python = f"#!{sys.executable}\nimport json, os, pathlib, signal, sys, time\n"
    here = f"here = pathlib.Path({str(tmp_path)!r})\n"
    docker = """
with (here / "docker.log").open("a") as log:
    log.write(" ".join(sys.argv[1:]) + "\\n")
if (here / "docker-off").exists() or sys.argv[1] == "build" and (here / "no-build").exists():
    sys.exit("a long story")
if sys.argv[1] == "build" and (here / "slow-build").exists():
    (here / "building").write_text(str(os.getpid()))
    time.sleep(60)
if sys.argv[1] == "build":
    pathlib.Path(sys.argv[sys.argv.index("--iidfile") + 1]).write_text("sha256:a")
"""
    # Removing the container takes a second, much longer than subprocess.run would wait.
    node = """
args = sys.argv
questions = json.loads(pathlib.Path(args[args.index("--questions") + 1]).read_text())
if questions["server"] == "a":
    loose = questions["questions"][0]["read"].get("pattern")
    if not loose:
        kept = {"read": questions["questions"][0]["read"]}
        if (here / "forgets-read").exists():
            kept = {}
        pathlib.Path(args[args.index("--out") + 1]).write_text(json.dumps({"results": [kept]}))
    sys.exit(0 if (here / "old-kit").exists() else 2 if loose else 3)
seen = []
def stop(*_):
    seen.append(1)
    if (here / "frozen").exists():
        (here / f"ignored-{len(seen)}").write_text("x")
        return
    time.sleep(1)
    (here / "removed").write_text("")
    sys.exit(130)
signal.signal(signal.SIGTERM, stop)
control = questions["server"] == "homemade" and "--image" not in args
if (control and (here / "hang-control").exists()) or (
    questions["server"] != "homemade" and (here / "hang").exists()
):
    (here / "asked").write_text(" ".join(args))
    time.sleep(60)
results = [{"id": q["id"], "verdict": "right", "answer": "--image" not in args}
           for q in questions["questions"]]
pathlib.Path(args[args.index("--out") + 1]).write_text(json.dumps({"results": results}))
"""
    git = """
print("" if "status" in sys.argv else "c0ffee")
if "status" in sys.argv and (here / "changed").exists():
    print(" M run.mjs")
"""
    for name, body in (("docker", docker), ("node", node), ("git", git)):
        (tmp_path / name).write_text(python + here + body, encoding="utf-8")
        (tmp_path / name).chmod(0o755)
    folder = tmp_path / "kit" / "examples" / "correctness-exam"
    folder.mkdir(parents=True)
    (folder / "run.mjs").write_text("", encoding="utf-8")
    network = {"server": "homemade", "questions": [{"id": "no-way-out"}]}
    (folder / "network-questions.json").write_text(json.dumps(network), encoding="utf-8")
    monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setattr(exam, "MIN_FREE_BYTES", 0)
    return tmp_path


def _main(folder: Path) -> int:
    only = ["--only", "nanocalcs-calculators"]
    return exam.main([str(folder / "kit"), str(folder / "out"), *only])


def test_a_whole_exam_records_the_runner_and_the_libraries(stand_ins: Path) -> None:
    assert _main(stand_ins) == 0
    about = json.loads((stand_ins / "out" / "about.json").read_text(encoding="utf-8"))
    assert about == {"mcp_kit_commit": "c0ffee", "answers_depend_on": {"nanocalcs-calculators": {}}}
    assert (stand_ins / "out" / "nanocalcs-calculators.2.json").exists()
    assert _main(stand_ins) == 1


TOO_OLD = (
    "this mcp-kit is too old for these questions; it must record how a reply is read "
    "(version 0.3.0 or later)"
)


@pytest.mark.parametrize(
    ("trouble", "line"),
    [
        ("docker-off", "Docker does not answer. Start it and try again."),
        ("no-build", "the image of the homemade server did not build"),
        ("old-kit", TOO_OLD),
        ("forgets-read", TOO_OLD),
        ("changed", "the mcp-kit checkout must be a git checkout without changes"),
    ],
)
def test_trouble_before_the_exam_is_one_line_and_does_not_block_a_retry(
    trouble: str, line: str, stand_ins: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (stand_ins / trouble).write_text("", encoding="utf-8")
    assert _main(stand_ins) == 1
    assert capsys.readouterr().err == f"{line}\n"
    (stand_ins / trouble).unlink()
    assert _main(stand_ins) == 0


def test_little_disk_stops_the_exam_before_docker(
    stand_ins: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(exam, "MIN_FREE_BYTES", 10**18)
    assert _main(stand_ins) == 1
    assert "30 GB" in capsys.readouterr().err
    assert not (stand_ins / "docker.log").exists()


def test_the_disk_is_checked_again_before_each_build(
    stand_ins: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    checks = iter([True, True, False])
    usage = type("Usage", (), {"free": property(lambda _self: 0 if next(checks) else -1)})
    monkeypatch.setattr(exam.shutil, "disk_usage", lambda _path: usage())
    assert _main(stand_ins) == 1
    assert (stand_ins / "docker.log").read_text(encoding="utf-8").count("build ") == 1


def _start(folder: Path, waiting_for: str) -> subprocess.Popen[bytes]:
    """Run the script by itself and return once a stand-in has written a file."""
    code = (
        "import sys; from scripts import run_correctness_exam as exam; exam.MIN_FREE_BYTES = 0; "
        "sys.exit(exam.main(sys.argv[1:]))"
    )
    args = [str(folder / "kit"), str(folder / "out"), "--only", "nanocalcs-calculators"]
    with (folder / "said").open("wb") as said:
        process = subprocess.Popen([sys.executable, "-c", code, *args], cwd=exam.ROOT, stderr=said)
    _wait_for(folder / waiting_for)
    return process


def _wait_for(path: Path) -> None:
    deadline = time.monotonic() + 30
    while not (path.exists() and path.read_text(encoding="utf-8")):
        assert time.monotonic() < deadline
        time.sleep(0.02)


STOPS = pytest.mark.parametrize("number", exam.STOP_SIGNALS)


@STOPS
def test_stopping_waits_until_the_runner_has_removed_its_container(
    number: signal.Signals, stand_ins: Path
) -> None:
    (stand_ins / "hang").write_text("", encoding="utf-8")
    process = _start(stand_ins, "asked")
    process.send_signal(number)
    assert process.wait(timeout=30) == 130
    assert (stand_ins / "removed").exists()
    assert (stand_ins / "said").read_text(encoding="utf-8") == "stopped\n"


@STOPS
def test_stopping_during_a_build_ends_the_build(number: signal.Signals, stand_ins: Path) -> None:
    (stand_ins / "slow-build").write_text("", encoding="utf-8")
    process = _start(stand_ins, "building")
    process.send_signal(number)
    assert process.wait(timeout=30) == 130
    # The build is killed. Its process number stays until the system has cleaned it up.
    build, deadline = int((stand_ins / "building").read_text("utf-8")), time.monotonic() + 20
    with pytest.raises(ProcessLookupError):
        while time.monotonic() < deadline:
            os.kill(build, 0)
            time.sleep(0.05)


def test_a_third_signal_kills_a_frozen_runner(stand_ins: Path) -> None:
    for name in ("hang", "frozen"):
        (stand_ins / name).write_text("", encoding="utf-8")
    process = _start(stand_ins, "asked")
    for count in ("1", "2"):
        process.send_signal(signal.SIGTERM)
        _wait_for(stand_ins / f"ignored-{count}")
    assert process.poll() is None
    process.send_signal(signal.SIGTERM)
    assert process.wait(timeout=30) == 130
    # The killed runner could not remove its container, so the person has to find it.
    # The image keeps the containers of other exams on the same Docker out of the list.
    said = (stand_ins / "said").read_text(encoding="utf-8")
    assert "--filter name=correctness-exam- --filter ancestor=sha256:a\n" in said


@pytest.mark.parametrize("stops", [1, 3])
@pytest.mark.parametrize("broken", [False, True])
def test_stopping_during_the_control_removes_exactly_its_container(
    stops: int, broken: bool, stand_ins: Path
) -> None:
    for name in ("hang-control", *(["frozen"] if stops == 3 else [])):
        (stand_ins / name).write_text("", encoding="utf-8")
    process = _start(stand_ins, "asked")
    if broken:
        (stand_ins / "docker-off").write_text("", encoding="utf-8")
    for count in range(1, stops + 1):
        process.send_signal(signal.SIGTERM)
        if count < stops:
            _wait_for(stand_ins / f"ignored-{count}")
    assert process.wait(timeout=30) == 130
    started = (stand_ins / "asked").read_text(encoding="utf-8")
    name = re.search(r"--name (correctness-exam-control-[0-9a-f-]{36}) ", started)
    assert name is not None
    remove = f"rm --force {name[1]}\n"
    assert (stand_ins / "docker.log").read_text(encoding="utf-8").endswith(remove)
    said = (stand_ins / "said").read_text(encoding="utf-8")
    assert (f"docker {remove}" in said) == broken
    assert "docker ps" not in said
