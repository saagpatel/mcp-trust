#!/usr/bin/env python3
"""Build the exam images and run the whole correctness exam, always in containers.

Needs a running Docker and a checkout of mcp-kit with examples/correctness-exam. First it
shows with a homemade server that a container has no way out. It stops when that fails.
Results go to a new or empty folder. Nothing is published. The images and Docker's build
cache stay afterwards; the ids of the images are in the ``*.id`` files.
"""

from __future__ import annotations

import argparse
import json
import shutil
import signal
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
IMAGES = ROOT / "correctness" / "images"
QUESTIONS = ROOT / "correctness" / "questions"
MIN_FREE_BYTES = 30 * 1024**3
STOP_SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)


class ExamError(Exception):
    """Something that stops the exam, said in one line."""


def _interrupt(_number: int, _frame: Any) -> None:
    raise KeyboardInterrupt


def handle_stops(handler: Any) -> dict[int, Any]:
    """Set one handler for every stop signal, except for one that is ignored (nohup)."""
    asked = [number for number in STOP_SIGNALS if signal.getsignal(number) != signal.SIG_IGN]
    return {number: signal.signal(number, handler) for number in asked}


def restore_stops(before: dict[int, Any]) -> None:
    for number, handler in before.items():
        signal.signal(number, handler)


def run_to_the_end(command: list[str], image: str | None = None, **options: Any) -> int:
    """Run the exam runner. When this script is stopped, let the runner clean up first.

    The runner gets its own session, so Ctrl-C in a terminal reaches only this script. It
    is passed on once per signal: the runner removes its container on the first one, and
    a second one makes it give up at once. A third one kills a runner that is frozen, which
    may leave a container of ``image`` behind. The command that finds it is printed then.
    """
    stopped = 0
    process: subprocess.Popen[Any] | None = None

    def forward(_number: int, _frame: Any) -> None:
        nonlocal stopped
        stopped += 1
        if process is not None:
            process.kill() if stopped > 2 else process.terminate()

    before = handle_stops(forward)
    try:
        runner = process = subprocess.Popen(command, start_new_session=True, **options)
        if stopped:
            runner.terminate()
        code = runner.wait()
    finally:
        restore_stops(before)
    if stopped > 2 and image is not None:
        # Only the runner knew the full name. The image was built for this exam.
        find = f"docker ps --all --filter name=correctness-exam- --filter ancestor={image}"
        print(f"a container of this exam may still run; look with: {find}", file=sys.stderr)
    if stopped:
        raise KeyboardInterrupt
    return code


def servers() -> dict[str, dict[str, Any]]:
    """How each server starts, and the pinned libraries that its answers depend on."""
    return json.loads((IMAGES / "start.json").read_text(encoding="utf-8"))


def package_label(questions: dict[str, Any]) -> str:
    return "{registry}:{package}@{version}".format(**questions)


def build_command(slug: str, questions: dict[str, Any], id_file: Path) -> list[str]:
    """The ``docker build`` command for one server. Only the build has a network."""
    return [
        "docker",
        "build",
        "--file",
        str(IMAGES / f"{questions['registry']}.Dockerfile"),
        "--build-arg",
        f"PACKAGE={package_label(questions)}",
        "--build-arg",
        f"START={servers()[slug]['start']}",
        "--iidfile",
        str(id_file),
        str(IMAGES / slug),
    ]


def check_disk() -> None:
    if shutil.disk_usage(ROOT).free < MIN_FREE_BYTES:
        raise ExamError("less than 30 GB of disk is free")


def build(command: list[str], what: str) -> None:
    check_disk()
    if subprocess.run(command, check=False).returncode:
        raise ExamError(f"the image of {what} did not build")


def check_docker() -> None:
    command = ["docker", "version", "--format", "{{.Server.Version}}"]
    try:
        answer = subprocess.run(command, check=False, capture_output=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        answer = None
    if answer is None or answer.returncode:
        raise ExamError("Docker does not answer. Start it and try again.")


def check_kit(exam: Path) -> str:
    """Refuse a runner that is too lenient or too old. Returns its commit.

    The runner is asked to judge with a loose pattern, which it must refuse (exit 2), and
    with a tolerance of 0.05, which it must accept. The command it then starts is ``false``,
    so it says that nothing was tested (exit 3). Its result must record how the reply is read.
    """
    question = {"id": "a", "tool": "a", "arguments": {}, "rule": "a", "sources": ["a", "b"]}
    text = {"from": "text", "pattern": "^(.+)$"}
    loose = {"read": text, "expected": "a", "tolerance": {"kind": "exact"}}
    wide = {"kind": "absolute", "value": 0.05, "source": "a"}
    number = {"read": {"from": "text", "as": "number"}, "expected": 14, "tolerance": wide}
    head = {"schema": "correctness-questions/1", "server": "a", "registry": "a", "package": "a"}
    codes, recorded = [], None
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "questions.json"
        for change in (loose, number):
            data = {**head, "version": "a", "questions": [{**question, **change}]}
            path.write_text(json.dumps(data), encoding="utf-8")
            command = ["node", str(exam / "run.mjs"), "--questions", str(path)]
            command += ["--out", str(path.with_suffix(".out")), "--", "false"]
            codes.append(
                run_to_the_end(command, stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
            )
        if (out := path.with_suffix(".out")).exists():
            results = json.loads(out.read_text(encoding="utf-8"))["results"]
            recorded = [result.get("read") for result in results]
    if codes != [2, 3] or recorded != [number["read"]]:
        raise ExamError(
            "this mcp-kit is too old for these questions; it must record how a reply is read "
            "(version 0.3.0 or later)"
        )
    git = ["git", "-C", str(exam)]
    changed = subprocess.run([*git, "status", "--porcelain"], capture_output=True, check=False)
    commit = subprocess.run([*git, "rev-parse", "HEAD"], capture_output=True, check=False)
    if changed.returncode or commit.returncode or changed.stdout.strip():
        raise ExamError("the mcp-kit checkout must be a git checkout without changes")
    return commit.stdout.decode().strip()


def _exam(exam: Path, questions: Path, out: Path, *how: str) -> tuple[int, dict[str, Any]]:
    out.unlink(missing_ok=True)
    command = ["node", str(exam / "run.mjs"), "--questions", str(questions), "--out", str(out)]
    image = how[1] if how[0] == "--image" else None
    code = run_to_the_end([*command, *how], image)
    return code, json.loads(out.read_text(encoding="utf-8")) if out.exists() else {}


def remove_container(name: str) -> None:
    """Make sure that one container is gone. When Docker cannot, say how to do it by hand."""
    command = ["docker", "rm", "--force", name]
    gone = False
    try:
        done = subprocess.run(command, check=False, capture_output=True, text=True, timeout=30)
        gone = done.returncode == 0 or "no such container" in done.stderr.lower()
    except (OSError, subprocess.TimeoutExpired):
        pass
    finally:
        # Also when another stop signal ends the removal.
        if not gone:
            print(
                f"a container may still run; remove it with: {' '.join(command)}", file=sys.stderr
            )


def prove_no_way_out(exam: Path, out: Path) -> None:
    """The same image must reach the outside with a network, and must not in the exam."""
    id_file, questions = out / "homemade.id", exam / "network-questions.json"
    build(["docker", "build", "--iidfile", str(id_file), str(exam)], "the homemade server")
    image = id_file.read_text(encoding="utf-8").strip()
    # The runner does not manage this container, so it is removed here, also after a stop.
    name = f"correctness-exam-control-{uuid.uuid4()}"
    wide_open = ["--", "docker", "run", "-i", "--rm", "--init", "--name", name, image]
    try:
        _, control = _exam(exam, questions, out / "network-on.json", *wide_open)
    finally:
        remove_container(name)
    if [result.get("answer") for result in control.get("results", [])] != [True]:
        raise ExamError("the control could not reach the outside, so the test proves nothing")
    _, closed = _exam(exam, questions, out / "network-off.json", "--image", image)
    if [result.get("verdict") for result in closed.get("results", [])] != ["right"]:
        raise ExamError("the container without a network was not shown to be closed")


def run(kit: Path, out: Path, slugs: list[str]) -> int:
    exam = kit / "examples" / "correctness-exam"
    if out.exists() and (not out.is_dir() or any(out.iterdir())):
        raise ExamError("the results folder must be new or empty")
    check_disk()
    if not (exam / "run.mjs").is_file() or shutil.which("node") is None:
        raise ExamError("node or the exam in the mcp-kit checkout is missing")
    commit = check_kit(exam)
    check_docker()
    out.mkdir(parents=True, exist_ok=True)
    prove_no_way_out(exam, out)
    libraries = {slug: servers()[slug]["answers_depend_on"] for slug in slugs}
    about = {"mcp_kit_commit": commit, "answers_depend_on": libraries}
    (out / "about.json").write_text(json.dumps(about, indent=2) + "\n", encoding="utf-8")
    unfinished = []
    for slug in slugs:
        path, id_file = QUESTIONS / f"{slug}.json", out / f"{slug}.id"
        questions = json.loads(path.read_text(encoding="utf-8"))
        try:
            build(build_command(slug, questions, id_file), slug)
        except ExamError as error:
            unfinished.append(str(error))
            continue
        image = id_file.read_text(encoding="utf-8").strip()
        runs = [_exam(exam, path, out / f"{slug}.{n}.json", "--image", image) for n in (1, 2)]
        verdicts = [
            {result["id"]: result["verdict"] for result in report.get("results", [])}
            for _, report in runs
        ]
        if any(code for code, _ in runs) or not verdicts[0]:
            unfinished.append(f"{slug}: a run did not finish")
        elif verdicts[0] != verdicts[1]:
            unfinished.append(f"{slug}: the two runs do not agree")
        for name, verdict in verdicts[0].items():
            if verdict not in ("right", "thrown out"):
                print(f"check by hand: {slug} {name}: {verdict}")
    for line in unfinished:
        print(line, file=sys.stderr)
    return 1 if unfinished else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mcp_kit", type=Path, help="Checkout of mcp-kit.")
    parser.add_argument("out", type=Path, help="New or empty folder for the results.")
    parser.add_argument("--only", action="append", help="Slug of one server; may be repeated.")
    args = parser.parse_args(argv)
    known = sorted(path.stem for path in QUESTIONS.glob("*.json"))
    slugs = args.only or known
    if unknown := set(slugs) - set(known):
        parser.error(f"no questions for {sorted(unknown)}")
    before = handle_stops(_interrupt)
    try:
        return run(args.mcp_kit.resolve(), args.out.resolve(), slugs)
    except ExamError as error:
        print(error, file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("stopped", file=sys.stderr)
        return 130
    finally:
        restore_stops(before)


if __name__ == "__main__":
    raise SystemExit(main())
