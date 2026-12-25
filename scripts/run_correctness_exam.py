#!/usr/bin/env python3
"""Build the exam images and run the whole correctness exam, always in containers.

Needs a running Docker and a checkout of mcp-kit with examples/correctness-exam. First it
shows with a homemade server that a container has no way out. It stops when that fails.
Results go to a new folder. Nothing is published.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
IMAGES = ROOT / "correctness" / "images"
QUESTIONS = ROOT / "correctness" / "questions"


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


def _exam(exam: Path, questions: Path, out: Path, *how: str) -> tuple[int, dict[str, Any]]:
    out.unlink(missing_ok=True)
    command = ["node", str(exam / "run.mjs"), "--questions", str(questions), "--out", str(out)]
    code = subprocess.run([*command, *how], check=False).returncode
    return code, json.loads(out.read_text(encoding="utf-8")) if out.exists() else {}


def prove_no_way_out(exam: Path, out: Path) -> None:
    """The same image must reach the outside with a network, and must not in the exam."""
    id_file, questions = out / "homemade.id", exam / "network-questions.json"
    subprocess.run(["docker", "build", "--iidfile", str(id_file), str(exam)], check=True)
    image = id_file.read_text(encoding="utf-8").strip()
    wide_open = ["--", "docker", "run", "-i", "--rm", image]
    _, control = _exam(exam, questions, out / "network-on.json", *wide_open)
    if [result.get("answer") for result in control.get("results", [])] != [True]:
        raise RuntimeError("the control could not reach the outside, so the test proves nothing")
    _, closed = _exam(exam, questions, out / "network-off.json", "--image", image)
    if [result.get("verdict") for result in closed.get("results", [])] != ["right"]:
        raise RuntimeError("the container without a network was not shown to be closed")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mcp_kit", type=Path, help="Checkout of mcp-kit.")
    parser.add_argument("out", type=Path, help="New folder for the results.")
    parser.add_argument("--only", action="append", help="Slug of one server; may be repeated.")
    args = parser.parse_args(argv)
    exam, out = args.mcp_kit.resolve() / "examples" / "correctness-exam", args.out.resolve()
    known = sorted(path.stem for path in QUESTIONS.glob("*.json"))
    slugs = args.only or known
    if unknown := set(slugs) - set(known):
        parser.error(f"no questions for {sorted(unknown)}")
    out.mkdir(parents=True)
    prove_no_way_out(exam, out)
    libraries = {slug: servers()[slug]["answers_depend_on"] for slug in slugs}
    (out / "libraries.json").write_text(json.dumps(libraries, indent=2) + "\n", encoding="utf-8")
    unfinished = []
    for slug in slugs:
        path, id_file = QUESTIONS / f"{slug}.json", out / f"{slug}.id"
        questions = json.loads(path.read_text(encoding="utf-8"))
        if subprocess.run(build_command(slug, questions, id_file), check=False).returncode:
            unfinished.append(f"{slug}: the image did not build")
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


if __name__ == "__main__":
    raise SystemExit(main())
