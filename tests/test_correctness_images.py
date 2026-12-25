"""The exam images: every server pinned, every download hashed, nothing run while building."""

from __future__ import annotations

import json
import re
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
    monkeypatch.setattr(exam.subprocess, "run", lambda *args, **options: None)
    answers = iter([(0, {"results": [control]}), (0, {"results": [closed]})])
    monkeypatch.setattr(exam, "_exam", lambda *args: next(answers))
    if problem is None:
        exam.prove_no_way_out(tmp_path, tmp_path)
    else:
        with pytest.raises(RuntimeError, match=problem):
            exam.prove_no_way_out(tmp_path, tmp_path)
