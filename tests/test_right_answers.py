"""The "Right answers" column: made-up results, and never a change to a grade."""

from __future__ import annotations

import contextlib
import json
import re
import subprocess
from dataclasses import asdict, replace
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from mcp_trust.api.app import create_app
from mcp_trust.api.web import render_right_answers
from mcp_trust.catalog.seed import seed_into
from mcp_trust.core import right_answers as core
from mcp_trust.core.recorded_replies import verdict_of
from mcp_trust.site.generator import generate_site
from mcp_trust.store.db import connect, init_schema
from mcp_trust.store.repository import ServerRepository
from scripts import build_site, publish_right_answers

NOW = datetime(2026, 12, 24, 12, 0, tzinfo=UTC)
# Real catalog entries: one names no version, one has it in the slug, one in the reference.
TIME = {"slug": "mcp-reference-time", "registry": "pypi", "package": "mcp-server-time"}
ADEU = {"slug": "ai-adeu-adeu-1-7-1", "registry": "npm", "package": "@adeu/mcp-server"}
OLD = "ai-adeu-adeu-1-6-0"
MAPS = {
    "slug": "mcp-archived-google-maps",
    "registry": "npm",
    "package": "@modelcontextprotocol/server-google-maps",
}


def _entry(server: dict[str, str] = TIME, **change: Any) -> dict[str, Any]:
    entry = {**server, "version": "1.0.0", "date": "2026-12-24", "questions": "made-up"}
    entry["questions_commit"] = "c" * 40
    counts = {"right": 10, "wrong": ["leap-1900"], "no_answer": ["zero-width"], "thrown_out": 2}
    return {**entry, **counts, **change}


def _results(*entries: dict[str, Any]) -> dict[str, core.RightAnswers]:
    return core.parse_right_answers(list(entries))


def _shown(**change: Any) -> dict[str, core.ShownResult]:
    entry = core.RightAnswers(**_entry(**change))
    return {entry.slug: core.ShownResult(entry, version_in_catalog=True)}


@pytest.fixture
def catalog() -> Any:
    conn = connect(":memory:")
    init_schema(conn)
    seed_into(ServerRepository(conn))
    yield conn
    conn.close()


def _site(conn: Any, out: Path, **options: Any) -> dict[str, str]:
    generate_site(conn, out, base_url="https://registry.example", now=NOW, **options)
    return {str(p.relative_to(out)): p.read_text("utf-8") for p in out.rglob("*") if p.is_file()}


def test_without_results_nothing_is_shown(catalog: Any, tmp_path: Path) -> None:
    plain = _site(catalog, tmp_path / "a")
    assert plain == _site(catalog, tmp_path / "b", right_answers={})
    assert not any(
        "right-answers" in path or "ight answers" in text for path, text in plain.items()
    )
    assert not build_site._load_right_answers(str(tmp_path / "absent.json"))


def test_results_add_a_column_and_a_page_and_change_nothing_else(
    catalog: Any, tmp_path: Path
) -> None:
    plain = _site(catalog, tmp_path / "a")
    shown = _site(catalog, tmp_path / "b", right_answers=_results(_entry()))
    changed = {path for path in shown if shown[path] != plain.get(path)}
    assert changed == {"index.html", "ui/right-answers/index.html"}
    index = shown["index.html"]
    assert "10 right, 1 wrong, 1 no usable answer<br>" in index
    assert "version 1.0.0 (this catalog names no version), 2026-12-24" in index
    # Without the new parts, the catalog is the same page: every grade is untouched.
    index, heads = re.subn(r'<th scope="col"><a href="/ui/right-answers">.*?</th>', "", index)
    index, notes = re.subn(r'<p class="page-subtitle">Right answers come from .*?</p>', "", index)
    index, cells = re.subn(r'<td style="[^"]*">(?:no result|10 right,.*?)</td>', "", index)
    assert (heads, notes, cells) == (1, 1, len(ServerRepository(catalog).list()))
    assert index == plain["index.html"]


def test_a_withheld_server_shows_no_result(catalog: Any, tmp_path: Path) -> None:
    results, slug = _results(_entry(), _entry(ADEU, version="1.7.1")), TIME["slug"]
    site = _site(catalog, tmp_path, right_answers=results, masked_slugs={slug})
    row = next(part for part in site["index.html"].split("<tr>") if f"/{slug}" in part)
    assert ">not shown<" in row
    assert TIME["package"] not in site["ui/right-answers/index.html"]


@pytest.mark.parametrize(
    ("entry", "problem"),
    [
        (_entry(), None),
        (_entry({**TIME, "package": "MCP_server.time"}), None),
        (_entry(ADEU, version="1.7.1"), None),
        (_entry(MAPS, version="0.6.2"), None),
        (_entry({**TIME, "package": "regex-lab-mcp"}), "the result is about"),
        (_entry({**TIME, "registry": "npm"}), "the result is about"),
        (_entry({**TIME, "slug": "nobody"}), "outside the catalog"),
        (_entry({**ADEU, "slug": "nobody-1-7-1"}, version="1.7.1"), "outside the catalog"),
        (_entry({**ADEU, "slug": "ai-adeu-adeu"}, version="1.7.1"), "outside the catalog"),
        (_entry({**ADEU, "slug": OLD, "package": "x"}, version="1.6.0"), "the result is about"),
        # The slug names another version than the result does.
        (_entry({**ADEU, "slug": OLD}, version="1.7.1"), "outside the catalog"),
        (_entry(date="2999-01-01"), "in the future"),
    ],
)
def test_a_result_must_belong_to_its_catalog_entry(
    entry: dict[str, Any], problem: str | None, catalog: Any, tmp_path: Path
) -> None:
    app = create_app(conn=catalog, masked_slugs=set(), right_answers=_results(entry))
    with TestClient(app) as client:
        assert ("10 right" in client.get("/").text) == (problem is None)
        assert client.get("/ui/right-answers").status_code == (404 if problem else 200)
    if problem is None:
        site = _site(catalog, tmp_path, right_answers=_results(entry))
        assert ("names no version" in site["index.html"]) == (entry["slug"] == TIME["slug"])
    else:
        with pytest.raises(core.RightAnswersError, match=problem):
            _site(catalog, tmp_path, right_answers=_results(entry))


@pytest.mark.parametrize(
    "old",
    [
        _entry(ADEU, version="0.0.1"),
        _entry(MAPS, version="0.6.3"),
        _entry({**ADEU, "slug": OLD}, version="1.6.0"),
    ],
)
def test_a_result_for_an_older_version_is_left_out_with_a_warning(
    old: dict[str, Any], catalog: Any, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    site = _site(catalog, tmp_path / "a", right_answers=_results(old, _entry()))
    assert "is left out" in caplog.text and "another version" in caplog.text
    page = site["ui/right-answers/index.html"]
    assert TIME["package"] in page and old["package"] not in page
    # When nothing is left, the site is the one without results.
    alone = _site(catalog, tmp_path / "b", right_answers=_results(old))
    assert alone == _site(catalog, tmp_path / "c")
    app = create_app(conn=catalog, masked_slugs=set(), right_answers=_results(old, _entry()))
    with TestClient(app) as client:
        assert "10 right" in client.get("/").text


def test_a_result_from_the_day_of_the_build_is_shown(catalog: Any, tmp_path: Path) -> None:
    # In UTC, which the dates use, this is already 4 in the morning of December 25.
    now = datetime(2026, 12, 24, 20, 0, tzinfo=timezone(timedelta(hours=-8)))
    for day, shown in (("2026-12-25", True), ("2026-12-26", False)):
        results = _results(_entry(date=day))
        with contextlib.nullcontext() if shown else pytest.raises(core.RightAnswersError):
            generate_site(
                catalog, tmp_path, base_url="https://x.example", now=now, right_answers=results
            )


def test_the_api_does_not_change(catalog: Any) -> None:
    answers = []
    for results in (None, _results(_entry())):
        app = create_app(conn=catalog, masked_slugs=set(), right_answers=results)
        with TestClient(app) as client:
            answers.append(client.get("/servers").json())
    assert answers[0] == answers[1]


def test_the_page_names_every_question_that_went_wrong() -> None:
    page = render_right_answers(_shown())
    assert "1 of 12 answers were wrong. 1 got no usable answer." in page
    assert "<li>mcp-server-time, wrong: leap-1900</li>" in page
    assert "<li>mcp-server-time, no usable answer: zero-width</li>" in page
    assert (
        f"/blob/{'c' * 40}/correctness/questions/made-up.json" in page
        and 'href="/ui/dispute">Contest' in page
    )
    assert "no verdict on its safety" in page and "What the exam cannot see" in page
    clean = render_right_answers(_shown(right=12, wrong=[], no_answer=[]))
    assert "No wrong answer was found.</p>" in clean
    # The catalog says "no result" for these too, so the page has to explain it.
    assert "it may not have started, or its two runs may have differed" in page
    assert "<b>" not in render_right_answers(_shown(package="<b>", wrong=["<b>"]))


@pytest.mark.parametrize(
    "loaded",
    [
        *(None, {}, [1], [{}], [_entry(), _entry()], [_entry(extra=1)]),
        *([_entry(right=value)] for value in (True, -1, None, 3)),
        *([_entry(wrong=value)] for value in (1, None, [1], [""], ["a", "a"], ["zero-width"])),
        *([_entry(date=value)] for value in ("24-12-2026", None, "20261224")),
        *([_entry(version="")], [_entry(questions="../x")]),
        *([_entry(questions_commit=value)] for value in ("main", "c" * 39, "C" * 40, None)),
    ],
)
def test_malformed_results_are_an_error(loaded: Any) -> None:
    with pytest.raises(core.RightAnswersError):
        core.parse_right_answers(loaded)


# Publishing: a questions file and two runs of it, as the runner writes them.
def _asked() -> dict[str, Any]:
    copied = {"tool": "t", "arguments": {"a": 1}, "rule": "r"}
    judged = {"expected": 1, "tolerance": {"kind": "exact"}, "sources": ["a", "b"]}
    judged["read"] = {"from": "text", "as": "number"}
    questions = [{"id": f"q{i}", **copied, **judged} for i in range(12)]
    questions.append({"id": "out", **copied, "thrown_out": "unclear"})
    about = {"server": "s", "registry": "pypi", "package": "mcp-server-time", "version": "1.0.0"}
    return {**about, "questions": questions}


def _run(minute: int, **verdicts: str) -> dict[str, Any]:
    asked, results = _asked(), []
    for question in asked.pop("questions"):
        verdict = "thrown out" if "thrown_out" in question else "right"
        empty = {"expected": None, "tolerance": None, "sources": [], "read": None}
        verdict = verdicts.get(question["id"], verdict)
        said = {"right": "1", "wrong": "2"}.get(verdict)
        reply = said and {"content": [{"type": "text", "text": said}]}
        results.append({**empty, **question, "verdict": verdict, "raw_reply": reply})
    found = [result["verdict"] for result in results]
    totals = {
        v: found.count(v) for v in ("right", "wrong", "thrown out", "no answer", "not tested")
    }
    totals["asked"] = len(found) - totals["thrown out"]
    about = {"finished_at": f"2026-12-24T10:{minute:02}:00.000Z", "image": "a", "network": "none"}
    return {
        "schema": core.RESULTS_SCHEMA,
        **asked,
        "run": about,
        "totals": totals,
        "results": results,
    }


def _git(folder: Path, *args: str) -> str:
    who = ["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"]
    command = ["git", "-C", str(folder), *who, *args]
    return subprocess.run(command, check=True, capture_output=True, text=True).stdout.strip()


def _commit(root: Path, asked: Any, remote: str = "origin") -> str:
    """Put a questions file on the main branch of a made-up repository."""
    path = root / "correctness" / "questions" / "made-up.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(asked), encoding="utf-8")
    _git(root, "add", ".")
    _git(root, "commit", "-m", "questions")
    _git(root, "update-ref", f"refs/remotes/{remote}/main", "HEAD")
    return _git(root, "rev-parse", "HEAD")


@pytest.fixture
def repository(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / "repository"
    root.mkdir()
    _git(root, "init", "--quiet")
    _git(root, "remote", "add", "origin", f"https://github.com/{core.REPOSITORY}.git")
    monkeypatch.setattr(publish_right_answers, "ROOT", root)
    return root


def _publish(
    folder: Path, first: Any, second: Any, *more: str, asked: Any = None, slug: str = TIME["slug"]
) -> int:
    for name, content in (("made-up.json", asked or _asked()), ("1", first), ("2", second)):
        text = content if isinstance(content, str) else json.dumps(content)
        (folder / name).write_text(text, encoding="utf-8")
    files = [str(folder / name) for name in ("made-up.json", "1", "2")]
    return publish_right_answers.main([slug, *files, "--out", str(folder / "out"), *more])


def test_two_runs_that_agree_become_one_entry(tmp_path: Path, repository: Path) -> None:
    commit = _commit(repository, _asked())
    first, second = (_run(minute, q1="wrong", q2="no answer") for minute in (1, 2))
    assert _publish(tmp_path, first, second) == 1
    assert _publish(tmp_path, first, second, "--rechecked", "q2") == 1
    assert not (tmp_path / "out").exists()
    assert _publish(tmp_path, first, second, "--rechecked", "q1") == 0
    entry = build_site._load_right_answers(str(tmp_path / "out"))[TIME["slug"]]
    assert asdict(entry) == _entry(
        wrong=["q1"], no_answer=["q2"], thrown_out=1, questions_commit=commit
    )


def test_the_link_goes_to_the_questions_as_they_were_used(
    tmp_path: Path, repository: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    runs = _run(1), _run(2)
    assert _publish(tmp_path, *runs) == 1
    assert "never held correctness/questions/made-up.json" in capsys.readouterr().err
    used = _commit(repository, _asked())
    # A later version of the file on main, and one more that never got there.
    _commit(repository, {**_asked(), "version": "2.0.0"})
    assert _publish(tmp_path, *runs) == 0
    entry = build_site._load_right_answers(str(tmp_path / "out"))[TIME["slug"]]
    assert entry.questions_commit == used
    _git(repository, "commit", "--allow-empty", "-m", "elsewhere")
    asked = {**_asked(), "note": "only here"}
    assert _publish(tmp_path, *runs, asked=asked) == 1


def test_the_checked_file_is_the_linked_file(
    tmp_path: Path, repository: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # Two files with one stem: the page links to sample.json, so only that one counts.
    folder = repository / "correctness" / "questions"
    folder.mkdir(parents=True)
    (folder / "sample.backup").write_text(json.dumps(_asked()), encoding="utf-8")
    (folder / "sample.json").write_text("{}", encoding="utf-8")
    _commit(repository, _asked())
    for number in (1, 2):
        (tmp_path / str(number)).write_text(json.dumps(_run(number)), encoding="utf-8")
    runs = [str(tmp_path / "1"), str(tmp_path / "2"), "--out", str(tmp_path / "out")]
    args = [TIME["slug"], str(folder / "sample.backup"), *runs]
    assert publish_right_answers.main(args) == 1
    assert "never held correctness/questions/sample.json" in capsys.readouterr().err
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize(
    "address",
    [
        "https://github.com/someone/mcp-trust.git",
        "https://git.example.com/saagpatel/mcp-trust.git",
        "https://github.com.example.com/saagpatel/mcp-trust",
        "../mirror",
    ],
)
def test_the_commit_must_be_in_the_repository_that_the_page_links_to(
    address: str, tmp_path: Path, repository: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    runs = _run(1), _run(2)
    _git(repository, "remote", "set-url", "origin", address)
    _commit(repository, _asked())
    assert _publish(tmp_path, *runs) == 1
    assert "no git remote of this checkout is github.com/saagpatel/" in capsys.readouterr().err
    # The right repository is there under another name, first without and then with the file.
    _git(repository, "remote", "add", "public", "git@github.com:saagpatel/mcp-trust.git")
    assert _publish(tmp_path, *runs) == 1
    assert "refs/remotes/public/main never held" in capsys.readouterr().err
    _commit(repository, {**_asked(), "note": "later"}, "public")
    assert _publish(tmp_path, *runs) == 0


@pytest.mark.parametrize(
    ("slug", "reason"),
    [("nobody", "is not in the catalog"), (ADEU["slug"], "the result is about")],
)
def test_only_a_server_of_the_catalog_gets_a_result(
    slug: str,
    reason: str,
    tmp_path: Path,
    repository: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _commit(repository, _asked())
    assert _publish(tmp_path, _run(1), _run(2), slug=slug) == 1
    assert reason in capsys.readouterr().err
    assert not (tmp_path / "out").exists()


def _said(text: str) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": text}]}


@pytest.mark.parametrize(
    ("read", "expected", "reply", "verdict"),
    [
        ({"from": "text", "as": "number"}, 1, _said(" 1.0\n"), "right"),
        ({"from": "text", "as": "number"}, 1, _said("1 km"), "no answer"),
        ({"from": "text", "as": "number"}, 1, _said("1e999"), "no answer"),
        ({"from": "text", "as": "number"}, 1, {**_said("1"), "isError": True}, "no answer"),
        ({"from": "text", "as": "number"}, 1, None, "no answer"),
        ({"from": "text", "pattern": "^is (a|b)$"}, "a", _said("is a"), "right"),
        ({"from": "text", "pattern": "^is (a|b)$"}, "a", _said("is b"), "wrong"),
        ({"from": "text", "pattern": "^is (a|b)$"}, "a", _said("is a, or b"), "no answer"),
        ({"from": "json", "path": ["x", 0]}, 1.5, _said('{"x": [1.5]}'), "right"),
        ({"from": "json", "path": ["x", 0]}, 1.5, _said('{"x": [true]}'), "no answer"),
        ({"from": "json", "path": ["x", 0]}, 1.5, _said('{"x": []}'), "no answer"),
        ({"from": "json", "path": ["x"]}, 1.5, _said('{"x": NaN}'), "no answer"),
        ({"from": "structured", "path": ["x"]}, True, {"structuredContent": {"x": 1}}, "no answer"),
        ({"from": "structured", "path": ["x"]}, True, {"structuredContent": {"x": False}}, "wrong"),
        (
            {"from": "structured", "path": ["x"], "declined": {"path": ["e"], "pattern": "\\S"}},
            True,
            {"structuredContent": {"x": False, "e": "sorry"}},
            "no answer",
        ),
        (
            {"from": "text", "all": True, "whole": "^(?:<\\d>)*$", "pattern": "<(\\d)>"},
            [["1"], ["2"]],
            _said("<1><2><3>"),
            "wrong",
        ),
    ],
)
def test_a_recorded_reply_is_judged_like_in_the_exam(
    read: dict[str, Any], expected: Any, reply: Any, verdict: str
) -> None:
    question = {"read": read, "expected": expected, "tolerance": {"kind": "exact"}}
    assert verdict_of(question, reply) == verdict


@pytest.mark.parametrize(("kind", "value"), [("relative", 1e-6), ("absolute", 0.05)])
def test_a_number_may_differ_by_its_tolerance(kind: str, value: float) -> None:
    tolerance = {"kind": kind, "value": value}
    question = {"read": {"from": "structured"}, "expected": 200.0, "tolerance": tolerance}
    allowed = value * 200 if kind == "relative" else value
    for part, verdict in ((0.9, "right"), (1.1, "wrong")):
        reply = {"structuredContent": 200 - allowed * part}
        assert verdict_of(question, reply) == verdict


def _changed(path: tuple[Any, ...], value: Any) -> dict[str, Any]:
    run = target = _run(2)
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value
    return run


@pytest.mark.parametrize(
    ("second", "reason"),
    [
        (_run(2, q1="no answer"), "do not agree"),
        (_run(1), "later than the first"),
        (_changed(("run", "finished_at"), "2999-01-01T00:00:00Z"), "not in the future"),
        (_changed(("run", "network"), "not restricted"), "without a network"),
        (_changed(("run", "image"), None), "without a network"),
        (_changed(("run", "image"), "b"), "different images"),
        (_changed(("version",), "2.0.0"), "differ in version"),
        (_changed(("schema",), None), "not a correctness result"),
        (_changed(("results",), []), "exactly the questions"),
        (_changed(("results", 0, "arguments"), {"a": 2}), "q0: the run asked something else"),
        (_changed(("results", 0, "expected"), 2), "q0: the run asked something else"),
        (_changed(("results", 0, "read"), {"from": "json"}), "q0: the run asked something else"),
        (_changed(("results", 0, "read"), None), "q0: the run asked something else"),
        (_changed(("totals", "right"), 13), "totals"),
        (_run(2, q1="not tested"), "q1: was not asked"),
        (_changed(("results", 1, "raw_reply"), _said("2")), "q1: the run says right, its"),
        (_changed(("results", 1, "raw_reply"), None), "its recorded reply no answer"),
        (_run(2, q1="thrown out"), "q1: thrown out in only one"),
        (_run(2, out="right"), "out: thrown out in only one"),
        *((broken, "refused") for broken in ("", "[]", "null", "{}", '{"schema": 1}')),
        ({"schema": core.RESULTS_SCHEMA}, "malformed"),
    ],
)
def test_a_run_that_proves_nothing_is_refused_in_one_line(
    second: Any,
    reason: str,
    tmp_path: Path,
    repository: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _commit(repository, _asked())
    assert _publish(tmp_path, _run(1), second) == 1
    said = capsys.readouterr().err
    assert reason in said and said.count("\n") == 1
    assert not (tmp_path / "out").exists()


def test_an_older_result_never_replaces_a_newer_one() -> None:
    old = core.RightAnswers(**_entry(version="1.9.0"))
    published = {old.slug: old}
    for change in ({"version": "1.10.0"}, {"date": "2026-12-25"}, {}):
        new = replace(old, **change)
        assert core.replace_entry(published, new) == {old.slug: new}
    for change in (
        *({"version": "1.8.9"}, {"version": "1.9.0rc1"}, {"date": "2026-12-23"}),
        {"package": "other"},
    ):
        with pytest.raises(core.RightAnswersError):
            core.replace_entry(published, replace(old, **change))


@pytest.mark.parametrize(
    "content",
    [
        *(b"", b"{}", b"\xff\xfe", b"[" * 200_000, b"[" + b"9" * 5000 + b"]", None),
        *(
            json.dumps([entry]).encode()
            for entry in (_entry(package="x"), _entry(date="2999-01-01"))
        ),
    ],
    ids=["empty", "object", "not text", "deep", "long number", "folder", "package", "future"],
)
def test_a_bad_results_file_stops_the_build_in_one_line(
    content: bytes | None, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bad = tmp_path / "bad.json"
    bad.mkdir() if content is None else bad.write_bytes(content)
    args = ["--db", str(tmp_path / "db"), "--out", str(tmp_path / "site")]
    assert build_site.main([*args, "--right-answers", str(tmp_path / "bad.json")]) == 1
    said = capsys.readouterr().err
    assert said.startswith("right answers refused: ") and said.count("\n") == 1
    assert not (tmp_path / "site").exists()
