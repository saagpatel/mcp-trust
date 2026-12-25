"""The "Right answers" column: made-up results, and never a change to a grade."""

from __future__ import annotations

import json
import re
import socket
import threading
from contextlib import nullcontext
from dataclasses import asdict, replace
from datetime import UTC, datetime, timedelta, timezone
from http.client import HTTPConnection, IncompleteRead
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest
from fastapi.testclient import TestClient

from mcp_trust.api.app import create_app
from mcp_trust.api.web import render_right_answers
from mcp_trust.catalog.seed import seed_into
from mcp_trust.core import right_answers as core
from mcp_trust.site.generator import generate_site
from mcp_trust.store.db import connect, init_schema
from mcp_trust.store.repository import ServerRepository
from scripts import build_site, publish_right_answers

NOW = datetime(2026, 12, 24, 12, 0, tzinfo=UTC)
# Real catalog entries: one names no version, one has it in the slug, one in the reference.
TIME = {"slug": "mcp-reference-time", "registry": "pypi", "package": "mcp-server-time"}
ADEU = {"slug": "ai-adeu-adeu-1-7-1", "registry": "npm", "package": "@adeu/mcp-server"}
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
        # A slug that a new version changed is corrected by hand, whatever it looks like.
        (_entry({**ADEU, "slug": "ai-adeu-adeu-1-6-0"}, version="1.6.0"), "correct the results"),
        (_entry({**MAPS, "slug": f"{MAPS['slug']}-0-6-1"}, version="0.6.1"), "outside the catalog"),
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
        with nullcontext() if shown else pytest.raises(core.RightAnswersError):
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
    judged["read"] = {"from": "json", "path": [0], "as": "number"}
    questions = [{"id": f"q{i}", **copied, **judged} for i in range(12)]
    questions.append({"id": "out", **copied, "thrown_out": "unclear"})
    about = {"server": "s", "registry": "pypi", "package": "mcp-server-time", "version": "1.0.0"}
    return {**about, "questions": questions}


def _run(minute: int, **verdicts: str) -> dict[str, Any]:
    asked, results = _asked(), []
    for question in asked.pop("questions"):
        verdict = "thrown out" if "thrown_out" in question else "right"
        empty = {"expected": None, "tolerance": None, "sources": [], "read": None}
        results.append({**empty, **question, "verdict": verdicts.get(question["id"], verdict)})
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


@pytest.fixture(autouse=True)
def public(monkeypatch: pytest.MonkeyPatch) -> dict[str, bytes]:
    """The files that the public repository would serve, by address. No test uses a network."""
    files: dict[str, bytes] = {}

    def fetch(url: str) -> bytes:
        if url not in files:
            raise core.RightAnswersError(f"{url} answered with status 404")
        return files[url]

    monkeypatch.setattr(publish_right_answers, "fetch", fetch)
    return files


COMMIT = "c" * 40


def _address(commit: str = COMMIT, name: str = "made-up") -> str:
    site = "https://raw.githubusercontent.com/saagpatel/mcp-trust"
    return f"{site}/{commit}/correctness/questions/{name}.json"


def _publish(
    folder: Path, first: Any, second: Any, *more: str, asked: Any = None, slug: str = TIME["slug"]
) -> int:
    for name, content in (("made-up.json", asked or _asked()), ("1", first), ("2", second)):
        text = content if isinstance(content, str) else json.dumps(content)
        (folder / name).write_text(text, encoding="utf-8")
    files = [str(folder / name) for name in ("made-up.json", "1", "2")]
    options = ["--commit", COMMIT, "--out", str(folder / "out"), *more]
    return publish_right_answers.main([slug, *files, *options])


def test_two_runs_that_agree_become_one_entry(tmp_path: Path, public: dict[str, bytes]) -> None:
    public[_address()] = json.dumps(_asked()).encode()
    first, second = (_run(minute, q1="wrong", q2="no answer") for minute in (1, 2))
    assert _publish(tmp_path, first, second) == 1
    assert _publish(tmp_path, first, second, "--rechecked", "q2") == 1
    assert not (tmp_path / "out").exists()
    assert _publish(tmp_path, first, second, "--rechecked", "q1") == 0
    entry = build_site._load_right_answers(str(tmp_path / "out"))[TIME["slug"]]
    assert asdict(entry) == _entry(
        wrong=["q1"], no_answer=["q2"], thrown_out=1, questions_commit=COMMIT
    )


def test_the_public_file_at_the_commit_must_be_the_one_that_was_used(
    tmp_path: Path, public: dict[str, bytes], capsys: pytest.CaptureFixture[str]
) -> None:
    runs, used = (_run(1), _run(2)), json.dumps(_asked()).encode()
    public[_address("d" * 40)] = public[_address(name="other")] = used
    assert _publish(tmp_path, *runs) == 1
    said = capsys.readouterr().err
    assert _address() in said and "404" in said and said.count("\n") == 1
    for other in (b"", used + b"\n", used[:-1], json.dumps(_asked(), indent=1).encode()):
        public[_address()] = other
        assert _publish(tmp_path, *runs) == 1
        assert "not the ones that were used" in capsys.readouterr().err
    assert not (tmp_path / "out").exists()
    public[_address()] = used
    assert _publish(tmp_path, *runs) == 0


@pytest.mark.parametrize("problem", [OSError("no network"), TimeoutError(), IncompleteRead(b"")])
def test_without_the_public_file_nothing_is_published(
    problem: Exception, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fetch(url: str) -> bytes:
        raise problem

    monkeypatch.setattr(publish_right_answers, "fetch", fetch)
    assert _publish(tmp_path, _run(1), _run(2)) == 1
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize(
    ("answer", "problem"),
    [
        (b"200 OK\r\nContent-Length: 4\r\n\r\n1234", None),
        (b"200 OK\r\nContent-Length: 9\r\n\r\n1234", "cut short"),
        (b"200 OK\r\nContent-Length: 5\r\n\r\n12345", "larger than 4 bytes"),
        (b"200 OK\r\n\r\n1234", "does not state its length"),
        (b"200 OK\r\nContent-Length: -4\r\n\r\n1234", "does not state its length"),
        (b"200 OK\r\nContent-Length: 4\r\nContent-Length: 9\r\n\r\n1234", "not state its length"),
        # Chunks: whole, without the last chunk, and without the empty line at the very end.
        *(
            (
                b"200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n1234\r\n" + end,
                "not state its length",
            )
            for end in (b"0\r\n\r\n", b"", b"0\r\n")
        ),
        (b"206 Partial Content\r\nContent-Length: 4\r\n\r\n1234", "status 206"),
        (b"302 Found\r\nLocation: /moved\r\nContent-Length: 4\r\n\r\n1234", "status 302"),
        (b"404 Not Found\r\nContent-Length: 4\r\n\r\n1234", "status 404"),
        (b"", "cannot read the public questions"),
    ],
)
def test_only_a_whole_public_file_counts(
    answer: bytes, problem: str | None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.undo()
    monkeypatch.setattr(publish_right_answers, "MAX_BYTES", 4)
    asked: list[bytes] = []
    with socket.create_server(("127.0.0.1", 0)) as server:
        server.settimeout(20)

        def serve() -> None:
            connection, _ = server.accept()
            with connection:
                asked.append(connection.recv(65536))
                connection.sendall(b"HTTP/1.1 " + answer if answer else b"")

        thread = threading.Thread(target=serve)
        thread.start()
        monkeypatch.setattr(
            publish_right_answers,
            "CONNECT",
            lambda host, timeout: HTTPConnection(*server.getsockname(), timeout=timeout),
        )
        with pytest.raises(core.RightAnswersError, match=problem) if problem else nullcontext():
            publish_right_answers.check_public(COMMIT, "made-up", b"1234")
        thread.join(20)
    # One request for exactly this path, and none after a redirect.
    assert len(asked) == 1
    assert asked[0].startswith(b"GET " + urlsplit(_address()).path.encode() + b" HTTP/1.1\r\n")


@pytest.mark.parametrize("call", ["fsync", "replace"])
def test_a_failing_write_leaves_the_old_results_as_they_were(
    call: str,
    tmp_path: Path,
    public: dict[str, bytes],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    public[_address()] = json.dumps(_asked()).encode()
    old = json.dumps([_entry(ADEU, version="1.7.1")]).encode() + b"  \n"
    (tmp_path / "out").write_bytes(old)

    def full(*_args: Any) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(f"os.{call}", full)
    assert _publish(tmp_path, _run(1), _run(2)) == 1
    said = capsys.readouterr().err
    assert said.startswith("refused: ") and "No space left" in said and said.count("\n") == 1
    assert (tmp_path / "out").read_bytes() == old
    assert {p.name for p in tmp_path.iterdir()} == {"made-up.json", "1", "2", "out"}
    monkeypatch.undo()


def test_a_results_file_that_cannot_be_written_is_one_line(
    tmp_path: Path, public: dict[str, bytes], capsys: pytest.CaptureFixture[str]
) -> None:
    public[_address()] = json.dumps(_asked()).encode()
    assert _publish(tmp_path, _run(1), _run(2), "--out", str(tmp_path / "absent" / "out")) == 1
    said = capsys.readouterr().err
    assert said.startswith("refused: ") and said.count("\n") == 1


def test_the_commit_is_the_checkout_unless_one_is_given(
    tmp_path: Path, public: dict[str, bytes], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(publish_right_answers, "head", lambda root: "e" * 40)
    public[_address("e" * 40)] = json.dumps(_asked()).encode()
    assert _publish(tmp_path, _run(1), _run(2)) == 1
    assert _publish(tmp_path, _run(1), _run(2), "--commit", "") == 0
    entry = build_site._load_right_answers(str(tmp_path / "out"))[TIME["slug"]]
    assert entry.questions_commit == "e" * 40
    # A name instead of a full id would let the link change later.
    assert _publish(tmp_path, _run(1), _run(2), "--commit", "main") == 1


@pytest.mark.parametrize(
    ("slug", "reason"),
    [("nobody", "is not in the catalog"), (ADEU["slug"], "the result is about")],
)
def test_only_a_server_of_the_catalog_gets_a_result(
    slug: str,
    reason: str,
    tmp_path: Path,
    public: dict[str, bytes],
    capsys: pytest.CaptureFixture[str],
) -> None:
    public[_address()] = json.dumps(_asked()).encode()
    assert _publish(tmp_path, _run(1), _run(2), slug=slug) == 1
    assert reason in capsys.readouterr().err
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize(
    ("asked", "written", "same"),
    [
        *(("1.0", "1", True), ("-0.0", "0", True), ("1e-7", "1e-7", True), ("0.10", "0.1", True)),
        ("1.2345678901234568e18", "1234567890123456800", True),
        ("3.14159265358979323846", "3.141592653589793", True),
        ("9007199254740993", "9007199254740992", True),
        *(("1", "true", False), ("0", "false", False), ("1", '"1"', False), ("0", "null", False)),
        *(("0.1", "0.10000000000000002", False), ("[1, 2]", "[2, 1]", False)),
        ('{"a": 1, "b": 2.0}', '{"b": 2, "a": 1}', True),
    ],
)
def test_values_are_compared_as_the_runner_writes_them(
    asked: str, written: str, same: bool
) -> None:
    assert (core._text(json.loads(asked)) == core._text(json.loads(written))) == same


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
        (_changed(("results", 0, "expected"), True), "q0: the run asked something else"),
        (_changed(("results", 0, "read", "path"), [False]), "q0: the run asked something else"),
        (_changed(("totals", "right"), 13), "totals"),
        (_changed(("totals",), {}), "totals"),
        (_changed(("totals",), {"asked": 12, "right": 12}), "totals"),
        (_changed(("totals", "maybe"), 0), "totals"),
        (_changed(("totals", "not tested"), False), "totals"),
        (_run(2, q1="not tested"), "q1: was not asked"),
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
    public: dict[str, bytes],
    capsys: pytest.CaptureFixture[str],
) -> None:
    public[_address()] = json.dumps(_asked()).encode()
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
