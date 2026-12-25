"""The "Right answers" column: made-up results, and never a change to a grade."""

from __future__ import annotations

import copy
import json
import re
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from mcp_trust.api.app import create_app
from mcp_trust.api.web import render_right_answers
from mcp_trust.catalog.seed import seed_into
from mcp_trust.core.right_answers import RightAnswers, parse_right_answers, summarize_runs
from mcp_trust.site.generator import generate_site
from mcp_trust.store.db import connect, init_schema
from mcp_trust.store.repository import ServerRepository
from scripts import build_site, publish_right_answers

NOW = datetime(2026, 12, 24, 12, 0, tzinfo=UTC)


def _entry(slug: str = "made-up", **change: Any) -> dict[str, Any]:
    entry = {"slug": slug, "package": "made-up", "version": "1.0.0", "date": "2026-12-24"}
    return {**entry, "right": 11, "wrong": 1, "no_answer": 0, "thrown_out": 2, **change}


def _run(minute: int = 1, **verdicts: str) -> dict[str, Any]:
    names = {f"q{i}": "right" for i in range(12)} | verdicts
    about = {"finished_at": f"2026-12-24T10:{minute:02}:00.000Z", "image": "sha256:a"}
    return {
        "schema": "correctness-results/1",
        **{"server": "s", "registry": "npm", "package": "made-up", "version": "1.0.0"},
        "run": {**about, "network": "none"},
        "results": [{"id": name, "verdict": verdict} for name, verdict in names.items()],
    }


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
        "right-answers" in path or "Right answers" in text for path, text in plain.items()
    )
    assert not build_site._load_right_answers(str(tmp_path / "absent.json"))


def test_results_add_a_column_and_a_page_and_change_nothing_else(
    catalog: Any, tmp_path: Path
) -> None:
    slug = ServerRepository(catalog).list()[0].slug
    results = parse_right_answers([_entry(slug)])
    plain, shown = (
        _site(catalog, tmp_path / "a"),
        _site(catalog, tmp_path / "b", right_answers=results),
    )
    assert {path for path in shown if shown[path] != plain.get(path)} == {
        "index.html",
        "ui/right-answers/index.html",
    }
    index = shown["index.html"]
    assert "11 of 12<br><small>version 1.0.0, 2026-12-24</small>" in index
    assert index.count(">not tested<") == len(ServerRepository(catalog).list()) - 1
    # Without the new cells, the catalog is the same page: every grade is untouched.
    index, heads = re.subn(r'<th><a href="/ui/right-answers">Right answers</a></th>', "", index)
    index, cells = re.subn(r'<td style="[^"]*">(?:not tested|11 of 12<br>.*?)</td>', "", index)
    assert (heads, cells) == (1, len(ServerRepository(catalog).list()))
    assert index == plain["index.html"]


def test_a_masked_server_shows_no_result(catalog: Any, tmp_path: Path) -> None:
    slug = ServerRepository(catalog).list()[0].slug
    results = parse_right_answers([_entry(slug)])
    site = _site(catalog, tmp_path, right_answers=results, masked_slugs={slug})
    assert "11 of 12" not in "".join(site.values())
    client = TestClient(create_app(conn=catalog, masked_slugs={slug}, right_answers=results))
    assert client.get("/ui/right-answers").status_code == 404


def test_a_result_for_an_unknown_server_stops_the_build(catalog: Any, tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="outside the catalog"):
        _site(catalog, tmp_path, right_answers=parse_right_answers([_entry("nobody")]))


def test_the_live_app_matches_the_static_site(catalog: Any) -> None:
    slug = ServerRepository(catalog).list()[0].slug
    app = create_app(
        conn=catalog, masked_slugs=set(), right_answers=parse_right_answers([_entry(slug)])
    )
    with TestClient(app) as client:
        assert "11 of 12" in client.get("/").text
        assert "1 of 12 answers were wrong." in client.get("/ui/right-answers").text
        servers = client.get("/servers").json()
    with TestClient(create_app(conn=catalog, masked_slugs=set())) as client:
        assert client.get("/servers").json() == servers
        assert client.get("/ui/right-answers").status_code == 404


def test_the_page_says_so_when_nothing_was_wrong() -> None:
    clean = render_right_answers(parse_right_answers([_entry(right=12, wrong=0)]))
    assert "No wrong answer was found.</p>" in clean
    assert "What the exam cannot see" in clean
    silent = render_right_answers(parse_right_answers([_entry(right=10, wrong=0, no_answer=2)]))
    assert "No wrong answer was found. 2 got no usable answer." in silent
    assert "<b>" not in render_right_answers(parse_right_answers([_entry(package="<b>")]))


@pytest.mark.parametrize(
    "loaded",
    [
        None,
        {},
        [1],
        [{}],
        [_entry(right=True)],
        [_entry(right=-1)],
        [_entry(right=None)],
        [_entry(right=3)],
        [_entry(version="")],
        [_entry(date="24-12-2026")],
        [_entry(date=None)],
        [_entry(extra=1)],
        [_entry(), _entry()],
    ],
)
def test_malformed_results_are_an_error(loaded: Any) -> None:
    with pytest.raises(ValueError):
        parse_right_answers(loaded)


def test_two_runs_that_agree_become_one_entry() -> None:
    more = {"q1": "wrong", "q2": "no answer", "q3": "thrown out"}
    entry = summarize_runs("made-up", _run(1, **more), _run(2, **more), rechecked=["q1"])
    counts = {"right": 9, "wrong": 1, "no_answer": 1, "thrown_out": 1}
    assert entry == _entry(**counts)
    assert parse_right_answers([entry]) == {"made-up": RightAnswers(**entry)}
    assert asdict(RightAnswers(**entry)) == entry


def _changed(path: tuple[str, ...], value: Any) -> dict[str, Any]:
    run = copy.deepcopy(_run(2))
    target = run
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value
    return run


@pytest.mark.parametrize(
    ("second", "reason"),
    [
        (_run(2, q1="wrong"), "do not agree"),
        (_run(1), "given twice"),
        (_changed(("run", "network"), "not restricted"), "without a network"),
        (_changed(("run", "image"), None), "without a network"),
        (_changed(("run", "image"), "sha256:b"), "different images"),
        (_changed(("version",), "2.0.0"), "different servers"),
        (_changed(("schema",), None), "not a correctness result"),
        (_changed(("results",), []), "do not agree"),
        (_run(2, q1="not tested"), "not every question was asked"),
    ],
)
def test_runs_that_prove_nothing_are_refused(second: dict[str, Any], reason: str) -> None:
    with pytest.raises(ValueError, match=reason):
        summarize_runs("made-up", _run(1), second, rechecked=[])


def test_a_wrong_answer_needs_a_check_by_hand(tmp_path: Path) -> None:
    for name, minute in (("a", 1), ("b", 2)):
        (tmp_path / name).write_text(json.dumps(_run(minute, q1="wrong")), encoding="utf-8")
    out = tmp_path / "right-answers.json"
    args = ["made-up", str(tmp_path / "a"), str(tmp_path / "b"), "--out", str(out)]
    assert publish_right_answers.main(args) == 1
    assert publish_right_answers.main([*args, "--rechecked", "q2"]) == 1
    assert not out.exists()
    assert publish_right_answers.main([*args, "--rechecked", "q1"]) == 0
    assert publish_right_answers.main([*args, "--rechecked", "q1"]) == 0
    assert build_site._load_right_answers(str(out))["made-up"].wrong == 1
