"""Replay page: structure, escaping and policy checks on a built synthetic page."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from mcp_trust.replay.history_files import write_history
from mcp_trust.replay.page import render_index, write_page
from tests.replay_fixture import SYNTHETIC_META, synthetic_rows


@pytest.fixture(scope="module")
def built(tmp_path_factory: pytest.TempPathFactory) -> Path:
    base = tmp_path_factory.mktemp("page")
    rows = synthetic_rows(1500, 40)
    meta = {**SYNTHETIC_META, "rows": len(rows)}
    write_history(rows, meta, base / "data")
    write_page(base / "data", base / "site")
    return base / "site" / "boom"


def test_files_exist_and_rows_are_small(built: Path) -> None:
    for name in ("index.html", "replay.js", "replay.css", "history.json"):
        assert (built / name).is_file()
    assert max(p.stat().st_size for p in built.glob("rows/*.json")) < 400_000
    assert (built / "history.json").stat().st_size < 200_000


def test_page_obeys_the_site_content_security_policy(built: Path) -> None:
    html = (built / "index.html").read_text()
    js = (built / "replay.js").read_text()
    assert not re.search(r"<script(?![^>]*\bsrc=)", html)
    assert not re.search(r"\son[a-z]+\s*=", html)
    assert not re.findall(
        r'(?:src|href)="(?:https?:)?//(?!apitracker\.io|registry\.modelcontextprotocol\.io)', html
    )
    assert (
        'src="/boom/replay.js"' in html
        and '<link rel="stylesheet" href="/boom/replay.css">' in html
    )
    for banned in (
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "eval(",
        "document.write",
        "http://",
        "https://",
        "XMLHttpRequest",
        "WebSocket",
    ):
        assert banned not in js, banned
    assert "@import" not in (built / "replay.css").read_text()
    assert "url(" not in (built / "replay.css").read_text()


def test_page_states_the_limits_and_has_no_dashes(built: Path) -> None:
    html = (built / "index.html").read_text()
    for needed in (
        "Edits to an entry can be lost",
        "A rename looks like one server leaving and another arriving",
        "CC0",
        "No listed server was contacted",
    ):
        assert needed in html
    assert "\u2014" not in html and "\u2014" not in (built / "replay.js").read_text()
    assert 'lang="en"' in html and "prefers-reduced-motion" in (built / "replay.css").read_text()
    assert "prefers-color-scheme: dark" in (built / "replay.css").read_text()


def test_markup_names_stay_data(built: Path) -> None:
    history = json.loads((built / "history.json").read_text())
    ids = [g["id"] for g in history["groups"]]
    assert any("<img" in i for i in ids)
    assert "<img" not in (built / "index.html").read_text()


def test_comparison_text_is_escaped() -> None:
    history = {"read": {"started_at": "<b>x</b>", "pages": 1, "rows": 2}, "notes": {"<i>": 3}}
    html = render_index(
        history, [{"label": "<u>d</u>", "ours": 9, "expected": 10, "difference": -0.1}]
    )
    assert (
        "<b>x</b>" not in html
        and "<i>" not in html.split("Set aside")[1]
        and "<u>d</u>" not in html
    )


def test_only_the_boom_path_may_run_scripts() -> None:
    config = json.loads((Path(__file__).parents[1] / "deploy" / "vercel.json").read_text())
    policies = {}
    for rule in config["headers"]:
        for header in rule["headers"]:
            if header["key"] == "Content-Security-Policy":
                policies[rule["source"]] = header["value"]
    assert len(policies) == 2
    for source, value in policies.items():
        assert ("script-src 'self'" in value) == source.startswith("/boom")
        assert "script-src 'none'" in value or source.startswith("/boom")
        assert "connect-src 'self'" in value and "unsafe-eval" not in value


def test_the_page_builder_refuses_to_overwrite_an_existing_boom_folder(built: Path) -> None:
    with pytest.raises(FileExistsError):
        write_page(built.parent.parent / "data", built.parent)


def test_comparison_text_does_not_claim_the_units_agree() -> None:
    html = render_index(
        {"read": {}, "notes": {}},
        [
            {
                "label": "d",
                "ours": 9,
                "expected": 10,
                "difference": -0.1,
                "their_unit": "unit not confirmed",
            }
        ],
    )
    assert "unit not confirmed" in html and "does not show that the two count the same" in html
