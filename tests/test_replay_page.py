"""Replay page: structure, escaping and policy checks on a built synthetic page."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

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
    # Real data (108k names, 68 weeks): largest row file 432 KB, history.json 155 KB.
    assert max(p.stat().st_size for p in built.glob("rows/*.json")) < 500_000
    assert (built / "history.json").stat().st_size < 250_000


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


def test_the_page_explains_the_bubbles_the_time_zone_and_the_numbers(built: Path) -> None:
    html = (built / "index.html").read_text()
    assert "Each coloured bubble is one publisher" in html and "grey bubble is all other" in html
    assert "All times on this page are UTC" in html and html.count("UTC") == 1
    assert "Click any number" not in html and "smaller publishers" not in html
    assert "Each bubble is a publisher" not in html
    assert 'id="loading"' in html and 'id="last-step"' in html and "covers less than a week" in html


def test_script_and_style_guard_against_hostile_names_and_narrow_screens(built: Path) -> None:
    js = (built / "replay.js").read_text()
    css = (built / "replay.css").read_text()
    assert "p{Cf}" in js and "<U+" in js and "nameEl(" in js and "check(history)" in js
    assert "unicode-bidi: isolate" in css and "text-overflow: ellipsis" in css
    assert ".site-header { flex-wrap: wrap" in css and "max-width: 360px" in css


def _write_history_folder(tmp: Path, mutate: Any = None) -> Path:
    base = tmp / "data"
    rows = synthetic_rows(300, 20)
    write_history(rows, {**SYNTHETIC_META, "rows": len(rows)}, base)
    if mutate is not None:
        path = base / "history.json"
        data = json.loads(path.read_text())
        mutate(data)
        path.write_text(json.dumps(data))
    return base


def test_odd_history_files_are_refused_and_leave_no_folder(tmp_path: Path) -> None:
    mutations: list[Any] = [
        lambda d: d.update(schema=2),
        lambda d: d["total"]["c"].pop(),
        lambda d: d["groups"][0]["a"].append(1),
        lambda d: d.update(publishers=[1]),
        lambda d: d.update(frames=[]),
        lambda d: d["groups"].clear(),
        lambda d: d["groups"][0].update(id=5),
        lambda d: d["total"].update(a=[True] * len(d["frames"])),
    ]
    for i, mutate in enumerate(mutations):
        base = _write_history_folder(tmp_path / str(i), mutate)
        out = tmp_path / f"site{i}"
        with pytest.raises(ValueError, match="expected shape"):
            write_page(base, out)
        assert not out.exists() or list(out.iterdir()) == []


def test_a_failed_build_leaves_no_half_built_folder_so_the_next_build_works(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import os

    base = _write_history_folder(tmp_path)
    out = tmp_path / "site"
    real = os.rename

    def boom(src: Any, dst: Any) -> None:
        raise OSError("disk went away")

    monkeypatch.setattr(os, "rename", boom)
    with pytest.raises(OSError):
        write_page(base, out)
    assert not (out / "boom").exists() and list(out.iterdir()) == []
    monkeypatch.setattr(os, "rename", real)
    assert write_page(base, out)["index.html"] > 0


def test_a_comparison_given_at_build_time_is_shown_with_its_unit_sentence(tmp_path: Path) -> None:
    base = _write_history_folder(tmp_path)
    comparison = [
        {
            "label": "d",
            "ours": 9,
            "expected": 10,
            "difference": -0.1,
            "our_unit": "distinct server names still listed at that moment",
            "their_unit": "unit not confirmed",
        }
    ]
    write_page(base, tmp_path / "site", comparison)
    html = (tmp_path / "site" / "boom" / "index.html").read_text()
    assert "distinct server names still listed" in html and "unit not confirmed" in html
