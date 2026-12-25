"""The page's script and stylesheet: static checks against the site policy and hostile names."""

from __future__ import annotations

from importlib import resources


def _text(name: str) -> str:
    return (resources.files("mcp_trust.replay") / "static" / name).read_text(encoding="utf-8")


def test_script_makes_no_outside_requests_and_never_writes_html() -> None:
    js = _text("replay.js")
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
    assert "\u2014" not in js


def test_stylesheet_loads_nothing_and_respects_user_settings() -> None:
    css = _text("replay.css")
    assert "@import" not in css and "url(" not in css
    assert "prefers-reduced-motion" in css and "prefers-color-scheme: dark" in css


def test_script_guards_against_hostile_names_and_odd_history_files() -> None:
    js = _text("replay.js")
    assert "p{Cf}" in js and "<U+" in js and "nameEl(" in js and "check(history)" in js
    assert "textContent" in js
    assert "covers only" in js and "The last step is a partial week" not in js


def test_style_keeps_names_isolated_and_narrow_screens_usable() -> None:
    css = _text("replay.css")
    assert "unicode-bidi: isolate" in css and "text-overflow: ellipsis" in css
    assert ".site-header { flex-wrap: wrap" in css and "max-width: 360px" in css


def test_focus_goes_to_the_table_and_long_names_are_clipped_or_wrapped() -> None:
    js, css = _text("replay.js"), _text("replay.css")
    assert "opener !== canvas" in js and "focusin" in js and "clip(" in js
    assert "schema !== 2" in js
    assert "#rows .name { white-space: normal" in css and "line-clamp: 4" in css
    assert ".skip:focus" in css
