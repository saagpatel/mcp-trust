"""The trial client against homemade servers, before it is pointed at a stranger's.

A broken client looks exactly like a broken server, so each failure the trial
can report has a made-up server here that should produce it.
"""

from __future__ import annotations

import sys
import textwrap
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

from spec_shift_try import compare, trial  # noqa: E402  # pyright: ignore[reportMissingImports]

_SERVER = """
import json, sys
KIND = sys.argv[1]
greeted = False
root = "argv-folder"

def say(message):
    print(json.dumps({"jsonrpc": "2.0"} | message), flush=True)

for line in sys.stdin:
    m = json.loads(line)
    method, ident, params = m.get("method"), m.get("id"), m.get("params") or {}
    if KIND == "dead":
        sys.exit(1)
    if method is None:  # the client's answer to our roots/list
        root = m["result"]["roots"][0]["uri"]
        continue
    if method == "initialize":
        greeted = True
        say({"id": ident, "result": {"protocolVersion": "2025-11-25", "capabilities": {}}})
    elif method == "notifications/initialized":
        if KIND == "roots":
            say({"id": "s1", "method": "roots/list"})
    elif KIND == "gated" and not greeted:
        say({"id": ident, "error": {"code": -32602, "message": "before initialization"}})
    elif not greeted and "io.modelcontextprotocol/protocolVersion" not in params.get("_meta", {}):
        say({"id": ident, "error": {"code": -32602, "message": "no envelope"}})
    elif method == "tools/list":
        names = ["read", "late"] if KIND == "late" and greeted else ["read"]
        if "cursor" not in params:
            say({"id": ident, "result": {"tools": [{"name": n} for n in names], "nextCursor": "2"}})
        else:
            say({"id": ident, "result": {"tools": [{"name": "second-page"}]}})
    elif method == "tools/call":
        say({"id": ident, "result": {"content": [{"type": "text", "text": root}]}})
"""


def _run(tmp_path: Path, kind: str) -> tuple[str, dict[str, Any], dict[str, Any]]:
    server = tmp_path / "server.py"
    server.write_text(textwrap.dedent(_SERVER))
    command = [sys.executable, str(server), kind]
    old, new = (
        trial(
            command,
            way,
            root="/tmp/client-root",
            call="read",
            arguments={},
            timeout=10,
            settle=0.5,
        )
        for way in ("old", "new")
    )
    return compare(old, new), old, new


@pytest.mark.parametrize(
    ("kind", "verdict"),
    [
        ("both", "same"),
        ("gated", "refuses_new_way"),
        ("late", "loses_tools"),
        ("roots", "answers_differ"),
        ("dead", "could_not_run"),
    ],
)
def test_each_homemade_server_gets_its_verdict(tmp_path: Path, kind: str, verdict: str) -> None:
    assert _run(tmp_path, kind)[0] == verdict


def test_both_pages_are_read_and_frames_are_kept(tmp_path: Path) -> None:
    _, old, new = _run(tmp_path, "both")
    assert old["tools"] == new["tools"] == ["read", "second-page"]
    assert old["frames"][0]["sent"]["method"] == "initialize"
    assert new["frames"][0]["sent"]["method"] == "tools/list"


def test_roots_reach_the_server_only_the_old_way(tmp_path: Path) -> None:
    _, old, new = _run(tmp_path, "roots")
    assert old["call"]["text"] == "file:///tmp/client-root"
    assert new["call"]["text"] == "argv-folder"
