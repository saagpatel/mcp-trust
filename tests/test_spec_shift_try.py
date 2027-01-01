"""The trial client against homemade servers, before it is pointed at a stranger's.

A broken client looks exactly like a broken server, so each failure the trial
can report has a made-up server here that should produce it.
"""

from __future__ import annotations

import json
import sys
import textwrap
import threading
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import spec_shift_try  # noqa: E402  # pyright: ignore[reportMissingImports]
from spec_shift_try import compare, trial  # noqa: E402  # pyright: ignore[reportMissingImports]

_SERVER = """
import json, sys, time
KIND = sys.argv[1]
greeted = False
root = "argv-folder"

def say(message):
    print(json.dumps({"jsonrpc": "2.0"} | message), flush=True)

def tool(name):
    return {"name": name, "inputSchema": {"type": "object"}}

sys.stderr.write("server says why\\n")
sys.stderr.flush()
for line in sys.stdin:
    m = json.loads(line)
    method, ident, params = m.get("method"), m.get("id"), m.get("params") or {}
    new_way = "io.modelcontextprotocol/protocolVersion" in params.get("_meta", {})
    if KIND == "dead" or (KIND == "dies-new" and new_way):
        sys.exit(3)
    if KIND == "silent":
        time.sleep(30)
    if KIND == "long-line":
        print("x" * 5000, flush=True)
        time.sleep(30)
    if KIND == "nested":
        deep = "[" * 200 + "]" * 200
        print('{"jsonrpc":"2.0","method":"x","params":%s}' % deep, flush=True)
    if KIND == "error-flood" and new_way:
        sys.stderr.write("x" * 60_000)
        sys.stderr.flush()
    if KIND == "flood":
        while True:
            print("noise", flush=True)
    if method is None:  # the client's answer to our roots/list
        root = m["result"]["roots"][0]["uri"]
        continue
    if method == "tools/list" and new_way and KIND == "bare-error":
        say({"id": ident, "error": {"code": -32602}})
    elif method == "tools/list" and new_way and KIND == "no-version":
        print(json.dumps({"id": ident, "result": {"tools": []}}), flush=True)
    elif method == "tools/list" and new_way and KIND == "empty-name-new":
        say({"id": ident, "result": {"tools": [{"name": ""}]}})
    elif method == "tools/list" and new_way and KIND == "bad-cursor":
        say({"id": ident, "result": {"tools": [tool("read")], "nextCursor": False}})
    elif method == "initialize":
        if KIND == "no-hello":
            say({"id": ident, "error": {"code": -32600, "message": "no"}})
            continue
        greeted = True
        agreed = {"hello-empty": "", "hello-new": "2026-07-28", "hello-older": "2024-11-05"}
        result = {
            "protocolVersion": agreed.get(KIND, "2025-11-25"),
            "capabilities": {},
            "serverInfo": {"name": "homemade", "version": "1"},
        }
        if KIND.startswith("hello-no-"):
            del result[KIND[len("hello-no-"):]]
        elif KIND == "hello-nameless":
            result["serverInfo"] = {}
        say({"id": ident, "result": result})
    elif method == "notifications/initialized":
        if KIND == "roots":
            say({"id": "s1", "method": "roots/list"})
    elif KIND == "gated" and not greeted:
        say({"id": ident, "error": {"code": -32602, "message": "before initialization"}})
    elif not greeted and not new_way:
        say({"id": ident, "error": {"code": -32602, "message": "no envelope"}})
    elif method == "tools/list":
        names = ["read", "late"] if KIND == "late" and greeted else ["read"]
        listed = [tool(n) for n in names]
        if KIND == "bad-required" and new_way:
            wrong = {"type": "object", "required": "x"}
            listed = [{"name": n, "inputSchema": wrong} for n in names]
        elif KIND == "bad-properties" and new_way:
            wrong = {"type": "object", "properties": []}
            listed = [{"name": n, "inputSchema": wrong} for n in names]
        elif KIND == "no-schema" and new_way or KIND == "no-schema-old":
            listed = [{"name": n} for n in names]
        elif KIND == "string-schema" and new_way:
            listed = [{"name": n, "inputSchema": "invalid"} for n in names]
        elif KIND == "other-schema" and new_way:
            wants = {"type": "object", "required": ["x"]}
            listed = [{"name": n, "inputSchema": wants} for n in names]
        if "cursor" not in params:
            page = {"tools": listed, "nextCursor": "2"}
            if KIND == "half-list" and new_way:
                page["resultType"] = "input_required"
            say({"id": ident, "result": page})
        else:
            again = "read" if KIND == "twice-new" and new_way else "second-page"
            say({"id": ident, "result": {"tools": [tool(again)]}})
    elif method == "tools/call":
        block = {"type": "text", "text": root}
        if KIND == "empty-reply" or (KIND == "empty-new" and new_way):
            say({"id": ident})
        elif KIND == "structured":
            say({"id": ident, "result": {"content": [block], "structuredContent": {"n": new_way}}})
        elif KIND == "extra-block":
            link = {"type": "resource_link", "uri": "file:///a", "name": str(new_way)}
            say({"id": ident, "result": {"content": [block, link]}})
        elif KIND == "envelope":
            extra = {"resultType": "complete", "_meta": {"x": 1}} if new_way else {}
            say({"id": ident, "result": {"content": [block]} | extra})
        elif KIND == "error-junk" and new_way:
            say({"id": ident, "result": {"content": [None], "isError": True}})
        elif KIND == "error-half" and new_way:
            say({"id": ident, "result": {"content": [{"type": "text"}], "isError": True}})
        elif KIND.startswith("exit-after") and new_way == (KIND == "exit-after-new"):
            say({"id": ident, "result": {"content": [block]}})
            sys.exit(3)
        elif KIND == "error-empty" and new_way:
            say({"id": ident, "result": {"content": [], "isError": True}})
        elif KIND == "half-done" and new_way:
            say({"id": ident, "result": {"content": [block], "resultType": "input_required"}})
        elif KIND.startswith("clock"):
            now = {"datetime": "2027-01-01T10:00:0%d+00:00" % new_way, "is_dst": False}
            if KIND == "clock-other":
                now["is_dst"] = new_way
            say({"id": ident, "result": {"content": [{"type": "text", "text": json.dumps(now)}]}})
        elif KIND == "no-content":
            say({"id": ident, "result": {}})
        elif KIND == "no-text-new" and new_way:
            say({"id": ident, "result": {"content": [{"type": "text"}]}})
        elif KIND in ("string-flag", "number-flag") and new_way:
            flag = "false" if KIND == "string-flag" else 0
            block = {"type": "text", "text": root}
            say({"id": ident, "result": {"content": [block], "isError": flag}})
        elif KIND == "not-a-number" and new_way:
            print('{"jsonrpc":"2.0","id":%d,"result":{"n":NaN,"content":[]}}' % ident, flush=True)
        elif KIND == "empty-name-new" and new_way:
            say({"id": ident, "result": {"content": [{"type": "text", "text": root}]}})
        elif KIND == "bad-image-new" and new_way:
            blocks = [{"type": "text", "text": root}, {"type": "image"}]
            say({"id": ident, "result": {"content": blocks}})
        elif KIND == "huge-number" and new_way:
            print('{"jsonrpc":"2.0","id":%d,"result":{"n":1e999}}' % ident, flush=True)
        elif KIND.startswith("odd-block-") and new_way:
            odd = {
                "odd-block-list": {"type": []},
                "odd-block-dict": {"type": {}},
                "odd-block-resource": {"type": "resource", "resource": {}},
            }[KIND]
            say({"id": ident, "result": {"content": [{"type": "text", "text": root}, odd]}})
        elif KIND == "trailing-flood" and new_way:
            say({"id": ident, "result": {"content": [{"type": "text", "text": root}]}})
            print("x" * 5000, flush=True)
        elif KIND == "long-text":
            long = "a" * 1000 + str(new_way)
            say({"id": ident, "result": {"content": [{"type": "text", "text": long}]}})
        else:
            say({"id": ident, "result": {"content": [{"type": "text", "text": root}]}})
"""


def _run(
    tmp_path: Path, kind: str, *, timeout: float = 10
) -> tuple[str, dict[str, Any], dict[str, Any]]:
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
            timeout=timeout,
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
        # Only an answer from the server counts against the new way.
        ("dies-new", "inconclusive"),
        ("empty-new", "inconclusive"),
        # A reply with no result is not a working call, on either path.
        ("empty-reply", "could_not_run"),
        ("no-content", "could_not_run"),
        ("bare-error", "inconclusive"),
        ("no-version", "inconclusive"),
        ("bad-cursor", "inconclusive"),
        ("no-text-new", "inconclusive"),
        ("long-text", "answers_differ"),
        # The old way is a hello that agrees a revision which has one.
        ("hello-empty", "could_not_run"),
        ("hello-new", "could_not_run"),
        ("hello-older", "same"),
        # The whole answer is compared, not only its text.
        ("structured", "answers_differ"),
        ("extra-block", "answers_differ"),
        ("envelope", "same"),
        ("half-done", "inconclusive"),
        ("error-empty", "call_fails"),
        ("error-junk", "inconclusive"),
        ("error-half", "inconclusive"),
        ("hello-no-capabilities", "could_not_run"),
        ("hello-no-serverInfo", "could_not_run"),
        ("hello-nameless", "could_not_run"),
        # Ending badly after the last reply is still ending badly.
        ("exit-after-old", "could_not_run"),
        ("exit-after-new", "inconclusive"),
        # A listed tool says what it takes, the same on both ways.
        ("no-schema", "inconclusive"),
        ("bad-required", "inconclusive"),
        ("bad-properties", "inconclusive"),
        ("half-list", "inconclusive"),
        ("twice-new", "inconclusive"),
        ("no-schema-old", "could_not_run"),
        ("string-schema", "inconclusive"),
        ("other-schema", "answers_differ"),
        ("clock", "answers_differ"),
        ("string-flag", "inconclusive"),
        ("number-flag", "inconclusive"),
        ("not-a-number", "inconclusive"),
        ("nested", "could_not_run"),
        ("empty-name-new", "inconclusive"),
        ("bad-image-new", "inconclusive"),
        ("huge-number", "inconclusive"),
        ("odd-block-list", "inconclusive"),
        ("odd-block-dict", "inconclusive"),
        ("odd-block-resource", "inconclusive"),
    ],
)
def test_each_homemade_server_gets_its_verdict(tmp_path: Path, kind: str, verdict: str) -> None:
    assert _run(tmp_path, kind)[0] == verdict


@pytest.mark.parametrize(
    ("kind", "verdict"), [("clock", "same"), ("clock-other", "answers_differ")]
)
def test_a_clock_may_differ_only_in_its_timestamps(tmp_path: Path, kind: str, verdict: str) -> None:
    _, old, new = _run(tmp_path, kind)
    assert compare(old, new, text_varies=True) == verdict


def test_both_pages_are_read_and_frames_are_kept(tmp_path: Path) -> None:
    _, old, new = _run(tmp_path, "both")
    assert old["tools"] == new["tools"] == ["read", "second-page"]
    assert old["frames"][0]["sent"]["method"] == "initialize"
    assert new["frames"][0]["sent"]["method"] == "tools/list"


def test_roots_reach_the_server_only_the_old_way(tmp_path: Path) -> None:
    _, old, new = _run(tmp_path, "roots")
    assert old["call"]["text"] == "file:///tmp/client-root"
    assert new["call"]["text"] == "argv-folder"


@pytest.mark.parametrize(
    ("kind", "way", "status"),
    [
        ("no-hello", "old", "refused"),
        ("gated", "new", "refused"),
        ("dead", "old", "no_answer"),
        ("silent", "new", "no_answer"),
        ("long-line", "new", "resource_limit"),
        ("flood", "new", "resource_limit"),
    ],
)
def test_every_ending_keeps_its_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str, way: str, status: str
) -> None:
    monkeypatch.setattr(spec_shift_try, "MAX_LINE", 1000)
    _, old, new = _run(tmp_path, kind, timeout=2)
    record = old if way == "old" else new
    assert record["status"] == status
    assert record["frames"] and "sent" in record["frames"][0]
    assert "server says why" in record["stderr_tail"]
    assert record["exit_code"] is not None
    assert len(record["frames"]) <= spec_shift_try.MAX_MESSAGES


_NOT_PROTOCOL = {
    "noise": "starting up",
    "array": "[1]",
    "bare": '{"id": 1, "result": {}}',
    "stray": '{"jsonrpc": "2.0", "id": 999, "result": {}}',
    "neither": '{"jsonrpc": "2.0", "id": 1}',
}


def _wrapped(tmp_path: Path, way: str, before: str = "", after: str = "") -> dict[str, Any]:
    """The homemade server, writing *before* ahead of its first answer on *way* and
    *after* behind its answer to the call."""
    server = tmp_path / "server.py"
    source = textwrap.dedent(_SERVER).replace(
        "def say(message):\n",
        "said = []\n\n"
        "def say(message):\n"
        f"    if not said and {before!r}:\n"
        f"        print({before!r}, flush=True)\n"
        "    said.append(1)\n"
        "    if 'content' in message.get('result', {}):\n"
        "        print(json.dumps({'jsonrpc': '2.0'} | message), flush=True)\n"
        f"        print({after!r}, end='', flush=True)\n"
        "        return\n",
    )
    server.write_text(source)
    return trial(
        [sys.executable, str(server), "both"],
        way,
        root="/tmp/client-root",
        call="read",
        arguments={},
        timeout=10,
        settle=0.5,
    )


@pytest.mark.parametrize("where", ["before", "after"])
@pytest.mark.parametrize("line", _NOT_PROTOCOL)
@pytest.mark.parametrize("way", ["old", "new"])
def test_one_line_that_is_not_the_protocol_judges_nothing(
    tmp_path: Path, way: str, line: str, where: str
) -> None:
    text = _NOT_PROTOCOL[line]
    said = {"before": text} if where == "before" else {"after": text + "\n"}
    record = _wrapped(tmp_path, way, **said)
    assert record["status"] == "malformed", record
    good = _wrapped(tmp_path, "old" if way == "new" else "new")
    pair = (record, good) if way == "old" else (good, record)
    assert compare(*pair) == ("could_not_run" if way == "old" else "inconclusive")


def test_many_short_lines_after_the_last_answer_are_too_many(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(spec_shift_try, "MAX_MESSAGES", 50)
    note = '{"jsonrpc": "2.0", "method": "note"}\n'
    record = _wrapped(tmp_path, "new", after=note * 100)
    assert record["status"] == "resource_limit", record


def test_a_control_must_list_the_tools_it_is_known_by(tmp_path: Path) -> None:
    _, old, new = _run(tmp_path, "both")
    assert compare(old, new, expect=frozenset({"read"})) == "same"
    assert compare(old, new, expect=frozenset({"convert_time"})) == "could_not_run"


@pytest.mark.parametrize(
    ("tail", "verdict"), [('"}', "same"), ('"} and then some', "could_not_run")]
)
def test_the_whole_answer_is_judged_not_its_start(tmp_path: Path, tail: str, verdict: str) -> None:
    server = tmp_path / "server.py"
    long = '{"pad": "' + "a" * 1500 + tail
    server.write_text(textwrap.dedent(_SERVER).replace('root = "argv-folder"', f"root = {long!r}"))
    old, new = (
        trial(
            [sys.executable, str(server), "both"],
            way,
            root="/tmp/client-root",
            call="read",
            arguments={},
            timeout=10,
            settle=0.5,
        )
        for way in ("old", "new")
    )

    def parses(text: str) -> bool:
        try:
            return "pad" in json.loads(text)
        except ValueError:
            return False

    assert compare(old, new, answer_is=parses) == verdict


def test_a_call_must_say_what_it_is_known_to_say(tmp_path: Path) -> None:
    _, old, new = _run(tmp_path, "both")
    assert compare(old, new, answer_is=lambda text: text == "client-root") == "could_not_run"
    assert compare(old, new, answer_is=lambda text: text == "argv-folder") == "same"


def test_a_finished_trial_leaves_no_reader_behind(tmp_path: Path) -> None:
    before = set(threading.enumerate())  # other tests' threads come and go
    for _ in range(3):
        _run(tmp_path, "flood", timeout=2)
    assert not [thread for thread in set(threading.enumerate()) - before if thread.is_alive()]


def test_too_much_error_output_spoils_a_good_answer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(spec_shift_try, "MAX_OUTPUT", 20_000)
    verdict, old, new = _run(tmp_path, "error-flood")
    assert old["status"] == "answered"
    assert new["status"] == "resource_limit" and verdict == "inconclusive"


def test_too_much_output_after_the_last_reply_still_counts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(spec_shift_try, "MAX_LINE", 1000)
    for _ in range(3):
        verdict, _old, new = _run(tmp_path, "trailing-flood")
        assert new["status"] == "resource_limit" and verdict == "inconclusive"
