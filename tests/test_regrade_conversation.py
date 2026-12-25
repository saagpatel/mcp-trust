"""Reading a tool list, with a made-up server (tests/fake_mcp_server.py) that does it wrong."""

from __future__ import annotations

import sys
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from types import SimpleNamespace

import pytest

from mcp_trust.regrade import conversation
from mcp_trust.regrade.conversation import Conversation, Refused

SERVER = Path(__file__).parent / "fake_mcp_server.py"
Open = Callable[..., Conversation]


@pytest.fixture
def talk(monkeypatch: pytest.MonkeyPatch) -> Iterator[Open]:
    monkeypatch.setattr(conversation, "SETTLE_SECONDS", 0.4)
    started: list[Conversation] = []

    def start(kind: str, timeout: float = 20.0) -> Conversation:
        started.append(Conversation([sys.executable, "-I", str(SERVER), kind], {}, timeout))
        return started[-1]

    yield start
    for one in started:
        one.close()


def read(one: Conversation) -> list[str]:
    one.initialize()
    return [tool["name"] for tool in one.list_tools()[0]]


def test_every_page_and_every_field_is_kept(talk: Open) -> None:
    one = talk("good")
    assert one.initialize() == {"protocol": None, "name": "fake", "version": "1"}
    tools, pages = one.list_tools()
    assert ([t["name"] for t in tools], pages) == (["b", "a", "c"], 2)
    assert tools[1]["icons"] == []
    assert one.changed() is False and b"a log line" in one.stderr_tail


@pytest.mark.parametrize(
    ("kind", "reason"),
    [
        ("second-page-error", "with an error"),
        ("same-cursor", "repeated cursor"),
        ("empty-cursor", "unusable"),
        ("dies", "the server stopped"),
        ("huge", "printed more than"),
        ("not-json", "not valid JSON"),
        ("not-a-number", "not valid JSON"),
        ("too-large", "number that is too large"),
        ("too-large-integer", "number that is too large"),
        ("two-fields", "names a field twice"),
        ("tools-not-a-list", "holds no list"),
        ("always-changing", "kept changing"),
        ("half-a-message", "still sending"),
        ("other-id", "not open"),
        ("float-id", "not open"),
        ("true-id", "not open"),  # true equals 1 in Python, and 1 is the open id
        ("answers-twice", "not open"),
        ("big-ping", "unusable id"),
        ("many-pings", "more than 100 requests"),
    ],
)
def test_a_faulty_conversation_is_refused(talk: Open, kind: str, reason: str) -> None:
    with pytest.raises(Refused, match=reason) as refused:
        read(talk(kind))
    assert "SECRET" not in str(refused.value)


@pytest.mark.parametrize("kind", ["second-page-silent", "never-reads", "drip"])
def test_reading_ends_at_the_deadline(talk: Open, kind: str) -> None:
    began = time.monotonic()
    with pytest.raises(Refused, match="timeout"):
        read(talk(kind, timeout=2.0))
    assert time.monotonic() - began < 4.0


def test_a_server_that_never_reads_its_input_cannot_hold_us_up(talk: Open) -> None:
    one = talk("never-reads", timeout=2.0)
    one.initialize()
    began = time.monotonic()
    one._send({"method": "x", "params": {"filler": "x" * 3_000_000}})  # more than a pipe holds
    with pytest.raises(Refused, match="timeout"):
        one.list_tools()
    assert time.monotonic() - began < 4.0


def test_a_list_that_changes_while_it_is_read_is_read_again(talk: Open) -> None:
    assert read(talk("late-tool")) == ["b", "a", "c", "late"]


def test_a_change_after_the_reading_is_seen_by_a_later_look(talk: Open) -> None:
    one = talk("changes-after-0.6")
    assert read(one) == ["b", "a", "c"]
    assert one.changed() is True


def test_after_a_hold_up_the_pipe_is_still_read(
    talk: Open, monkeypatch: pytest.MonkeyPatch
) -> None:
    one = talk("changes-after-0.6")
    read(one)
    time.sleep(1.0)  # two messages wait in the pipe, the second says that the list changed
    clock = iter([time.monotonic()])  # after the first look at the clock, ten seconds are gone
    late = SimpleNamespace(monotonic=lambda: next(clock, None) or time.monotonic() + 10)
    monkeypatch.setattr(conversation, "time", late)
    assert one.changed() is True


def test_a_list_without_time_to_settle_is_refused(talk: Open) -> None:
    one = talk("slow-1.0", timeout=1.6)
    one.initialize()
    one.deadline = time.monotonic() + 1.2  # the last page comes at 1.0, settling takes 0.4
    with pytest.raises(Refused, match="no time left"):
        one.list_tools()
