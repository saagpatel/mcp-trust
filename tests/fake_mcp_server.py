"""One made-up MCP server on standard input and output. Its argument names what it does wrong."""

import json
import sys
import time


def tool(name, **more):
    return {"name": name, "description": f"Does {name}.", "inputSchema": {"type": "object"}, **more}


# What a faulty server changes in every page it sends.
FAULTY_PAGE = {
    "no-tools": {"tools": [], "nextCursor": None},
    "same-cursor": {"nextCursor": "p2"},
    "empty-cursor": {"nextCursor": ""},
    "tools-not-a-list": {"tools": {"a": 1}},
    "no-name": {"tools": [{"description": "x"}], "nextCursor": None},
    "unknown-field": {"tools": [tool("a", danger="none")], "nextCursor": None},
    "not-a-number": {"tools": [tool("a", inputSchema={"default": float("nan")})]},
}
SECOND_PAGE = {"one-more": [tool("c"), tool("d")], "duplicate-names": [tool("a")]}
SECOND_PAGE["new-text"] = [tool("c", description="Something else.")]
CHANGED = {"method": "notifications/tools/list_changed"}


def say(message):
    print(json.dumps({"jsonrpc": "2.0", **message}), flush=True)


def before_the_page(kind, ident):
    """Faults that come before the answer to a page."""
    while kind == "huge":
        sys.stdout.write("x" * 65536)
    if kind == "drip":  # one endless line, in pieces that keep the reader busy
        while True:
            print("x", end="", flush=True)
    if kind == "not-json":
        print("Server is ready!", flush=True)
    if kind == "two-fields":
        print('{"jsonrpc":"2.0","id":%s,"result":{},"result":{"tools":[]}}' % ident, flush=True)  # noqa: UP031
    if kind == "too-large":
        print('{"jsonrpc":"2.0","id":%s,"result":{"tools":[],"x":1e999}}' % ident, flush=True)  # noqa: UP031
    if kind == "too-large-integer":
        say({"id": ident, "result": {"tools": [], "x": 10**400}})
    if kind == "other-id":
        say({"id": ident + 1, "result": {"tools": []}})
    if kind == "float-id":
        say({"id": float(ident), "result": {"tools": []}})


def serve(kind):
    lists = 0
    for line in sys.stdin:
        asked = json.loads(line)
        ident = asked.get("id")
        if asked.get("method") == "initialize":
            print("a log line", file=sys.stderr, flush=True)
            say({"id": "a", "method": "roots/list"})
            if kind == "big-ping":
                say({"id": "x" * 3_000_000, "method": "ping"})
                time.sleep(60)
            for number in range(100_000 if kind == "many-pings" else 0):
                say({"id": number, "method": "ping"})
            answer = {"result": {"serverInfo": {"name": "fake", "version": "1"}}}
            say({"id": True if kind == "true-id" else ident, **answer})
            if kind == "never-reads":
                while True:
                    say({"method": "notifications/message", "params": {}})
                    time.sleep(0.05)
        if asked.get("method") != "tools/list":
            continue
        last = asked["params"].get("cursor") == "p2"
        lists += not last
        page = {"tools": [tool("b"), tool("a", icons=[])], "nextCursor": "p2"}
        if kind == "reordered":
            page["tools"].reverse()
        if last:
            page = {"tools": SECOND_PAGE.get(kind, [tool("c")])}
            if kind == "late-tool" and lists > 1:
                page["tools"].append(tool("late"))
            if kind == "second-page-error":
                say({"id": ident, "error": {"code": -1, "message": "SECRET server text"}})
            if kind.startswith("second-page"):
                continue
            if kind == "dies":
                sys.exit(1)
            if kind.startswith("slow-"):
                time.sleep(float(kind[5:]))
        before_the_page(kind, ident)
        say({"id": ident, "result": {**page, **FAULTY_PAGE.get(kind, {})}})
        if kind == "answers-twice":
            say({"id": ident, "result": page})
        if kind == "half-a-message" and last:
            print('{"jsonrpc":"2.0","method":"notifi', end="", flush=True)
        if kind == "always-changing" or (kind == "late-tool" and lists == 1):
            say(CHANGED)
        if kind.startswith("changes-after-") and last:
            time.sleep(float(kind.removeprefix("changes-after-")))
            say({"method": "notifications/message", "params": {}})
            say(CHANGED)
    time.sleep(30)


if __name__ == "__main__":
    serve(sys.argv[1])
