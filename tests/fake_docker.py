"""A stand-in for the ``docker`` command. Its answers about a container come from the flags it
was created with, so a missing limit is noticed. The first argument is a folder with
``plan.json``: how each started server behaves, and faults of Docker itself."""

import hashlib
import json
import os
import sys
import time
from pathlib import Path

STATE = Path(sys.argv[1])
IMAGE = "sha256:" + "1" * 64
IMAGE_ENV = ["HOME=/scan", "PATH=/opt/venv/bin:/usr/bin"]
plan = json.loads((STATE / "plan.json").read_text())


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


def say(message):
    print(json.dumps({"jsonrpc": "2.0", **message}), flush=True)


def serve(kind):
    """One made-up MCP server. ``kind`` names what it does wrong."""
    lists = 0
    for line in sys.stdin:
        asked = json.loads(line)
        if asked.get("method") == "initialize":
            print("a log line", file=sys.stderr, flush=True)
            say({"id": 900, "method": "roots/list"})
            say({"id": asked["id"], "result": {"serverInfo": {"name": "fake", "version": "1"}}})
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
                say({"id": asked["id"], "error": {"code": -1, "message": "SECRET server text"}})
            if kind.startswith("second-page"):
                continue
            if kind == "dies":
                sys.exit(1)
        while kind == "huge":
            sys.stdout.write("x" * 65536)
        if kind == "not-json":
            print("Server is ready!", flush=True)
        say({"id": asked["id"], "result": {**page, **FAULTY_PAGE.get(kind, {})}})
        if kind == "always-changing" or (kind == "late-tool" and lists == 1):
            say({"method": "notifications/tools/list_changed"})
    time.sleep(30)


def created(args):
    flags, labels, env, rest = {}, {}, dict(e.split("=", 1) for e in IMAGE_ENV), list(args)
    while rest and rest[0].startswith("-"):
        flag = rest.pop(0)
        if flag in ("-i", "--read-only", "--rm"):
            flags[flag] = True
            continue
        value = rest.pop(0)
        flags[flag] = value
        if flag in ("--label", "--env"):
            key, _, text = value.partition("=")
            (labels if flag == "--label" else env)[key] = text
    return {"flags": flags, "labels": labels, "env": env, "image": rest[0], "argv": rest[1:]}


def size(text):
    return int(text[:-1]) * 1024**2 if text else 0


def inspect(ident, box):
    f = box["flags"]
    where, _, options = f.get("--tmpfs", ":").partition(":")
    config = {"Env": [f"{k}={v}" for k, v in box["env"].items()], "Labels": box["labels"]}
    config |= {"User": f.get("--user"), "WorkingDir": f.get("--workdir")}
    host = {"NetworkMode": f.get("--network"), "ReadonlyRootfs": f.get("--read-only", False)}
    host |= {"CapDrop": [f.get("--cap-drop")], "SecurityOpt": [f.get("--security-opt")]}
    host |= {"Memory": size(f.get("--memory")), "MemorySwap": size(f.get("--memory-swap"))}
    host |= {"NanoCpus": int(f.get("--cpus", 0)) * 10**9, "Tmpfs": {where: options}}
    host |= {"PidsLimit": int(f.get("--pids-limit", 0)), "Privileged": False, "Binds": None}
    image = plan.get("image_ids", {}).get(str(box["number"]), IMAGE)
    box = {"Id": ident, "Name": "/" + f["--name"], "Image": image, "Mounts": []}
    return {**box, "State": {"Running": True}, "Config": config, "HostConfig": host}


def attest(box):
    f = box["flags"]
    uid, gid = f["--user"].split(":")
    argv = b"\0".join(a.encode() for a in box["argv"]) + b"\0"
    same = ("same_network_namespace", "same_mount_namespace", "same_cgroup")
    return {
        **dict.fromkeys((*same, "root_write_denied", "workdir_write_verified"), True),
        **{"uid": uid, "gid": gid, "cap_eff": "0" * 16, "no_new_privs": "1"},
        **{"cpu_quota": 100000, "cpu_period": 100000, "server_process_state": "S (sleeping)"},
        **{"memory_max": size(f["--memory"]), "pids_max": f["--pids-limit"]},
        **{"root_mount_options": ["ro"], "workdir_mount_options": ["rw"]},
        "workdir_filesystem": "tmpfs",
        "environment_names": sorted({*box["env"], "HOSTNAME"}),
        "network_interfaces": plan.get("interfaces", ["lo"]),
        "server_process_cmdline_digest": "sha256:" + hashlib.sha256(argv).hexdigest(),
    }


def main(args):
    with (STATE / "calls.jsonl").open("a") as log:
        log.write(json.dumps({"args": args, "env": sorted(os.environ)}) + "\n")
    assert args[0] == "--host", "every call must name the socket"
    args = args[2:]
    verb = args.pop(0)
    verb = args.pop(0) if verb == "container" else verb
    boxes = {p.stem: json.loads(p.read_text()) for p in sorted(STATE.glob("*.box"))}
    if verb == "run":
        network = created(args)["flags"]["--network"]
        print(plan.get("probe", {"bridge": "reached", "none": "closed"})[network])
    elif verb == "create":
        counter = STATE / "count"
        number = int(counter.read_text()) if counter.exists() else 0
        counter.write_text(str(number + 1))
        ident = hashlib.sha256(str(number).encode()).hexdigest()
        box = {**created(args), "number": number}
        for flag in plan.get("ignored_flags", []):
            box["flags"].pop(flag)
        (STATE / f"{ident}.box").write_text(json.dumps(box))
        print(ident)
    elif verb == "start":
        serve(plan["servers"][boxes[args[-1]]["number"]])
    elif verb == "ls":
        label = args[args.index("--filter") + 1].removeprefix("label=")
        key, _, value = label.partition("=")
        print("\n".join(i for i, box in boxes.items() if box["labels"].get(key) == value))
    elif verb == "inspect":
        print(json.dumps([inspect(args[-1], boxes[args[-1]])]))
    elif verb == "image":
        number = max(box["number"] for box in boxes.values())
        image = plan.get("image_ids", {}).get(str(number), IMAGE)
        print(json.dumps([{"Id": image, "Config": {"Env": IMAGE_ENV}}]))
    elif verb == "exec":
        ident = next(a for a in args if a in boxes)
        print(json.dumps(attest(boxes[ident])))
    elif verb == "rm" and not plan.get("cannot_remove"):
        (STATE / f"{args[-1]}.box").unlink()


main(sys.argv[2:])
