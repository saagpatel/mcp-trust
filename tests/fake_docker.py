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
sys.path.insert(0, str(Path(__file__).parent))
IMAGE, OTHER = "sha256:" + "1" * 64, "sha256:" + "2" * 64
IMAGE_ENV = ["HOME=/scan", "PATH=/opt/venv/bin:/usr/bin"]
plan = json.loads((STATE / "plan.json").read_text())


def resolve(image):
    """The image a name stands for now. With ``tag_moves``, another one after the probes."""
    if image.startswith("sha256:"):
        return image
    probes = STATE / "probes.jsonl"
    return OTHER if plan.get("tag_moves") and probes.exists() else IMAGE


def created(args):
    flags, labels, env, rest = {}, {}, dict(e.split("=", 1) for e in IMAGE_ENV), list(args)
    # Like the real client: the proxy settings of its configuration go into the container.
    config = Path(os.environ.get("DOCKER_CONFIG") or f"{os.environ['HOME']}/.docker", "config.json")
    if config.exists() and (proxies := json.loads(config.read_text()).get("proxies")):
        env["HTTP_PROXY"] = proxies["default"]["httpProxy"]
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
    return {
        "flags": flags,
        "labels": labels,
        "env": env,
        "image": resolve(rest[0]),
        "argv": rest[1:],
    }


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
    box = {"Id": ident, "Name": "/" + f["--name"], "Image": box["image"], "Mounts": []}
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
    time.sleep(plan.get("slow", {}).get(verb, 0))
    for pending in STATE.glob("*.pending"):  # the daemon goes on when its client is ended
        if time.time() - pending.stat().st_mtime >= plan.get("late_create", 99):
            pending.rename(pending.with_suffix(".box"))
    boxes = {p.stem: json.loads(p.read_text()) for p in sorted(STATE.glob("*.box"))}
    if verb == "run":
        made = created(args)
        with (STATE / "probes.jsonl").open("a") as log:
            log.write(json.dumps(made) + "\n")
        answers = plan.get("probe", {"bridge": "reached", "none": "closed"})
        print(answers[made["flags"]["--network"]])
    elif verb == "create":
        counter = STATE / "count"
        number = int(counter.read_text()) if counter.exists() else 0
        counter.write_text(str(number + 1))
        ident = hashlib.sha256(str(number).encode()).hexdigest()
        box = {**created(args), "number": number}
        for flag in plan.get("ignored_flags", []):
            box["flags"].pop(flag)
        late = "late_create" in plan or "appears_between_ls" in plan
        (STATE / f"{ident}.{'pending' if late else 'box'}").write_text(json.dumps(box))
        time.sleep(60 if late else 0)
        print(ident)
    elif verb == "start":
        from fake_mcp_server import serve

        serve(plan["servers"][boxes[args[-1]]["number"]])
    elif verb == "ls":
        label = args[args.index("--filter") + 1].removeprefix("label=")
        key, _, value = label.partition("=")
        print("\n".join(i for i, box in boxes.items() if box["labels"].get(key) == value))
        for pending in STATE.glob("*.pending") if "appears_between_ls" in plan else ():
            pending.rename(pending.with_suffix(".box"))  # the next look sees it, not this one
    elif verb == "inspect":
        print(json.dumps([inspect(args[-1], boxes[args[-1]])]))
    elif verb == "image":
        image = resolve(args[-1])
        found = json.dumps([{"Id": image, "Config": {"Env": IMAGE_ENV}}])
        print(image if "--format" in args else found)
    elif verb == "exec":
        ident = next(a for a in args if a in boxes)
        print(json.dumps(attest(boxes[ident])))
    elif verb == "rm" and not plan.get("cannot_remove"):
        (STATE / f"{args[-1]}.box").unlink()


main(sys.argv[2:])
