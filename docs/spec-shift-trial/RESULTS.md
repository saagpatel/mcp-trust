# Results, beside the predictions

[PREDICTIONS.md](PREDICTIONS.md) is left as written. It was first committed as `8650ae7`
on 2027-01-01 at 6:27 AM Pacific, before the first run at 6:45 AM. That commit is on the
branch `third/P9-tried-rulings`. The copy here is unchanged, so its date on `main` is
later than the prediction.

**No ruling was tried.** The control, the server that had to work before any other was
run, did not start.

## How it was run

Each server's version was fixed. Its dependencies were whatever a fresh install resolved
that day. Installing happened in a throwaway virtual machine made for the run. The script
then asked for a container with no network, no shared folders and a read-only root file
system with a writable `/tmp`, and asked the server both the old way and the 2026-07-28
way. Each run tried the control twice. Those are the settings the script requests; no
record published here shows they were in effect.

The scripts that did this are not part of this project. They are on the unmerged branch
`third/P9-tried-rulings` (pull request 211, closed without merging). The third run used
them as of commit `77e13af`. Later commits on that branch have not run against a real box.

## What happened, 2027-01-01

| Server and version | Predicted | What happened |
|---|---|---|
| Control: `mcp-server-time` 2026.7.10 | `same` | did not start: exited before answering, old way and new |
| `server-everything` 2026.7.4 | `loses_tools` | not tried |
| `server-filesystem` 2026.7.10 | `answers_differ` | not tried |
| `basic-memory` 0.22.1 | `refuses_new_way` | not tried |

There were three runs, at 6:45, 6:47 and 8:10 AM Pacific, all on Python 3.11 with `mcp`
2.4.1. The first two kept no error output (a fault in the script, since repaired). The
third did: all four starts ended with the same line.

```text
ImportError: cannot import name 'McpError' from 'mcp.shared.exceptions'
```

## Why it exits

`mcp-server-time` 2026.7.10 imports `McpError` from `mcp.shared.exceptions`, and `mcp`
2.4.1 has no such name. Its requirement is `mcp>=1.23.0` with no upper limit, so a fresh
install takes 2.x and stops at that import. You can see this without the scripts: install
`mcp-server-time==2026.7.10` with `mcp==2.4.1` in a throwaway environment and start it.

Read in the code but not reached by any run: the server also registers its tools with
`@server.list_tools()`, which 2.x does not have.

So the prediction "`same`, provided the install brings `mcp` 2.x" had it backwards: with
2.x this server does not start. It was not run on 1.x. There it is expected to refuse the
new way, as the homemade server did on 1.29.0 (PREDICTIONS.md), which would not pass a
control either. A different control is a new decision, and the three rulings stay untried
until one is made.
