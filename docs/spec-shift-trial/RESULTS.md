# Results, beside the predictions

[PREDICTIONS.md](PREDICTIONS.md) is left as written.

## 2027-01-01, first two runs (today's parts, then July 18 parts)

| Server and version | Predicted | What happened |
|---|---|---|
| Control: `mcp-server-time` 2026.7.10 | `same` | **`could_not_run`**: exited before answering, old way and new, on both tries of both runs |
| `server-everything` 2026.7.4 | `loses_tools` | not tried: the control did not pass |
| `server-filesystem` 2026.7.10 | `answers_differ` | not tried: the control did not pass |
| `basic-memory` 0.22.1 | `refuses_new_way` | not tried: the control did not pass |

The control installed `mcp` 2.4.1 in both runs, since the control always takes today's
parts. Those two runs did not keep the server's error output (a fault in the client,
since repaired), so they could not say why it exited.

## 2027-01-01, third run (the repaired runner)

Run at 8:10 AM Pacific with Python 3.11 and `mcp` 2.4.1. The control again ended
`could_not_run`: on both tries, both the old way and the new exited with status 1 before
answering. All four starts ended with the same line:

```text
ImportError: cannot import name 'McpError' from 'mcp.shared.exceptions'
```

The box was deleted afterwards. The three other servers were not tried.

## Why it exits

The line above is what reading the code had predicted. `mcp-server-time` 2026.7.10
imports `McpError` from `mcp.shared.exceptions`, which `mcp` 2.4.1 does not have. It also
registers its tools with `@server.list_tools()`, which 2.x does not have either (read in
the code; the run stops at the import, before reaching it). Its dependency is
`mcp>=1.23.0`, unbounded, so a fresh install takes 2.x and stops at import.

So the prediction "`same`, provided the install brings `mcp` 2.x" had it backwards: with
2.x this server does not start. It was not run on 1.x. There it is expected to refuse the
new way, as the homemade server did on 1.29.0 (PREDICTIONS.md), which would not pass a
control either. A different control is a new decision; the three rulings stay untried
until one is made. Until then the runner stops at its control, by design.
