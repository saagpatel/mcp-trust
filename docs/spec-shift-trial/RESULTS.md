# Results, beside the predictions

[PREDICTIONS.md](PREDICTIONS.md) is left as written.

## 2027-01-01, first two runs (today's parts, then July 18 parts)

| Server and version | Predicted | What happened |
|---|---|---|
| Control: `mcp-server-time` 2026.7.10 | `same` | **`could_not_run`**: exited before answering, old way and new, on both tries of both runs |
| `server-everything` 2026.7.4 | `loses_tools` | not tried: the control did not pass |
| `server-filesystem` 2026.7.10 | `answers_differ` | not tried: the control did not pass |
| `basic-memory` 0.22.1 | `refuses_new_way` | not tried: the control did not pass |

The control installed `mcp` 2.4.1, in both runs, since the control always takes today's
parts. These two runs did not keep the server's error output (a fault in the client,
since repaired), so they do not say why it exited.

## Why it exits, from reading the code (not yet seen in a run)

`mcp-server-time` 2026.7.10 imports `McpError` from `mcp.shared.exceptions` and registers
its tools with `@server.list_tools()`. Neither exists in `mcp` 2.0.0 or 2.4.1. Its
dependency is `mcp>=1.23.0`, unbounded, so a fresh install takes 2.x and stops at import.

So the prediction "`same`, provided the install brings `mcp` 2.x" had it backwards: with
2.x this server does not start, and with 1.x it refuses the new way. It cannot pass as a
control with any set of parts. A different control is a new decision; the three rulings
stay untried until one is made. Until then the runner stops at its control, by design.
