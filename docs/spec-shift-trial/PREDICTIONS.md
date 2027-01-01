# Predictions, written before any of these servers was run

Written 2027-01-01 from the study's reading of each package. None of the four packages
had been installed or started for this trial when this file was committed. A prediction
that turns out wrong stays here as written; the result goes beside it.

Each server is asked twice by `scripts/spec_shift_try.py`: the old way (hello, then
`tools/list`) and the 2026-07-28 way (no hello, version and capabilities on every
request). Parts are whatever a fresh install resolves on the day of the run. Each run
saves the full list of installed parts.

| Server and version | Old way | New way | Word the script should give |
|---|---|---|---|
| Control: `mcp-server-time` 2026.7.10 (PyPI) | 2 tools, `get_current_time` works | the same 2 tools, the call works, provided the install brings `mcp` 2.x | `same` |
| `@modelcontextprotocol/server-everything` 2026.7.4 | 19 tools, `echo` works | 12 tools: the seven registered after the hello are missing | `loses_tools` |
| `@modelcontextprotocol/server-filesystem` 2026.7.10 | all tools; `list_allowed_directories` names the client's root (`/tmp`) | the same tool names; `list_allowed_directories` names only the start argument (`/scan`) | `answers_differ` |
| `basic-memory` 0.22.1 (PyPI) | lists its tools, `list_memory_projects` works | `tools/list` is refused with JSON-RPC error -32602, because the install stays on `mcp` 1.x | `refuses_new_way` |

The seven tools expected to be missing: `get-roots-list`, `trigger-elicitation-request`,
`trigger-url-elicitation`, `trigger-sampling-request`, `simulate-research-query`,
`trigger-sampling-request-async`, `trigger-elicitation-request-async`.

Where I am least sure: the filesystem server. The study itself rated it medium
confidence. And a newer 1.x of the JavaScript SDK than the study read could treat a
request with no hello differently.

## What was checked beforehand

The client was run against a homemade two-tool server built on the official Python SDK.
On `mcp` 1.29.0 it was answered the old way and refused the new way (-32602). On `mcp`
2.4.1 it was answered both ways with the same tools and answers.
