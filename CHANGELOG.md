# Changelog

What changes for people who use `mcp-trust`, newest version first. Work on this project's own
catalog and website is left out unless you can notice it.

## [0.2.0] - 2027-01-01

**0.1.0 and 0.1.1 printed made-up grades.** Without the `mcpaudit` engine, `mcp-trust scan` never
looked at the server. It worked out a letter from the text of the server's package address and printed
it. `check` and the pages, badges and API of `mcp-trust serve` repeated it. At most they named the
engine, `stub`. Example: for the filesystem reference server `scan` printed **A**. The real scan packed
in the same version says **D**. Do not rely on a grade from these versions unless you had chosen the
`mcpaudit` engine. The grades from `mcp-trust mcp-serve` came from real scans and are not affected.

This version can break installs and scripts, so it is 0.2.0 and not 0.1.2. To stay where you are, pin
`mcp-trust==0.1.1`.

### What you notice when you run it

- **`scan` without a real engine prints no grade and ends with exit 2.** It stores nothing and says
  how to get the real engine. It used to print a made-up grade and end with 0.
- **On the command line, made-up results come only when you ask for them**, with `--made-up` or
  `scan --engine stub`. Setting `MCP_TRUST_ENGINE=stub` is no longer enough. Such results read **made up, for trying out only** in
  command output, receipts, API answers, badges and catalog pages.
- **`check` shows no made-up grade that is already in your database** (exit 2) until you run a real scan
  or add `--made-up`. A database from 0.1.1 opens as it is and gets one new column.
- **With the package from PyPI alone, none of the 31 built-in servers can be scanned any more.** 0.1.1
  started the scanned server directly on your computer. 0.2.0 refuses that unless the server is marked
  as trusted, and no built-in one is. `MCP_TRUST_SANDBOX=docker` is not enough either: the scan then
  needs an image with the server and `/opt/venv/bin/python` in it, runs without network, and no such
  image is published. What works is a real scan of a server you trust and add yourself. By the code, a
  Docker image of your own should work too, but that has not been tried with a real image.
  [Real scans](README.md#real-scans) in the README describes both.
- **A failed real scan gives its reason in one line when it is a known one**, such as a missing engine, no
  Docker or a server that closed the connection. Otherwise it says only `Error: scan failed.`, because
  the details can hold text from the server.
- **The real engine is mcp-audits 3, and its grades can't be compared with earlier ones.** It scores the
  same tools on another scale. The website and the API withhold the grade of such a scan until the scale
  is set again. **`scan`, `check` and `history` still print the letter, without that warning.**
- **Unfinished real scans are refused.** 0.1.1 refused only a scan that had failed or timed out.
- **The API answers with more fields, and can withhold a grade**, for example when the scan's date lies in
  the future. Grades older than 90 days are marked as stale there and on badges.
- **A public read-only service** (`MCP_TRUST_PUBLIC_READONLY=1`) does not start without
  `MCP_TRUST_MASKED_GRADES`, the path of a JSON list of servers whose grade is withheld. The list may
  be empty: `[]`.

### What you notice when you install it

- **Python 3.11 no longer works.** You need Python 3.12 or newer. On 3.11, pip never picks
  this version: it takes an older one or finds none.
- **The MCP Python SDK moves from 1 to 2** (`mcp>=2.2.0,<3`). mcp-trust can't share an environment with a
  program that needs `mcp` 1. Give each its own, for example with `uvx`.
- **`cryptography` is now a direct requirement, limited to version 50** (`>=50.0.0,<51`). It came along
  with `mcp` before, and newer versions were allowed.
- **Higher minimum versions:** pydantic 2.13.4, fastapi 0.136.3, uvicorn 0.49.0 and typer 0.26.7. `rich` (15
  or newer) is now a direct requirement.
- **`mcp-trust[engine]` needs mcp-audits 3** (`>=3,<4`) instead of 2. mcp-audits 4 is not supported yet.

### What is better in `mcp-serve`

- Every grade comes with the date and age of its scan, and a grade older than 90 days is marked `stale`.
  **That is true of all 23 built-in grades today.** They were made on July 4, 2026 with mcp-audits
  2.4.0. Read them as history.
- It names its own version. 0.1.1 gave the version of the `mcp` package.
- Four built-in records are gone because their grades are withheld: the archived GitHub, GitLab and
  Slack servers, and Power BI modeling. Two are new: basic-memory and UI5 web components. No other
  built-in grade changed.

### New commands

- `history` prints the stored scans of a server, made-up ones only with `--made-up`.
- `drift` compares a server's two newest real scans and says what moved. It never sets a made-up scan
  beside a real one, and refuses two scans from different engines or on different scales, so it compares
  no scan made with mcp-audits 3 yet. It always says why.
- `import-card` and `import-cards` (experimental) bring in verdicts of Trust Before Connect. No MCPAudit
  release can write such a verdict yet; `import-cards` loads the 19 packed with mcp-trust. Their letter
  covers only what was seen while the server ran, not what its tools can do: a browser server with 72
  tools gets an A. The command line does not say so.
- `census`, `portability`, `auth-posture`, `verify-snapshot` and `verify-root-update`.
  `mcp-trust COMMAND --help` explains each.

### Known limits

- The pages of `mcp-trust serve` also show this project's own notes, for example that its automated
  refresh was paused on July 11, 2026. They say nothing about your copy.
- The scan route of `mcp-trust serve` still uses the stand-in engine when you set none. It needs your
  token or your opt-in as before, and its results carry the "made up" label.
- This project's own refresh runs are not covered by the "made up" label yet. Their result files can
  hold a made-up grade or comparison under the engine name `stub`.
- A made-up scan that is newer than a real one still takes its place: `check` refuses, and the API and
  the pages show it with its label.

## [0.1.1] - 2026-07-03

See the [release page](https://github.com/saagpatel/mcp-trust/releases/tag/v0.1.1). Prints made-up grades,
see 0.2.0.

## [0.1.0] - 2026-06-28

First version. Prints made-up grades, see 0.2.0.

[0.2.0]: https://github.com/saagpatel/mcp-trust/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/saagpatel/mcp-trust/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/saagpatel/mcp-trust/releases/tag/v0.1.0
