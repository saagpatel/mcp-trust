# Side-by-side scanner harness and cause table

This compares two scanner versions on the same saved tool list. It starts no
server. Each scanner version runs in its own throwaway `uv` environment that
holds only that version of mcp-audits.

## Run it

```bash
cd mcp-trust    # a source checkout
uv run python -m mcp_trust.regrade.harness tests/fixtures/regrade/raw-*.json \
  --old mcp-audits==2.7.0 --new mcp-audits==3.0.0 --out /tmp/receipts
```

Each run downloads the two scanner wheels once (about 40 MB of cache each) and
takes about one second per list. To grade with a local wheel, pass its path in
place of the requirement (the version is then not checked against a pin).

A receipt (`McpTrustSideBySideReceiptV1`) holds the list hash and, per scanner,
either a graded run or `status: "not tested"` with a reason. A list is never
graded when the server did not connect, or when it listed no tools. A scanner
that fails, times out, prints malformed numbers or reports another version also
gives "not tested". There is no code path from any of these to a letter.

The cause table is built by `mcp_trust.regrade.cause.build_table`. It shows old
letter, new letter, old and new danger score and one sentence of cause measured
from the inputs. A changed letter or score with no measured cause raises an
error. An entry with no fresh graded result shows "not tested" and its reason.
The earlier letter is never shown as the new one.

## What the made-up servers show (2.7.0 against 3.0.0 and a local 4.0.0 wheel)

| Server | 2.7.0 | 3.0.0 | 4.0.0 (local wheel) |
|---|---|---|---|
| clock, no labels | B 2.10 | A 0.00 | A 0.00 |
| SQL tools | F 7.86 | D 6.12 | D 6.12 |
| shell command tool | F 8.10 | D 6.00 | D 6.00 |
| delete tool marked read-only | B 2.70 | D 2.70 (critical cap) | D 2.70 |
| fetch tool, labelled | B 2.70 | A 1.50 | A 1.50 |
| file reader, labelled | A 1.20 | A 1.08 | A 1.08 |
| server that never ran | not tested | not tested | not tested |
| server with no tools | not tested | not tested | not tested |

3.0.0 and the local 4.0.0 wheel agree on every list. 3.x does not score on the
2.x scale, so 2.x and 3.x letters are not comparable. See the decision notes.

## The real scan, later (needs the container app, not run tonight)

1. Capture a raw tool list for each of the 18 rescannable published entries.
   The capture must run the server inside the sandbox image with
   `MCP_TRUST_SANDBOX=docker`, `MCP_TRUST_SANDBOX_NETWORK=none`,
   `MCP_TRUST_SCAN_CREDENTIALS=dummy` where an entry needs keys, and write
   `McpTrustRawToolListV1` files (name, description, input schema, annotations,
   `scan_status`). No capture script exists yet; writing it is the first step.
2. Run the harness on those files with `--old mcp-audits==2.7.0 --new
   mcp-audits==3.0.0` for the comparison, then build the table with the July
   baseline as the earlier side and the 2.4.0 run on the new lists as the bridge (the July scanner version).
3. The five archived entries get a "not tested" row with the policy reason.

Needs: the five pinned images from `docker/refresh` (a few GB each, about 20 to
40 minutes to build with network, offline afterwards) and about 2 minutes per
server to start and list tools, so about 40 minutes for 18 servers. Free disk of
at least 20 GB beyond the 40 GB floor. These figures are estimates, not
measurements.
