# Side-by-side scanner harness and cause table

This compares two scanner versions on the same saved tool list. It starts no
server. Each scanner version runs in its own throwaway `uv` environment that
holds only that version of mcp-audits. Run everything from a source checkout of
this repository.

## Run it on the made-up lists

```bash
uv run python -m mcp_trust.regrade.runner tests/fixtures/regrade/raw-*.json \
  --old mcp-audits==2.7.0 --new mcp-audits==3.0.0 --out /tmp/regrade/new
uv run python -m mcp_trust.regrade.cause_cli --old-receipts /tmp/regrade/new --old-label old \
  --new-receipts /tmp/regrade/new --new-label new --out /tmp/regrade/table.md
```

The first command grades each list with 2.7.0 (label `old`) and 3.0.0 (label
`new`). The second builds the table with the 2.7.0 runs as the earlier side.
Every row for 3.0.0 reads "not comparable" and the table says so: **with scanner
3.x as the new scanner, every row reads "not comparable" until the scale is
settled, so the table cannot explain changes to 3.x yet.** The 3.x numbers stay
in the receipts.

For real lists (the files in `lists/`), leave out `--old-receipts` so the
earlier side is the frozen July baseline (the command checks that file against
its pinned hash). The commands use their own folders, so they work after the
block above:

```bash
uv run python -m mcp_trust.regrade.runner lists/*.json \
  --old mcp-audits==2.7.0 --new mcp-audits==3.0.0 --out /tmp/regrade/real-new
uv run python -m mcp_trust.regrade.runner lists/*.json \
  --old mcp-audits==2.4.0 --new mcp-audits==2.7.0 --out /tmp/regrade/real-bridge
uv run python -m mcp_trust.regrade.cause_cli \
  --new-receipts /tmp/regrade/real-new --new-label new \
  --bridge-receipts /tmp/regrade/real-bridge --bridge-label old \
  --out /tmp/regrade/real-table.md
```

The first grades the real lists with the new scanner (label `new`; the 2.7.0
run is label `old`). The second is the bridge: the scanner that made the July
grades (2.4.0, label `old`) on the same lists; its `new` run is not used. The
third builds the table. The command stops on a missing folder or a broken
receipt, and names every receipt that matches no earlier entry (and so was not
used) instead of writing a table. When the runner fails on a list it writes no
receipt but leaves a `.failed` note with the reason, so the table can say "its
scan failed (reason)" for that entry and "no receipt and no failure note" for an entry
with neither a receipt nor a note.

Every command refuses to overwrite its output, so give it an empty folder. The
runner goes on after a bad list and exits nonzero if any list failed; a list
that could be graded but has a scanner without a result writes no receipt, so a
retry is possible. Each run downloads the scanner wheels once (about 40 MB each)
and takes about a second per list.

## What a receipt holds

A receipt (`McpTrustSideBySideReceiptV2`) holds the hash of the canonical tool
list and, per scanner, a graded run or `status: "not tested"` with a reason.
The canonical list keeps only the fields the scanner reads and sorts the tools
by name, so a reordered list, or one with added icons or metadata, has the same
hash. One private copy is written for all scanners and each scanner reports the
hash of what it read; a different hash means "not tested". A run also records
`calibrated` (false for scanner 3.x or later), the Python and dependency
versions, and the hash of a local wheel if one was used.

A list is never graded when the server did not connect, when the list is not
marked `"complete": true` or has fields the harness does not read, or when it
holds no tools. A scanner that fails, times out, prints malformed numbers,
reports another version or did not read every tool to its end also gives "not
tested". Scanner 2.x cannot say what it did not read, so its runs carry no such
check. Scanner 3.x also gets the names in the schemas that it does not read
itself, like in a scan by the engine, so both give the same score. There is no code path from any
of these to a letter. Recorded lists are accepted only for the 18 published
entries that the refresh policy allows to be rescanned, and made-up lists may
not use the name of a real entry.

## What the table shows

Old letter, new letter, old and new danger score and one sentence of cause
measured from the inputs. The table is marked not for publication. A changed
letter or score with no measured cause is an error. A receipt must belong to the
row's server, and its letter and score are worked out again from its numbers; a
mismatch is an error. An entry with no fresh graded result shows "not tested"
and its reason; the earlier letter is never shown as the new one. A result from
scanner 3.x or later shows "not comparable" instead of a letter, because the
public rubric is not calibrated for it; its numbers stay in the receipt.

Made-up lists, 2.7.0 against 3.0.0 and a local 4.0.0 wheel (numbers from the
receipts):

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

3.0.0 and the local 4.0.0 wheel agree on every list. Scanner 3.x does not score
on the 2.x scale, so 2.x and 3.x letters are not comparable.

## The real scan, with the container app

1. Capture the raw tool lists of the 18 rescannable published entries, one image
   at a time:

   ```bash
   uv run python -m mcp_trust.regrade.capture --image mcp-trust-batch3:20260703 \
     --docker-host unix:///path/to/docker.sock --out lists --notes /tmp/regrade/real-new
   ```

   - Before the first server of an image, that image (by its id) reached an
     outside address with a network and not without one. Servers start from the
     same id, and the scan engine checks each running container.
   - A list is written only if two containers gave every page, with the same
     canonical hash, and the server reported no change up to a second after that
     check. A change that a server does not report is not seen.
   - Otherwise a `.failed` note says why, in the `--notes` folder (the one of the
     new receipts), unless a note from elsewhere is there.
   - If the closed network or the removal of a container is not proven, it stops
     with exit code 2 and says so. `kill -9` can leave a container.
   - No proxy setting of the Docker client reaches a container.

2. Run the three commands above on those files, with the 2.4.0 bridge in its
   own folder.
3. The five archived entries get a "not tested" row with the policy reason.

Needs: the five pinned images from `docker/refresh` (a few GB each, about 20 to
40 minutes to build with network, offline afterwards) and about 2 minutes per
server to start and list tools, so about 40 minutes for 18 servers, plus about 20
GB of free disk beyond the 40 GB floor. These figures are estimates, not
measurements.
