# Deploy: static catalog → Vercel

Low-ops launch path: render the catalog to static HTML/JSON **locally**, then
deploy the rendered output to Vercel. This is the alternative to the always-on
VM service documented in `DEPLOY-VM.md`.

## Why build locally (not on Vercel)

The site is generated from `registry.db`, which holds scan data and is **never
committed** (`.gitignore`). So Vercel cannot build from a fresh `git clone`.
Instead, the build runs where the data lives (your machine or a scheduled job),
and only the **public-safe rendered output** (`site/`) is uploaded. The raw scan
database and receipts stay local. Freshness comes from re-running the build on a
schedule (see `Scheduled freshness`), not from Vercel's Git integration.

## Prerequisites

- The Vercel CLI is installed and you are logged in (`vercel login`).
- A Vercel project exists (or accept the prompts on first `vercel` run).
- A final public URL for `--base-url` (currently
  `https://mcp-trust.vercel.app`) so badge embeds resolve against the live host.

## 1. Build a local review artifact

`DOMAIN` must be the final public URL so README badge-embed snippets point at the
live host. The build is read-only against `registry.db`; it never scans.

```bash
DOMAIN="https://mcp-trust.vercel.app"
uv run --frozen python scripts/build_site_candidate.py \
  --candidate ./dist/refresh-candidates/<candidate> \
  --out ./dist/site-candidates/<name> \
  --base-url "$DOMAIN"
uv run --frozen python scripts/build_site_candidate.py \
  --verify ./dist/site-candidates/<name>
```

The current sanitized review produces a deterministic local artifact with both
publication and deployment authority set to false. Do not copy it into `site/`
or deploy it. A raw `scripts/build_site.py --db` or `--candidate` build remains a
development preview and cannot satisfy deployment authorization V3. The
candidate builder itself requires a clean committed worktree and binds that
implementation revision and complete Git-tree digest.

Only after a separate approved promotion gate may the deploy config be added to
an approved, rollback-bound artifact so headers/CSP/clean-URLs apply:

```bash
cp deploy/vercel.json site/vercel.json
```

## 2. Preview deploy (no production traffic)

```bash
vercel deploy site                 # prints a preview URL
```

Capture the preview origin without a trailing slash, then emit the bounded
shared route receipt:

```bash
python3 scripts/web_release_readback.py \
  --manifest deploy/web-release-readback.json \
  --target-url "https://preview.example.vercel.app" \
  --pretty
```

For a receipt-bound site candidate, also extract its exact all-route manifest
and require the candidate bytes to match the preview. The sentinel manifest is
additive and does not substitute for this byte binding:

```bash
uv run --frozen python scripts/build_site_candidate.py \
  --readback-manifest ./dist/site-candidates/<name> \
  > ./dist/site-candidates/<name>-exact-readback.json
python3 scripts/web_release_readback.py \
  --manifest ./dist/site-candidates/<name>-exact-readback.json \
  --target-url "https://preview.example.vercel.app" \
  --pretty
```

The receipt covers the static catalog, reference detail page, and reference
badge. The verifier performs only credential-free GET readback and has no
deployment or alias authority.

Confirm, on the real grades:

- Catalog (`/`) lists all seeded servers with A–F grades and **no `DEMO DATA` banner**
  (real scans → no demo label).
- A detail page (`/ui/servers/mcp-reference-filesystem`) renders the grade,
  transparency, findings, and the badge-embed snippet.
- `/servers/mcp-reference-time/badge.json` returns a shields.io endpoint payload
  (`"message": "A"`, no `(demo)` suffix).
- An unknown path (e.g. `/nope`) serves the 404 page.

Do not run `deploy/smoke-readonly.sh` against this static origin: static Vercel
has no `/healthz`, server-list API, server-detail API, or scan route. That script
remains the FastAPI/VM smoke and now invokes the same shared receipt before its
existing health, API, badge, portable `report_ref`, and denied scan-POST checks.

## 3. Production deploy (operator action — public)

Production deployment is available only through
`scripts/deploy_production.sh`. Direct production CLI calls and
`MCP_TRUST_AUTO_DEPLOY` are unsupported.

The operator must create a mode-`0600`, non-symlinked, short-lived JSON approval
using schema `McpTrustProductionDeployAuthorizationV4`. V4 binds the exact
`McpTrustPublicationPackageV1`, `McpTrustPublicationApprovalV1`, provider
prepublication receipt, operator statement digest, retained rollback artifact,
repository/commit/output, and the Vercel, Node, Python, and publication-verifier
invocation/resolved paths and SHA-256 digests. Its validity is at most 15
minutes. V3 and legacy candidate authority booleans are rejected.

The deployment output must be byte-identical to the packaged site candidate;
the package, content approval, provider/rollback lineage, output, provider
links, retained rollback bytes, and tool bytes are validated before interactive
confirmation and again immediately before the provider call. Direct `--db` and
`--candidate` builds remain development/review primitives, not deployment
inputs.
The manual entrypoint separately requires those exact values and requires the
operator to type `DEPLOY_MCP_TRUST_PRODUCTION` at a live interactive TTY after
the approval validates; the confirmation cannot be supplied by argument or
environment.

Before provider credentials are considered, the entrypoint rejects scheduler
context, detached or feature branches, a dirty or untracked worktree, HEAD/SHA
mismatch, a non-`origin/main` upstream, any ahead/behind state, a commit absent
from that upstream, a substituted target, a copied/mismatched/stale approval,
and an unapproved deployment executable. `VERCEL_TOKEN` is required only after
all local gates pass.

These controls provide strong same-user accident resistance and auditable
manual intent. They are not represented as adversarial isolation from another
process already running as the same macOS user; such a process can scrub
environment markers and allocate a pseudo-terminal.

Then point your domain at the Vercel project (Vercel dashboard → Domains) and
re-run the shared static receipt against the production origin:

```bash
python3 scripts/web_release_readback.py \
  --manifest deploy/web-release-readback.json \
  --target-url "https://mcp-trust.vercel.app" \
  --pretty
```

Repeat the exact candidate-bound readback against production and retain its
receipt beside the deployment receipt. A sentinel-only pass does not prove that
the approved candidate bytes reached production.

Verify a post-deployment `McpTrustProductionPublicationReceiptV1` against all
four bound inputs:

```bash
uv run --frozen python scripts/build_publication_package.py \
  --verify-production-receipt ./dist/production-publication-receipt.json \
  --candidate ./dist/publication-packages/<name> \
  --approval ./dist/publication-approval.json \
  --deployment-authorization ./dist/deployment-authorization-v4.json \
  --readback-receipt ./dist/production-all-route-readback.json
```

A provider exit code, sentinel count, route equality without provider/source
identity, or missing provider artifact digest cannot produce `FRESH`.

The Vercel authorization proves bounded operator intent for one exact rendered
site tree. It is not a catalog-publisher signature and must not be used as an
offline snapshot trust root. Content-authenticated offline snapshots use the
separate consumer-pinned root, detached statement, and checkpoint contract in
`docs/OFFLINE-SNAPSHOT-TRUST-V1.md`. No production root or signer is activated
by this deploy lane.

## 4. Scheduled freshness

`scripts/refresh_and_publish.sh` is now a compatibility wrapper that creates an
immutable refresh candidate only. It scans an isolated SQLite copy in the
network-off Docker sandbox for local-process sources. Remote sources use their
live network transport without a local process sandbox and may make outbound
connections; their receipts and public records label that mode explicitly. The
wrapper fails closed on unavailable required images, missing receipts/evidence,
or partial scans. It does not mutate `registry.db`, rebuild the canonical site,
publish, or deploy. The installer writes a weekly definition and leaves it
unloaded and persistently disabled:

```bash
/bin/bash deploy/launchd/install.sh       # Monday 09:00 definition; remains disabled
bash deploy/launchd/uninstall.sh          # remove the job
```

Do not enable or start the job as an installation test. A future enablement
requires a separate operator decision plus Docker/image, template parity,
focused-test, and ownership evidence. Re-scanning a verified version-pinned
image is deterministic. Checking upstream drift requires separately versioned
inputs, preparation and qualification. Never rebuild the current tree under
a historical image tag.

Manual candidate publication is a separate local staging action:

```bash
uv run --frozen python scripts/refresh_candidate.py verify <candidate>
uv run --frozen python scripts/refresh_candidate.py approve <candidate> \
  --approval <approval.json> --actor <operator> --reason <reason> \
  --target <local-staging-dir> --confirm-manifest-sha256 <verified-digest>
uv run --frozen python scripts/refresh_candidate.py publish <candidate> \
  --approval <approval.json> --destination <local-staging-dir>
```

The approval is short-lived and bound to the exact manifest and local target.
This staging step grants no Vercel or public-deployment authority.

## Safety notes

- `registry.db` and `receipts/` are **never** uploaded — only `site/`.
- launchd and the refresh script never hold production deployment authority.
- The static site is read-only; there is no scan-trigger endpoint to protect
  (unlike the VM service). Local-process re-scans happen behind the sandbox;
  remote-source re-scans use live network transport and are labeled accordingly.
- Grades are honest by construction: stub/demo data carries a loud banner and
  `(demo)`-suffixed badges; only real `mcpaudit` scans render bare grades.
- A successful deploy does not authenticate a copied offline snapshot. Offline
  consumers must independently pin and verify the snapshot trust inputs; an
  `UNKNOWN` verification result grants no grade-serving authority.
