# MCP Trust Registry — MVP Spec

**Working title.** Check name collisions before any public launch.

## One-liner
A neutral, public trust registry for MCP servers. Before a developer runs
`<agent> mcp add some-random-server`, they can check its danger grade — like
OSV.dev / Socket.dev / haveibeenpwned, but for the MCP servers your AI agents
connect to.

## Why this and not "a scanner"
Scanners are commoditizing fast (Snyk-acquired Invariant `mcp-scan`, Cisco MCP
Scanner, GitHub secret-scanning MCP, Proximity). The unsaturated, defensible
layer is the **neutral public data network**: a comprehensive catalog of
community MCP servers with point-in-time danger-grade evidence, queryable for
free at install time. Refresh is an operator-reviewed, non-publishing candidate
workflow; no automatic rescan or publication cadence is promised. The scanning
is an input (we wrap the public `mcp-audits` engine); the catalog, normalization,
evidence binding, and install-time check are the product.

## The one loop that must work (MVP definition of done)
```
register a public MCP server  →  scan it via the engine  →  derive a danger grade
        →  persist a ScanRecord  →  serve grade + findings at a stable URL/API
```
Everything else (web UI polish, badges, monitoring, auth) is downstream of this
loop working end-to-end.

## Architecture boundaries (owned by lead; do not cross)
- **`core/`** — domain models (`models.py`) + trust grading (`grading.py`).
  Registry IP. Engine-agnostic. *Frozen contract* — implementers import, never edit.
- **`engine/base.py`** — `ScanEngine` Protocol + `EngineResult`. *Frozen contract.*
- The registry NEVER implements detection. It maps an `EngineResult` →
  `ScanRecord` and persists/serves it.

## Modules to implement
| Module | Owns | Depends on (read-only) |
|---|---|---|
| `engine/stub.py` | `StubEngine` — deterministic `EngineResult` from a source spec; lets the whole system run without `mcp-audits`. | `engine/base.py`, `core/models.py` |
| `engine/mcpaudit.py` | `MCPAuditEngine` — adapter wrapping public `mcp-audits`; maps its `ServerAudit`/`RiskScore` → `EngineResult`. Import of `mcp_audit` is lazy/optional; raise `ScanError` if unavailable. | `engine/base.py`, `core/models.py` |
| `store/db.py` | SQLite schema + connection factory (servers, scans tables). | `core/models.py` |
| `store/repository.py` | `ServerRepository` (add/get/list) + `ScanRepository` (record latest scan, get latest by slug). | `store/db.py`, `core/models.py` |
| `api/app.py` | FastAPI app + routes (below). Dependency-injects repositories + an engine. | `store/`, `core/`, `engine/` |
| `cli/main.py` | Typer app: `scan`, `check`, `serve`, `seed`. | all of the above |
| `catalog/trust_card.py` | Experimental import of an MCPAudit Trust Before Connect verdict card (`mcp-audit.trust-card/1`): maps the card to a `Server` and an `EngineResult` (engine `mcp-audit-trust`, mismatches as findings, dimensions from observed behaviour only, per the calibrated rubric in `docs/trust-card-import.md`). Never grades; refuses incomplete cards; reads the card as plain JSON with no `mcp_audit` import. Imported verdicts stay demo-classified until the engine is vetted in `core/provenance.py`. | `core/models.py`, `engine/base.py` |
| `catalog/seed.py` + `seed_servers.json` | Seed list of ~8–12 well-known *public* MCP servers (name, source spec, homepage). No private servers. | `core/models.py` |
| `auth_posture.py` | Advisory, credential-free discovery of public protected-resource and authorization-server metadata for one exact Registry-manifest remote. No scan or grade authority. | saved Registry candidate manifest; RFC 9728, RFC 8414, OIDC discovery |
| `portability/` | Local-only neutral MCP connection intent, pure Codex/Claude/VS Code adapters, semantic loss/widening reports, synthetic fixtures, and CLI. No real host-config discovery or mutation, server launch, network, secret values, trust verdict, or adoption claim. | official host configuration docs and current MCP/Registry metadata versions pinned as of 2026-08-11 |
| `site/publication.py` | Strict provider-free verification of `McpTrustPublicationApprovalV1` and deterministic copy-only `McpTrustPublicationPackageV1` construction. No network, credentials, provider invocation, deployment, rollback execution, or scheduler capability. | accepted V2 site candidate, exact local approval artifact |

## Grading — calibration & roadmap
The public A–F danger grade is derived only via `core.grading.grade(risk)`. It does NOT
use the engine's raw `composite` (a capability-breadth SUM that mis-orders —
proven by a 2026-06-13 corpus scan where an unannotated no-op server out-scored
real filesystem/SQL servers). Instead it uses `core.grading.danger_score()`: a
danger-weighted aggregate (shell-execution dominant; destructive/exfiltration
down-weighted as spec-default noise) banded A–F, plus a critical-finding cap.

**Known limitation.** A fully *unannotated* server is
indistinguishable from a capable one on every dimension, so it is still
over-graded. The implemented **transparency** axis (annotation coverage,
available from the engine's `annotation_coverage`) is surfaced as a separate
caveat, not folded into the danger grade. A poor grade on an unannotated server
means "cannot verify safe," not "known dangerous." Public copy must keep that
distinction visible.

### Freshness and public projection contract

Freshness is evaluated by the provider-free `core.governance` authority using
one explicit UTC evaluation time and a 90-day horizon. Its states are `FRESH`,
`STALE`, `UNKNOWN`, and `NOT_APPLICABLE`. Exactly 90 days is fresh; a later
instant is stale. Missing, malformed, or future scan times are `UNKNOWN` and
must not expose grade, danger, findings, history letters, or other verdict
fields. A server with no scan is `NOT_APPLICABLE`.

Operator masking is independent of scan existence and is applied before any
public projection. A masked entry may expose only the accepted neutral review
metadata; its grade-bearing fields are withheld and it is excluded from
grade-bearing aggregates. The compatibility field `stale` is nullable:
`false` for `FRESH`, `true` for `STALE`, and `null` otherwise.

Static output is `STATIC_HISTORICAL_ONLY`: it binds a point-in-time scan date
and immutable `stale_after`/valid-through boundary, but static bytes never
promise a request-time freshness transition. Request-time API and MCP surfaces
re-evaluate freshness. Danger, transparency, and evidence quality are separate
axes, and no grade is an endorsement, certification, or safety guarantee.

Publication content approval is a separate local state transition. It requires
an accepted V2 site candidate, matching repeatability/review/triage/source
lineage, fresh provider and rollback evidence, and a digest of the exact
operator statement. The resulting approval and copy-only package keep public
mutation, deployment, rollback execution, scheduler activation, and outreach
authority false. Legacy candidate booleans cannot substitute for this receipt.

Static production deployment admission uses
`McpTrustProductionDeployAuthorizationV4`. It requires the exact local package,
content approval, provider revalidation, operator statement, retained rollback
artifact, source revision/tree binding, output tree, and deployment tool
digests, with a second validation after interactive confirmation. V3 is not
admissible. Provider exit success grants no freshness claim. Only a
receipt-bound exact all-route readback plus matching provider/source identity
and provider artifact digest may produce `FRESH`; missing or inconsistent
evidence remains `UNKNOWN`, and crossing `earliest_stale_after` produces
`STALE`. None of these receipts endorses a server or authorizes scheduling.

## Data model (already defined in `core/models.py` — do not redefine)
- `ServerSource{ kind, reference, command?, args[], env_keys[] }` — `env_keys` are unique uppercase environment-variable NAMES only, never values.
- `Server{ slug, name, description, source, homepage?, added_at }`
- `RiskSummary{ composite, file_access, network_access, shell_execution, destructive, exfiltration, findings_by_severity }` (all 0–10)
- `Finding{ rule_id, title, severity, category, detail }`
- `ScanRecord{ id, server_slug, engine_name, engine_version, grade, risk, findings[], scanned_at, report_ref? }` — scan IDs are portable ASCII identifiers and `server_slug` uses the catalog-safe slug grammar.
- `TrustGrade` ∈ {A,B,C,D,F,unscanned}; derived only via `core.grading.grade(risk)`.

## API surface (MVP)
- `GET  /` → **web** catalog page (HTML): servers + danger grade + transparency.
- `GET  /ui/servers/{slug}` → **web** detail page (HTML): grade, transparency (+ caveat on low), findings, README badge-embed snippet. 404 page on unknown slug.
- `GET  /healthz` → `{"status":"ok"}`
- `GET  /servers` → `[{slug, name, grade, composite, scanned_at, provenance, stale, masked, operator_masked, grade_withheld, freshness_state, freshness_reason, scan_age_days, stale_after}]` (catalog + latest public claim state)
- `GET  /servers/{slug}` → full latest public `ScanRecord` with provenance/staleness + `Server` metadata; 404 if the server is unknown. An unreadable newest scan returns a content-free `UNKNOWN` envelope and never falls back to an older grade.
- `POST /servers/{slug}/scan` → operator scan trigger. Fail-closed by default;
  public deployments set `MCP_TRUST_PUBLIC_READONLY=1`. Local stub API demos may
  opt in with `MCP_TRUST_ALLOW_UNAUTHENTICATED_STUB_SCANS=1`; never set that in
  public.
- `GET  /servers/{slug}/badge.json` → shields.io-compatible `{schemaVersion, label, message, color}` for a README badge.

## CLI surface (MVP)
- `mcp-trust seed` — load the seed catalog into the DB.
- `mcp-trust scan <slug>` — scan a catalog server, print grade + top findings, persist.
- `mcp-trust check <slug>` — print the latest stored grade (no scan).
- `mcp-trust import-card <card.json> [--pin pin.json] [--slug] [--replace]` —
  experimental: register the server a Trust Before Connect card resolved and store
  its verdict as a scan graded by `core.grading`, timestamped with the card's
  observation time. Refuses anything but a complete observation with a graded
  verdict, slugs owned by a different source kind or reference, records beyond the
  repository's admission limits, and (without `--replace`) superseding a real scan.
- `mcp-trust import-cards [DIR]` — experimental: run `import-card` for every
  `<slug>.card.json` (with its `<slug>.pin.json`) in a directory, defaulting to the
  cards bundled in `catalog/trust_cards/`. Each import is independent and atomic.
- `mcp-trust census [--out DIR] [--max-pages N]` — write the MCP Census, a local
  one-page report built only from the registry's public REST API (no server is
  contacted); every figure links to a CSV. Not published. See `docs/mcp-census.md`.
- `mcp-trust serve [--host --port]` — run the API (uvicorn).
- `mcp-trust auth-posture <stable-id> --manifest <path>` — perform bounded
  metadata-only HTTPS discovery for one exact remote Registry candidate. Exit 0
  means policy-review metadata is present, never that authorization or scanning
  is approved.
- `mcp-trust portability validate|render|inspect|round-trip|schema` — operate on
  explicit files or stdout only. Generated configuration is host-format
  compatibility evidence, never runtime connection, trust, or adoption proof.

## Storage
SQLite (matches the substrate's house style). Two tables: `servers` (slug PK,
JSON source) and `scans` (id PK, server_slug FK, JSON risk/findings, grade,
scanned_at). "Latest scan per server" = most recent `scanned_at`, with `id DESC`
as the deterministic tie-break. Stored JSON fields are admitted with a 1 MiB
ceiling; oversized or unreadable newest evidence is `UNKNOWN`, not an older-row
fallback. Unreadable older evidence does not erase a readable latest grade, but
history and grade-change projections remain explicitly `UNKNOWN`.

When `MCP_TRUST_RECEIPTS_DIR` is configured, each scan also writes a JSON receipt
artifact and stores its portable artifact filename in `ScanRecord.report_ref`.
The receipt writer requires the server and scan identities to match before it
creates a directory or file.
Receipts are the public proof packet behind a grade: source spec, scan metadata,
sandbox metadata, risk dimensions, findings, and caveats.

## Engine default
`select_engine()` still resolves to `StubEngine`, whose numbers are invented. The
CLI does not run or show it unasked: with no real engine selected `scan` exits 2
without a grade, and `check`, `history` and `drift` withhold stored stand-in
results. `--made-up` (on `scan`, also `--engine stub`) asks for them. Every output
that carries one says `made up, for trying out only`. Refresh runs and their bundles
are not covered yet: they compare scans as before, and may hold a stand-in grade or
comparison under the `stub` engine name.
Selecting `MCPAuditEngine` is config-gated (`MCP_TRUST_ENGINE=mcpaudit` env or a
`--engine` flag). The stub path is fully built + tested; the real-scan path is
built but integration-gated (requires `pip install 'mcp-trust[engine]'` and a
launchable server).

The CLI uses the stub only when asked, for deterministic local checks. The HTTP scan
route is stricter: unauthenticated stub scans are disabled unless
`MCP_TRUST_ALLOW_UNAUTHENTICATED_STUB_SCANS=1` is explicitly set.

## Tests (each module ships its own)
- `test_grading.py` (lead — done): grade bands + critical cap.
- `test_stub_engine.py`: stub returns deterministic, valid `EngineResult`.
- `test_store.py`: round-trip a server + scan; latest-scan resolution.
- `test_api.py`: FastAPI `TestClient` — healthz, list, get-404, scan persists, badge shape.
- `test_cli.py`: Typer `CliRunner` — seed → scan → check happy path.
- `test_auth_posture.py`: manifest binding, MCP discovery order, PKCE/issuer/resource
  validation, terminal exit codes, and DNS/private-address/redirect fail-closed behavior.

## Sandboxing the real-engine path
Scanning launches the server process. `engine/sandbox.py` provides a pluggable
`Sandbox`: `NoSandbox` (default passthrough — trusted targets only) and
`DockerSandbox` (no network, read-only rootfs, all caps dropped,
no-new-privileges, memory/PID/CPU limits). Set `MCP_TRUST_SANDBOX=docker`
(+ optional `MCP_TRUST_SANDBOX_IMAGE` / `MCP_TRUST_SANDBOX_NETWORK`) to isolate
untrusted servers. Operational caveat: `--network none` blocks launch-time
package fetch (`npx -y`/`uvx`); for untrusted scanning bake a purpose-built
image. Stronger isolation (gVisor, microVMs) is a roadmap option.

## Explicitly out of MVP scope (named, not silently cut)
Credential acquisition and authorization flows, accounts, hosted multi-tenant dashboard,
continuous monitoring/cron,
submission moderation queue, the public marketing site, the verification-badge
program for server authors. These are the post-MVP roadmap, not part of the one loop.
The metadata-only `auth-posture` command is an advisory preflight and does not
bring credentialed scans or OAuth client behavior into the MVP.
The 2026-07-28 signals it records (`iss` support, Client ID Metadata Document
support, issuer match, deprecated registration) are informational except an
issuer mismatch, which invalidates that metadata document. None of them affects
a trust grade.
