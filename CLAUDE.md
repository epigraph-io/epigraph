# EpiGraph — Claude / Agent Conventions

This file is loaded into any Claude Code / agent session opened in this repo.
Project-wide rules below; module-specific rules live next to their code.

## Adding MCP tools — the two extension points

There is no in-process tool trait or registry to implement. `epigraph-mcp` has
no extension trait — zero `pub trait` declarations, and a compile-time
`#[tool_router]` impl block. Its router and `scope_map` are a closed set by
design: a tool reaches the MCP server either as a kernel tool or as a
downstream product's federated tool.

- **Kernel tool** → add it to the `#[tool_router] impl` in
  `epigraph-mcp/src/server.rs` *and* to `SCOPE_MAP` in
  `crates/epigraph-service/src/catalog.rs` (a coverage test fails until you
  do). `epigraph-mcp/src/scope_map.rs` only re-exports that table and holds
  the coverage tests; do not add a table there.
- **Where a kernel tool's logic goes** → the `#[tool_router]` method stays a
  thin wrapper. Logic another front end also needs goes into
  `epigraph-service` ("Crate layering" below), never into `epigraph-mcp` for
  the others to import. A workflow plan's persistence belongs to
  `epigraph-ingest-executor`; document ingest orchestration belongs to
  `epigraph-service` (`ds_auto` is there; the document walk still lives in
  `epigraph-mcp/src/tools/ingestion.rs` until backlog 15f37caf moves it), so
  a new ingest tool reuses that walk rather than adding another. Each
  crate's doc, "Plan ownership", states its half.
- **Downstream product** → run a separate `rmcp` server on loopback
  streamable-HTTP and mount it via `EPIGRAPH_MCP_EXTENSIONS`. See
  `epigraph-mcp/src/federation/` and
  `docs/superpowers/specs/2026-07-23-mcp-federation-gateway-design.md`.
  `episcience` is the reference implementation. Do **not** add federated tools
  to `SCOPE_MAP` — they are gated by the `scope=` in the env var instead.
- **A mounted extension is trusted with every caller's bearer.** Today the
  gateway forwards the caller's own kernel access token, verbatim, on every
  federated `tools/call` (`federation/client.rs::invoke_once`). The extension
  therefore receives a token whose audience is the kernel, and anything it
  does with that token (log it, replay it against `epigraph-api` or
  `epigraph-mcp`, hand it to another service) acts as the caller with the
  caller's full scopes until the token expires. That is the confused-deputy
  shape the MCP authorization spec forbids ("token passthrough").
  It is accepted for now because the only extension that validates these
  tokens does so with `epigraph_auth::JwtConfig`, which means it already
  holds `EPIGRAPH_JWT_SECRET` and could mint any kernel token itself:
  forwarding the bearer gives it no authority it does not already have. The
  rule that follows: **mount only an extension you operate and would trust
  with the kernel's signing secret**, and never mount a third-party one.
  Backlog `7b834860` adds the asymmetric path: with
  `EPIGRAPH_JWT_SIGNING_KEY` the kernel signs EdDSA and serves
  `/.well-known/jwks.json`, and an extension built on
  `JwtConfig::verifier_from_jwks` verifies without being able to mint. The
  caveat holds until a deployment has set the key and removed
  `EPIGRAPH_JWT_SECRET` from every extension (`docs/deploy.md`, "Token
  signing keys").
  The fix (backlog `c9b82fae`; design
  `docs/superpowers/specs/2026-09-26-episcience-operator-authority-design.md`
  section 2 and section 6 item 6) is an RFC 8693 token-exchange grant at
  `/oauth/token`: the gateway exchanges the caller's token for a short-lived
  token whose `aud` names the extension, forwards only that, and the kernel
  refuses an extension-audience token on its own routes.

## Adding HTTP routes from a downstream product

The MCP surface is extended by federation (above). The REST surface is
extended in-process, for an embedder only: a new plugin does not use this seam,
because it links kernel crates (next section). An embedder that runs
`epigraph-api` as a library passes
`RouterExtension`s to `create_router_with_extensions`, and each is mounted at
`/api/v1/ext/<name>` inside the authenticated router (bearer, per-access
recorder, body limit, rate limit). The recorder logs an extension access
under its raw request path, not a route template (`nest_service` leaves no
`MatchedPath`). The recorder refuses an elevated token by method only
(anything but GET, HEAD and OPTIONS), so an extension handler must never write
on GET, HEAD or OPTIONS, including in `.fallback()` and `any()`. Scope checks
and tenancy are the extension's own job; see
`crates/epigraph-api/src/routes/extensions.rs`.
Never register a first-party route under `/api/v1/ext`
(`tests/router_extension_seam_lint.rs` fails if you do).

## Plugins reach kernel data over REST and MCP only

A plugin (a product built on EpiGraph, or a component split out of it) reads
and writes kernel data only through the public REST and MCP APIs. A new plugin
links no kernel crate, by git rev or otherwise, and never reads or writes a
kernel table. Direct database access covers its own tables only, relying on
nothing but a versioned tenancy contract it checks at boot. No kernel change
may be made conditional on a plugin's state. The rule, and what EpiScience
still has to move, are in `docs/architecture/plugin-integration.md`.

## Rulings Docket: a kernel governance surface

Decision records (docket items, dossiers and rulings) are kernel scope: the
`/api/v1/rulings` routes, the `docket_*` MCP tools and the
`epigraph-service` module behind them stay in this repository, not in a
plugin. What the surface is, and what keeps it small, is in
`docs/architecture/rulings-docket.md`.

## Crate layering

`epigraph-api`, `epigraph-mcp` and `epigraph-cli` are front ends; an operation
more than one of them needs goes into `epigraph-service`, never into
`epigraph-mcp`, and no front end may gain a dependency on another. The rule,
the composition-target exception and the ratchet that enforces it are in
`docs/architecture/crate-layering.md`.

## MIRA independence

EpiGraph never depends on MIRA: the kernel, the API, the MCP server and the
migrations name no MIRA IRI or term (`purl.org/mira-science`, a `mira:`
prefixed name, the Discourse Graphs `dg_base`), never fetch a MIRA context or
shape at run time, and never depend on the `mira-bridge` adapter. A MIRA
adapter lives in its own package and talks to EpiGraph only through the public
REST and MCP API and the native grammar; never add a MIRA-keyed table, column,
label, route or tool to the core. `.github/scripts/mira-independence-lint.py`
fails CI's `plan` job on a finding; its scope and patterns are in
`docs/architecture/mira-independence.md`.

## Retiring backlog items

Filing an item backed only by static reading or testimony? Label it `backlog-candidate`; see
`docs/conventions/backlog-retirement.md`, "Filing backlog items: evidence tier".

When you complete or refute a claim labelled `backlog`, **always use
`mcp__epigraph__resolve_backlog_item(original_id, resolution_content)`**.
It creates a resolution claim (labelled `["resolved"]`, prose prefixed
`"Resolves <id>: "`) AND patches the original's labels with `add=["resolved"]`
in a single call. Free-text "Resolves <UUID>" alone leaves the original
looking open in every backlog query forever.

Do NOT:
- File a free-text "Resolves <UUID>" claim alone without patching the
  original's labels.
- Use `supersedes`/`is_current` for status. Those are reserved for
  *epistemic* claim replacement (one claim refining another's factual
  content), not operational status.
- Reach for raw `update_labels` to add `["resolved"]` to a backlog item —
  that bypasses the canonical resolution-claim trail.

**Enforcement (issue #374; ownership P1).** `resolve_backlog_item`,
`update_labels`, `patch_claim` and `update_with_evidence`'s `labels` merge are
gated on EVERY transport and for every label, `resolved` included, by
`require_owner_or_admin`: the calling agent (the token's agent over HTTP, the
server's own agent on stdio) must hold writer or admin membership in the group
that OWNS the claim, or that group's operator-team label grant (migration 392:
label verbs only). Authorship alone is not write authority, and being the
author's operator or delegate grants nothing. Over HTTP a `claims:admin` token
also passes; its write into a group the admin cannot write goes through the
audited admin path on `update_labels` / `patch_claim`; `update_with_evidence`
has no admin path and refuses such a label merge instead. Over HTTP the WHOLE
label mutation is gated, whatever the labels: the MCP tools and
`PUT` / `PATCH /api/v1/claims/:id` and `PATCH /api/v1/claims/:id/labels` by the
same owner-group rule (or `claims:admin`), asked on the write's own stamped
transaction, and any write off its audited admin path also by the database's
owner-group writer check. A refusal carries
`data.error = "not_owner"`, `data.rule = "not_claim_writer"`, nothing written.
`retract_claim` (MCP and `POST /api/v1/claims/:id/retract`) retires the claim
and needs ADMIN membership of the owning group (`data.rule = "not_claim_admin"`
for a plain writer), or `claims:admin`.
A fleet agent retires its predecessor's items when both write the group that
owns them. The deploy preconditions this sets for the fleet are in
`scripts/e2e/README.md` ("Deploy preconditions").

**Querying open backlog:**

```python
mcp__epigraph__query_claims_by_label(
    labels=["backlog"],
    exclude_labels=["resolved"],
    current_only=True,
)
```

A daily reconciler (`scripts/reconcile_backlog_labels.py`) catches free-text
"Resolves <UUID>" claims filed without `resolve_backlog_item` and back-fills
the label patch. Ambiguous matches go to `docs/superpowers/reports/reconciler-needs-review.log`.

Full spec: `docs/conventions/backlog-retirement.md`. How every other table
retires a row, and the filter each reader applies:
`docs/conventions/no-longer-in-force.md`.

## Schema, migrations, claim mechanics

- All SQL stays in `crates/epigraph-db/src/repos/`. HTTP routes
  (`crates/epigraph-api/src/routes/`) and MCP tools
  (`crates/epigraph-mcp/src/tools/`) both call the repo layer; do not
  duplicate SQL between them.
  Neither is at zero yet, so two exact-count ratchet tests pin the residue:
  `crates/epigraph-mcp/tests/no_inline_sql_in_tools.rs` (MCP tools) and
  `crates/epigraph-api/tests/no_inline_sql_in_routes.rs` (HTTP routes); the
  HTTP count can only fall, by moving a statement into the repo layer.
- After adding or modifying a `sqlx::query!` / `sqlx::query_as!` macro
  call, run `DATABASE_URL=... cargo sqlx prepare --workspace -- --tests`
  and commit `.sqlx/` so `SQLX_OFFLINE=true cargo check --workspace`
  passes in CI. Removing a macro call leaves its `.sqlx/` entry orphaned;
  delete it.
- Most repo SQL is runtime, not macro-checked (under one in ten statements
  use the macros; `crates/epigraph-db/README.md`, "Setup"). Prefer the macro
  only for a static statement that no `Viewer::splice` / `splice_write`
  marker will ever need to reach, since a macro cannot take a spliced
  literal. Otherwise decode a runtime query through `query_as` into a
  `FromRow` struct, never `Row::get`, which panics on a missing column or a
  type mismatch.
- A migration that changes an authority object (any function; a view's
  options or definition; a table's row security or a policy; a grant or a
  default privilege; a role's attributes, settings or memberships; a
  database setting; a trigger on claims, edges, papers or mass_functions;
  the list is the header of `scripts/authority_snapshot.sql`) regenerates
  `docs/tenancy/authority-snapshot.txt` in the same pull request
  (`scripts/authority_snapshot.sh` on a fresh database migrated from empty;
  `crates/epigraph-db/tests/authority_snapshot.rs` fails until you do), and
  updates `docs/tenancy/AUTHORITY.md`, the current-state description of the
  authority model, if a rule it states changes.
- Every `ClaimRepository` statement that returns a `Claim` projects
  `claim_row_columns!(<alias>)` and decodes through `ClaimRow::into_claim`
  (`crates/epigraph-db/src/repos/claim.rs`), so the `Claim` carries the row's
  stored `content_hash`, `signature`, signer key, `is_current` and
  `supersedes`. Never build a `Claim` from a partial row and fill the rest
  with defaults: that is how `verify_claim` once compared a digest with
  itself (backlog `49c17386`, `cb9f050b`).

## Belief values: f64, reproducible per platform only

`TruthValue` (`crates/epigraph-core/src/truth.rs`) and every Dempster-Shafer
mass, belief and plausibility are `f64` (backlog `de039f69`, `3f6bc8bb`).

- **Bit-identical on one platform.** The DS combination and belief
  propagation folds combine their inputs in a fixed order:
  `epigraph_ds::combination::combine_multiple` sorts them by
  `canonical_mass_cmp` before folding, and CDST belief propagation iterates in
  canonical order, never a `HashMap`'s (backlog `15582602`). The same inputs on
  the same CPU architecture and build give the same bits from those folds.
  Not every aggregate over beliefs is ordered yet: a sum accumulated in a
  `HashMap` or a SQL `AVG` over unordered rows can differ in the last bits
  between two runs. A new fold must fix its order; an existing unordered one
  is a defect to file, not a reason to widen a tolerance.
- **Not bit-identical across platforms.** The platform's math library (`ln`,
  `exp`, `powf`) and the compiler's code generation may differ in the last
  bits between CPU architectures (x86_64 and aarch64, say).
- **Compare with a tolerance.** In tests, deploy deltas and replays,
  compare a belief with an absolute tolerance (e.g. `1e-9`), not `==`. An exact
  comparison is right only inside one run (a determinism test) or for a value
  stored and read back rather than recomputed.
- **Never hash or sign a computed belief.** No content hash or signature may
  cover a value a verifier would have to recompute, because another platform
  recomputes other bits. Where a float already sits in a signed payload it is
  an input as written, and verification reads the stored bytes: a signed
  submission's `truth_value`, or a matcher edge's `score` / `features` in its
  `properties`, which the edge attestation digests from the row as stored
  (`crates/epigraph-db/src/repos/edge_signature.rs`).

## Belief modes

The belief modes are environment flags read at startup and reported on
`/health`. The table of flags, values and defaults is the module doc of
`crates/epigraph-engine/src/belief_modes.rs`; `docs/deploy.md` says how to
set and flip them. The conjunct screen
(`epigraph_core::atomicity::conjunct_screen`) is a warning and a discovery
key, with one gated exception (backlog `40cdb432`): under
`EPIGRAPH_CONTRADICT_COMPOUND_GUARD=refuse` a `contradicts` or `refutes` edge
onto a target that screens compound and has no in-force `decomposes_to`
children is refused (`compound_contradiction_target`) before anything is
written. Under the default, `warn`, the edge is written and the response
carries `partial_contradiction_risk`. Either way, decompose the target and
aim at the atom you dispute.

## Status claims bypass the novelty gate

MCP `submit_claim` / `memorize` / `batch_submit_claims` run a write-side
semantic novelty gate (`epigraph-mcp/src/tools/novelty_gate.rs`): a new claim
within `novelty_threshold` (default 0.05) cosine distance of an existing
`is_current` claim is SUPPRESSED and the existing claim's id is returned
instead. Recurring reports are templated (only numbers and dates move), so
each run used to collapse into the prior run's claim and the time series was
lost (backlog `a3e63a12`, `0a97ba24`).

A claim carrying any label in `novelty_gate::STATUS_CLAIM_LABELS` (the generic
`status` and `telemetry`, then the legacy product labels kept until their
reporters relabel to `status`: the scheduled writers' `norcal-rfp-*-status` /
`grant-*-status` labels, `journal-status` for the daily journal's dated
summary, and the older bare `gen-status`, `generator-summary`,
`review-status`, `revise-status`, `research-scan`) is exempt: `novelty_gate::decide` pins its
effective threshold to 0.0. Suppression only; the fixed 0.15 `near-duplicate`
soft-flag still applies.

- Writing a recurring reporter? **Label its per-run summary claim** `status`
  (or `telemetry` for per-run observations); do not add a product label to
  `STATUS_CLAIM_LABELS` (exact match).
  Do not rely on passing `novelty_threshold=0` on every call.
- Keep the list to *shape* labels. Topic labels (`graph-integrity`,
  `maintenance`, `rfp`, `daily-journal`) stay out: exempting a topic disables dedup for genuine
  content on that topic.
- Adding a gated write path? `decide` takes `labels` as a required argument.
  Pass the caller's real labels, never `&[]` as a placeholder.

## Test database

Integration tests against the live `epigraph` DB fan out for 30+ minutes
and pollute production claim state. Never point them at it, and never reuse
a SHARED test database either: one that was not migrated `001 -> head` from
empty (left at a pre-tenancy version, or provisioned outside the public
migration series) cannot be migrated forward in place (060 fails closed on
its pre-060 tables) and turns a full `cargo test -p epigraph-api` run into
hundreds of failures that look like a code regression. Do what CI does:
create a FRESH database whose name ends in `_test` and migrate it from empty.

```bash
createdb -U epigraph <name>_test
EPIGRAPH_MIGRATE_GRANT_SEED_TO_SELF=1 \
MIGRATION_DATABASE_URL=postgres://epigraph:epigraph@localhost/<name>_test \
  cargo run -p epigraph-api --bin epigraph-migrate
DATABASE_URL=postgres://epigraph:epigraph@localhost/<name>_test cargo test ...
```

`EPIGRAPH_MIGRATE_GRANT_SEED_TO_SELF=1` grants `epigraph_seed` to the migrating
login (migration 216: the tenancy seed escape hatch the fixtures rely on needs
an explicit grant, a superuser no longer counts). The grant is cluster-wide, so
it also covers `#[sqlx::test]` databases. Never set it for a deployed login.

`#[sqlx::test]` suites are unaffected (each test gets its own database, migrated
from empty); this matters for the suites that read `DATABASE_URL` directly. The
shared fixtures stop with that procedure instead of failing obscurely:
`spawn_app*` in `crates/epigraph-api/tests/common/mod.rs` refuses a database
below this tree's head, and `try_test_pool` in
`crates/epigraph-mcp/tests/common/mod.rs` panics when its database will not
migrate to head (it used to skip silently).

## Workflow

- Feature branches, never land 3+ commits directly on `main`.
- **Reach `main` through a staging PR, not one feature PR at a time.** Every
  merge to `main` starts a full CI run on `main` and moves the base under
  every other open PR, so a backlog merged one by one (dozens of open PRs)
  queues dozens of full runs. Epiclaw's nightly staging run already works
  this way on `integration/<YYYYMMDD>` branches; an ad-hoc batch from a
  session does the same on `staging/<YYYYMMDD>-<tag>`. Use one of those two
  prefixes: CI runs only the affected shards on other PR heads, only lint and
  a fixed set of cross-crate ratchets on the burndown's `fix/triage-*` heads
  (the light plan, `.github/scripts/test-shard.py` `LIGHT_TARGETS`; the
  `ci:full` label overrides it), and the full plan on `integration/**` and
  `staging/**`, which is what makes the staging PR the full-suite gate on the
  combined tree:
  1. Cut the staging branch from current `main`.
  2. Bring in each candidate that is green at its head with
     `git merge --no-ff <head>`, subject `merge(staging): #NNN <its claim>`
     and an epistemic body (no squash, no rebase). Leave the feature PRs
     based on `main`: GitHub marks each one merged when its head reaches
     `main`.
  3. Open ONE draft PR from the staging branch to `main`. Its body carries a
     table with one row per included PR (number, one-line claim, result on
     the combined tree), the excluded PRs with the reason for each, and the
     combined-tree verification with the head sha it ran on. A body that
     only lists PR numbers is not enough: the staging PR is the merge record
     on `main`.
  4. Merge it with `--merge` once CI on the combined tree is green.
  5. Keep the number of open staging PRs to the minimum, one per batch. Do
     not push to a staging branch another session created; put late work in
     the next batch.
- `gh pr merge --merge --delete-branch` by default; never `--squash`
  unless explicitly told.
- A PR that adds a design spec (`docs/superpowers/specs/`) adds its
  `docs/superpowers/README.md` row as `proposed`; a PR that implements,
  deviates from or abandons one updates its Status line and its row
  (vocabulary and procedure there; `.github/scripts/tests/test_spec_index.py`,
  in CI's `plan` job, fails when they disagree or a spec has no row).

## Convention pins

A convention line written because of an incident (a backlog item, an issue,
a PR) gets a pin in the same change (`4caaec8e`), so a later edit cannot drop
or move the rule unnoticed. In this repository that is a `Pin` in
`tests/conventions/convention_pins.py`, naming the passage, the section it
must stay inside and the incident; `tests/conventions` runs in CI's blocking
`plan` job, and the registry's docstring says how to pick a needle. Prompt
text that lives in the `epiclaw-workflows` repository instead (stored
workflow step text) gets a `content_pins` entry in that repository's registry.

## Code comments

A comment, and above all a doc comment, states what the code guarantees now: its
contract, the invariants it keeps or relies on, and the errors it returns and
when (`d3a0d078`). History belongs in the commit message, or in `docs/` when a
design record has to outlive the commit: why a line changed, which PR or review
found what, dated measurements, and corrections of what an earlier comment
said. A backlog prefix, issue number or PR number is fine as a pointer where a
reader needs to find the decision; the story behind it goes with the commit.

The rule applies on touch. A comment you write or edit follows it, and when you
change code, rewrite the history in the comments you are already editing into
the contract it describes. Do not rewrite a file's other comments in an
unrelated change: existing commentary shrinks as files are edited.

## Embedding policy

**Invariant:** every **non-telemetry** claim with `is_current = true` should
have an embedding; every claim with `is_current = false` should have
`embedding = NULL` AND `embedding_3072 = NULL` (enforced by
`chk_deprecated_no_embedding`, migrations 052 and 144). Semantic recall
(`recall()`, `recall_with_context()`, the UMAP theme pipeline, `find_workflow`'s
semantic path) reads from `embedding`, so violations either hide live claims
or surface stale ones.

**Retired claims in recall:** because a retired row has no embedding, no
dense (vector) leg can return it. `recall`'s `include_superseded: true` is the
recall path that reaches retired claims: it adds a separate `historical` list
(up to 10 the caller may read, each scored below the page's lowest hit), found
by lineage (a predecessor of a claim on the page) or by lexical match on the
retired claim's own text. `results` still holds current claims only. Outside
recall, `get_claim` reads a retired claim by id and `query_claims` /
`query_claims_by_label` with `currency=superseded` list them. Do not "fix" a
retired row by embedding it: that breaks the invariant above.

**Telemetry exception:** host-provenance claims (epiclaw-host's
`ProvenanceRecorder` — container/task lifecycle, agent output, messages) are
intentionally NOT embedded (no semantic value, one OpenAI call each). They carry
the `telemetry` label and a `properties->>'event'` marker, and dominate the
is_current embedding gap. The write path already skips embedding them
(`submit.rs` `is_host_telemetry`), and `find_claims_needing_embeddings` excludes
them. Do NOT treat them as `live_missing`. (backlog a4aaa487)

**Declared opt-out:** `ingest_workflow` (MCP) and `POST /api/v1/workflows/ingest`
take `embed: false`, which sends no claim or goal text to the embedding
provider and stores no vector. Those claims are current and unembedded BY
REQUEST (typically group-private workflow plans, which pinned resolution never
searches). Since migration 382 the plan's `workflows` row records the choice
(`embed_opt_out`; a new generation inherits it, and `add_step` and
`evolve_step` honour it). The bulk selectors skip the plan: its claims (every
claim an opted-out workflow `executes`, and every claim sharing a
`step_lineage_id` with one, `epigraph_db::NOT_EMBED_OPTED_OUT_PLAN_CLAIM`) are
not selected by `find_claims_needing_embeddings` (so `embed_backfill`) or by
`epigraph-cli reembed`, and its goal is not selected by `embed_backfill`'s
workflows leg. The `live_missing` audit below does not count them. Migration
375's outbox trigger does not read the flag, so an opted-out ingest still
enqueues one `embedding_generation` job per plan claim at commit; the drain
completes each as an `embed_opt_out` skip with no text read and no provider
call (`EmbeddingJobService::embedding_declined`, answered by
`ClaimRepository::claim_in_embed_opted_out_plan`, the same predicate). A
skip, not a failure: nothing is owed on such a claim. The check is sound
because the ingest writes the claims, their `executes` edges and the flag in
one transaction, which the trigger's job commits with. A declared-tenancy (`tenancy`) ingest that does
embed stores through the claims' known author
(`workflow_ingest::store_ingest_embedding`), because the embedder's
public-reader path cannot resolve a group-private claim's author.

### Write paths (the outbox owes every new claim its vector)

**Invariant:** every claim INSERT that commits a current, embeddable claim
without a vector enqueues one `embedding_generation` job in the inserting
transaction. Migration 375's deferred constraint trigger
`claims_enqueue_embedding` (function `epigraph_enqueue_claim_embedding`)
writes it at COMMIT for a row that is then current, not telemetry (no
`telemetry` label, no `properties->>'event'`), not sealed, and still has no
`embedding`: the `EMBEDDABLE_POPULATION` predicate in
`crates/epigraph-db/src/repos/claim.rs`, which the trigger re-states clause
for clause. The `drain_jobs` timer carries the job out
(`ConfigurableEmbeddingHandler` over `ClaimEmbeddingJobService`), and a job
whose claim already has a vector completes as an `already_embedded` skip
without a provider call (and one whose claim is an opted-out workflow plan, as
an `embed_opt_out` skip; see "Declared opt-out" above). A job whose claim left
the embedded population before it ran (retired, sealed, telemetry, deleted),
or was retired, sealed or deleted during the provider call, completes as a
`not_in_embedded_population` skip; a text read that could not
run is an error, retried and then `failed`. A skipped job does not come back,
so a claim that re-enters the population is owed its vector by the path that
put it back (first bullet below). A new write path that
inserts a claim in its final shape therefore needs nothing extra to be owed
its vector, and there is no list of sites to keep.

The inline post-commit embed most write paths do is an OPTIMISATION: the claim
is recallable at once instead of after the next drain run. A path that embeds
inline does it best-effort (warn on failure, never block the write), on a
connection that may write the row, and stores through a seal-checking store
(`store_embedding_if_unsealed` or the `AppState` helpers).

What the trigger does not cover, so the path itself must:

- **Making an existing row current is not an INSERT.** A path that does it
  re-embeds the row itself, post-commit: `unmark_duplicate` over MCP, HTTP and
  the CLI (through `store_embedding_if_unsealed`), and the callers of
  `revive_workflow_deprecation_retired` (a later generation or `add_step`
  reusing a claim a workflow deprecation retired, which the executor reports
  in `claims_to_embed()`). A path that inserts a
  current successor (supersede, `evolve_step`, custodial supersede) is an
  INSERT and is covered.
- **The trigger's WHEN is evaluated at the INSERT, not at COMMIT** (a
  PostgreSQL rule for constraint triggers; 375's header). A row INSERTed
  non-current, `telemetry`-labelled, with a `properties.event` marker or with
  a vector queues no job at all, even if the same transaction then makes it
  current, unlabels it or nulls its vector. A path that inserts in one shape
  and changes it to the embeddable shape before commit must embed the row
  itself, or insert it in its final shape. (The reverse is covered: the body
  re-checks the committed row, so a row made non-embeddable after an
  embeddable INSERT gets no job.)
- **A caller that cannot update its row after commit** stores the vector in
  the inserting transaction. `submit_bug_report` computes it best-effort
  BEFORE the transaction and migration 207's definer stores it with the row,
  because row security hides the intake-owned claim from the reporter after
  commit; the embed runs only after `epigraph_bug_report_preflight` passes, so
  a refused caller costs no provider call. (The theme scripts never turn an
  intake-owned claim's text, or any non-public claim's, into a label:
  `scripts/theme_lib.py::public_label_source`.)
- **A declared opt-out** (`embed: false`, `workflows.embed_opt_out`) skips the
  inline embed; the trigger still enqueues its jobs, and the drain skips them
  (see "Declared opt-out" above).
- **An instance whose embedding provider does not own `claims.embedding`**
  (`EmbeddingProviderKind::may_restore_claim_embeddings`) registers no
  `embedding_generation` handler, and since 375 every new claim adds a job it
  will never claim: its drain must run with
  `drain_jobs --cancel-pending embedding_generation` on every run, or every run
  exits 4 (`docs/deploy.md`, the `drain_jobs` row). The evidence job an unseal
  queues, `evidence_embedding_generation`, is gated the same way and is a type
  of its own to cancel there.

CLI claim writers go through `ClaimRepository`, never their own `INSERT INTO claims`. Exemption: maintenance-DSN operator bins classified `one-shot` or `admin` (the README's ceremony class) in `crates/epigraph-cli/README.md` may use reviewed SQL. `crates/epigraph-cli/tests/readme_bin_classification.rs` enforces the class half: it fails on a claim INSERT in the production code of `crates/epigraph-cli/src` (`tests/` and `#[cfg(test)]` module bodies are not scanned) unless the file is the root source of a `[[bin]]` classified `one-shot` or `admin`. That such a bin runs on the maintenance DSN is checked in review, not by the scan.
The canonical CLI claim writer is `crates/epigraph-cli/src/bin/hypothesis.rs::create`,
through `epigraph_engine::hypothesis_loop::create_hypothesis` (which
`POST /api/v1/hypothesis` runs too): the claim is created through
`ClaimRepository` (`create_with_id_if_absent_conn` with a fresh id, then
`set_properties_conn`), and its vector is stored by
`ClaimRepository::store_embedding_if_unsealed` in the SAME transaction, so the
claim never commits without it. Acquire the embedder via
`epigraph_cli::embedding_service()` and format the vector with
`epigraph_db::pgvector_literal` (the one helper; `embedding_stack_ratchet`
refuses a hand-written `[v,v,...]`).

`epigraph-ingest-executor` is pure-DB and does **not** embed itself; it returns
`WorkflowIngestExecutionResult::claims_to_embed()` (the claims it `inserted`
plus the ones it `revived` from a workflow deprecation) /
`AddStepResult::inserted_content` so each caller embeds with its own configured
embedder.

### Cleanup paths (must null on `is_current = false`)

When superseding or otherwise flipping `is_current` to false, null BOTH
`embedding` and `embedding_3072` in the SAME statement that sets
`is_current = false`. `chk_deprecated_no_embedding` (`CHECK (is_current OR
(embedding IS NULL AND embedding_3072 IS NULL))`) is checked per statement, so a
separate `UPDATE ... SET embedding = NULL` afterwards is refused with 23514.
`embedding_3072` matters as much as `embedding`: it is a second vector column
on the same row, still read offline (the dim-generic repository reads,
`ClaimRepository::search_by_embedding_since` at dim 3072 and the theme reads in
`claim_theme.rs`, state `is_current` themselves since backlog 7720cb7a), so the
CHECK and the read both keep a retired claim out; neither replaces the other.

**`embedding_3072` is offline-only (backlog c54590e7).** Its ONLY writer is the
`epigraph-cli reembed` CLI (`crates/epigraph-cli/src/reembed.rs`); no online
write path (`submit_claim`, `memorize`, ingest, the embedding jobs) fills it,
so a read over it misses every claim written since the last manual re-embed.
MCP `recall_with_context` and `POST /api/v1/search/semantic` therefore never
auto-detect it and refuse `centroid_dim=3072`, and the engine's online entry
points (`epigraph_engine::recall::theme_leg_on`, so `recall_routed` and the MCP
`recall` route, and `diverse_retrieval::run_diverse_pipeline_conn`) refuse any
dimension but `ONLINE_RECALL_DIM` (1536): online recall and search read
`embedding` (1536) only. The column and its existing vectors are kept for
offline comparison (fine-grained clustering and cross-source matching). Do
not add an online reader of it without also giving it an online writer.

**Per-space vectors (migration 420).** The same statement also deletes the
claim's `claim_embeddings` rows: it starts with
`claim_embedding::drop_space_vectors_cte`. A retirement without it aborts at
COMMIT with 23514 for a claim that has such a row. The seal deletes them too
(`SEAL_DELETE_TABLES`).

The retirement paths, in `crates/epigraph-db/src/repos/claim/` unless named:

- **`ClaimRepository::supersede_act_conn`** — `"UPDATE claims SET is_current = false, embedding = NULL, embedding_3072 = NULL"`
- **`ClaimRepository::evolve_step_conn`** — same statement, under `if edge_type == "supersedes"`
- **`ClaimRepository::deprecate_claim`** — `SET truth_value = 0.05, is_current = false, embedding = NULL,`
- **`ClaimRepository::retire_for_workflow_deprecation`** — the same `SET` list plus a `workflow_deprecation_retired` marker in `properties` (the hierarchical `deprecate_workflow`); `revive_workflow_deprecation_retired` undoes a marked retirement when a later generation or `add_step` reuses the claim, and the caller re-embeds it
- **`ClaimRepository::consolidate_act_conn`** — `SET supersedes = $1, is_current = false, embedding = NULL, embedding_3072 = NULL` (mode `merge` only: `abstract` retires nothing, and `identity` goes through `mark_duplicate_act` below)
- **`mark_duplicate_act`** (free fn behind `ClaimRepository::mark_duplicate_act_conn` / `mark_duplicate_with_repair_conn`) — `SET supersedes = $1, is_current = false, embedding = NULL,`
- **`ClaimRepository::retract_act_conn`** (`repos/claim_retraction.rs`) — `SET is_current = false, embedding = NULL, embedding_3072 = NULL`

`scripts/fuzzy_dedup_claims.py` marks through `POST /api/v1/claims/:id/dedup`
(the act above, with its identity edge and cascade) and only reads the
database. Duplicates it marked before 2026-10 with its own `claims` UPDATE have
no `same_as` identity edge until an operator runs
`backfill_dedup_identity_edges --apply` (epigraph-cli, dry run by default).
Once backfilled they are ordinary dedup records and `unmark_duplicate` makes
them current again; that script kept no repair record, so the un-mark puts
nothing back and says so (`legacy_mark`). A legacy mark the backfill cannot
reconstruct is refused with the reason. On the re-embed side,
`crates/epigraph-cli/src/reembed.rs::fetch_batch` selects only current claims
(`ReembedTarget::eligible_predicate`), so `epigraph-cli reembed` never writes a
3072 vector back onto a retired claim.

If you add another path that flips `is_current = false`, null both columns and
delete the per-space vectors in that same statement, and add it to this list
and to `crates/epigraph-db/tests/claim_embeddings_retirement.rs`.

### Auditing the gap

```sql
SELECT COUNT(*) FILTER (WHERE is_current AND embedding IS NULL
         AND NOT ('telemetry' = ANY(labels)) AND (properties->>'event') IS NULL
         -- A SEALED claim is not an embedding gap. Keyed on `claim_encryption`,
         -- never on `visibility`: a restricted claim keeps its embedding on
         -- purpose, and keying on visibility would hide every group-private row.
         AND NOT EXISTS (SELECT 1 FROM claim_encryption ce WHERE ce.claim_id = claims.id)
         -- Nor is the plan of a workflow that opted out of embedding (382): it is
         -- unembedded by request. Same clause as the backfills splice
         -- (`epigraph_db::NOT_EMBED_OPTED_OUT_PLAN_CLAIM`): a claim an opted-out
         -- workflow executes, or one sharing a step lineage with such a claim.
         AND NOT EXISTS (SELECT 1 FROM edges oe JOIN workflows ow ON ow.id = oe.source_id
                          WHERE oe.target_id = claims.id AND oe.relationship = 'executes'
                            AND oe.source_type = 'workflow' AND oe.target_type = 'claim'
                            AND ow.embed_opt_out)
         AND NOT EXISTS (SELECT 1 FROM claims lm
                           JOIN edges oe ON oe.target_id = lm.id
                           JOIN workflows ow ON ow.id = oe.source_id
                          WHERE lm.step_lineage_id = claims.step_lineage_id
                            AND oe.relationship = 'executes'
                            AND oe.source_type = 'workflow' AND oe.target_type = 'claim'
                            AND ow.embed_opt_out)
         -- Nor is an unseal in flight. BOUNDED, deliberately: `unseal-commit`
         -- enqueues one embedding_generation job per restored claim.
         --
         -- THE BOUND STAYS AT 24h, AND IT IS NOW A DEPLOYMENT QUESTION RATHER
         -- THAN A MISSING-CODE ONE. A handler for that job type is registered,
         -- by `jobs_drain::build_job_runner` (crates/epigraph-api), which only
         -- the `drain_jobs` timer binary runs: since D9 `bin/server.rs` runs no
         -- job runner at all, so an instance whose drain timer is not installed
         -- drains nothing whatever its provider. The registration is
         -- CONDITIONAL: only the provider that OWNS this
         -- column may write it. That is stricter than "not a mock" -- a real
         -- provider embedding into a different vector space is refused too, and
         -- refused deliberately, because one ANN column holding two spaces
         -- degrades recall with no error. So an instance on the development
         -- fallback embedder AND an instance on any other real provider both
         -- register nothing, and their queues still never drain. Removing the
         -- bound would therefore hide an unsealed claim from `live_missing`
         -- forever on exactly the instances that most need to see it. A
         -- non-zero count of jobs older than the bound now means "this
         -- instance's embedding provider is not the one that owns this
         -- column, it has been unavailable that long (the jobs wait, exit 1),
         -- or its `drain_jobs` timer is not running", which is a
         -- deployment signal rather than a missing-handler one; the warning
         -- in `drain_jobs`'s log (not the server's boot log) says which
         -- provider was selected.
         -- Recovery there is `embed_backfill` with the owning provider (it
         -- writes `embedding`); `epigraph-cli reembed` does NOT restore this
         -- column, it writes `embedding_3072`. Such jobs keep `drain_jobs` at
         -- exit 4 until `drain_jobs --cancel-pending embedding_generation`.
         --
         -- Restoration is HALF: the job writes `embedding`, which is the column
         -- this clause reads. `embedding_3072` is nulled by the same seal and
         -- is NOT restored by it -- `epigraph-cli reembed` writes that one.
         --
         -- THE PAYLOAD PATH IS `#>> '{EmbeddingGeneration,claim_id}'`, NOT
         -- `->>'claim_id'`. `EpiGraphJob` is an externally tagged serde enum, so
         -- the row reads {"EmbeddingGeneration": {"claim_id": "…"}}; the flat
         -- spelling matches nothing and turns this clause into a no-op.
         AND NOT EXISTS (SELECT 1 FROM jobs j
                          WHERE j.job_type = 'embedding_generation'
                            AND j.state IN ('pending','running')
                            AND j.created_at > now() - interval '24 hours'
                            AND j.payload #>> '{EmbeddingGeneration,claim_id}'
                                = claims.id::text)
       ) AS live_missing,
       -- BOTH vector columns, for the same reason as `sealed_with_embedding`
       -- below: a clause naming only `embedding` reports zero while a retired
       -- claim still carries an `embedding_3072` an offline read can return.
       COUNT(*) FILTER (WHERE NOT is_current
         AND (embedding IS NOT NULL OR embedding_3072 IS NOT NULL)) AS stale_present,
       -- A sealed claim that still carries a plaintext-derived vector is a
       -- CONFIDENTIALITY VIOLATION, not an embedding gap. Must be zero.
       -- BOTH vector columns: `embedding_3072` (migration 027) is a second
       -- vector column, written by `epigraph-cli reembed` alone and read
       -- offline. A clause naming only `embedding` reports zero while
       -- the other column still holds a vector derived from the sealed text.
       COUNT(*) FILTER (WHERE (embedding IS NOT NULL OR embedding_3072 IS NOT NULL)
         AND EXISTS (SELECT 1 FROM claim_encryption ce WHERE ce.claim_id = claims.id)
       ) AS sealed_with_embedding
FROM claims;

-- AND THE SAME CLAUSE OVER `evidence`, which the audit above cannot see.
-- Evidence carries its own `embedding` and `embedding_3072`, and an audit
-- scoped to `claims` alone reports zero while a sealed claim's evidence keeps a
-- plaintext-derived vector. Must be 0.
-- Keyed on the ROW's own ciphertext (`evidence_encryption`), not on its
-- claim's: a seal covers only the evidence its claim's owner holds, so a
-- sealed claim can keep another group's plaintext row, whose vector is
-- legitimate. Same predicate as `epigraph-cli reembed`'s sealed filter.
SELECT COUNT(*) FROM evidence e
 WHERE (e.embedding IS NOT NULL OR e.embedding_3072 IS NOT NULL)
   AND EXISTS (SELECT 1 FROM evidence_encryption ee WHERE ee.evidence_id = e.id);

-- AND THE PER-SPACE EVIDENCE STORE (migration 449), under the same key. Must be 0.
SELECT COUNT(*) FROM evidence_embeddings v
 WHERE EXISTS (SELECT 1 FROM evidence_encryption ee WHERE ee.evidence_id = v.evidence_id);
```

**Per space.** The statements above read the two columns. Vectors of any other
registered embedding space are rows of `claim_embeddings`
(`docs/architecture/embedding-spaces.md`), which they cannot see. `embedding_audit`
(`epigraph-cli`, on the maintenance login; `--json`) reports `live_missing`,
`stale_present`, `sealed_with_embedding` and the evidence count for each space
on its own, and exits 3 when any sealed row carries a vector. A space that
holds evidence (`embedding_spaces.holds`) is owed no claim vector, so its
`live_missing` is n/a. The
`live_missing` for `openai-3-small-1536` is the number above.

`live_missing` and `stale_present` should trend toward zero. `live_missing`
growing means a write path is bypassing the embedder; `stale_present` growing
means a cleanup path is missing the null. Track via `system_stats` if exposed;
otherwise spot-check.

**`sealed_with_embedding > 0` on either table is a page-the-on-call condition,
not a backlog item.** It means a row whose content is ciphertext still carries a
vector computed from the plaintext.

<!-- BEGIN epistemic-commit-protocol (managed block — keep these markers; edit the source at ~/.epistemic-commit-protocol.md and re-run the propagator) -->

## The Epistemic Commit Protocol

Treat version control as an **Epistemic Ledger**: every commit is a node in the project's
knowledge graph, parseable into a claim with evidence, reasoning, and verification. Write each
commit so a future reader — or an automated git-log ingester — can reconstruct *what* decision
was made, *why*, and *how we know it is correct*.

### Forbidden commit messages

Never write "Fixed bug", "Updated code", "WIP", "Misc changes", or "Refactored stuff". They
destroy provenance: future developers (and future you) cannot reconstruct the *why*.

### Atomic discipline

One commit = one logical decision. **If the Reasoning section needs multiple unrelated
paragraphs, split the commit.**

| Too small | Just right | Too large |
|-----------|------------|-----------|
| "Add newline" | "Define Claim struct with validation" | "Implement the whole module" |
| "Fix typo" | "Add BLAKE3 content hasher" | "Add all crypto functions" |

### Message schema

```
<type>(<scope>): <claim — imperative summary of the single decision>

**Evidence:**
- <the raw error, issue ID, metric, or requirement that triggered this>

**Reasoning:**
- <why this solution over the alternatives>

**Verification:**
- <proof the claim holds — tests, checks, measurements>
```

`<scope>` is the module / subsystem / package the change touches (e.g. `api`, `db`, `loader`);
keep scopes consistent within a repo. Omit `(<scope>)` only when the change is genuinely global.

### Types

| Type | Use |
|------|-----|
| `feat` | new feature or capability |
| `fix` | bug fix |
| `refactor` | change that neither fixes a bug nor adds behaviour |
| `perf` | performance improvement |
| `test` | adding or updating tests |
| `docs` | documentation only |
| `chore` | build, CI, dependencies |
| `security` | security fix or hardening |

### Example

```
security(crypto): use constant-time comparison in signature verification

**Evidence:**
- Audit flagged `==` on signature bytes in the verify path (timing side-channel)

**Reasoning:**
- Replaced `==` with `subtle::ConstantTimeEq`; short-circuit comparison leaks timing
  on cryptographic material, and there is no correctness cost

**Verification:**
- cargo test passes; manual review confirms no early returns in the verify path
```

<!-- END epistemic-commit-protocol -->

## Commit-message lint (this repository)

CI (`.github/scripts/commit-message-lint.py`, job `Commit message lint`) reads
only the non-merge commits a change adds. It refuses:

- **E1** an e-mail address outside a trailer (placeholder domains and
  `noreply@anthropic.com` excepted; `role@<IPv4>` in a connection string is not
  an address);
- **E2** a home-directory path (`/home/<name>/`, `/Users/<name>/`) whose name is
  not generic (`user`, `runner`, `dev`, `you`, `me`, `USER`);
- **E3** a wildcard-DNS host that encodes an address, or a bare public IPv4
  outside the documentation, loopback and private ranges;
- **E4** a Verification section that says "Not run", "CI to confirm" or "to be
  run" when the message has no line starting `Unverified:` (a list item,
  `- Unverified: ...`, counts). Record what was not run on such a line; that is
  the only thing that clears E4;
- **E5** a change inside a `SECURITY DEFINER` function (any `*.sql` hunk inside a
  `CREATE FUNCTION` statement that carries the attribute) whose Verification
  records no run, or which has no Verification section. `Unverified:` does NOT
  clear E5: a later commit in the same change that names the first commit's sha
  (7+ characters) next to the test result does;
- **E6** a term from the private deny-list (customer and deployment names). The
  list lives in the repository secret `COMMIT_LINT_DENY_TERMS` (one term per
  line) and, locally, in a file named by `COMMIT_LINT_DENY_FILE`; it is never
  committed, because a public deny-list would publish the names it protects.

It only warns about a subject outside `<type>(<scope>): <text>` (W2) and a
message with none of the three sections (W3). A `style` commit (formatting
only: rustfmt, whitespace) is a valid type whose one-line body is not warned
about (no W3); E1-E6 still apply to it. It also warns about a `fix` or
`security` commit that does not name what it addresses (W5): add a line
`Refs: <id>[, <id>...]`, where an id is a backlog claim or ruling id (the UUID
or its first 8 hex characters), a numbered ruling (`R-25`) or an issue or pull
request (`#12`, `owner/repo#12`). Output is redacted, never the offending
value.

The job is in the `needs` of the required `test` check, so an E-class finding
(E1-E6) turns `test` red and blocks the merge; warnings (W2-W5) do not.

**Pull request title and body.** The `PR text lint` workflow
(`.github/workflows/pr-text-lint.yml`, `commit-message-lint.py --pr-text`)
applies E1, E2, E3 and E6 to the PR's title and body on every open, edit and
push, and fails on a finding. Every line is read, trailer-shaped lines included
(a PR body has no git attribution to protect). A finding names the rule and
`title` or `body line <n>`, never the text. It checks new and edited PR text
only; it does not rewrite PR bodies that were already published. Its limits:
GitHub runs no `pull_request` workflow while a PR has a merge conflict, so an
edit made then is not checked until the next push; the job runs the PR's own
copy of the script, so a PR can weaken the check on itself (as with the commit
lint); and E2 matches a home path only with a segment after the account name.

**Citing commits.** Cite a commit by sha only once it is on `main`, or when it
is an earlier commit of the same change. Cite anything else (a commit on
another open PR's branch, or one a rebase will rewrite) by **PR number and
subject**, e.g. `#1234 "fix(db): ..."`: a branch sha stops resolving once the
branch is rebased or squashed, and the citation is then a dead link for every
later reader. After each merge, the `Cited sha check` workflow
(`.github/workflows/cited-sha-check.yml`, `commit-message-lint.py --cited-shas`)
warns (W4) about each cited sha that names no commit reachable from `main`.
Write a sha so the check can read it: **at least 9 hex characters** (git's
default abbreviation here, as `git log --oneline` prints it), or a 7-8 hex short
sha right after `commit`, `commit hash`, `sha`, `revert(s|ed)` or
`cherry-pick(ed)` (also through a list: "commits a, b and c"). A bare 7-8 hex
token is not checked, because it cannot be told from an 8-hex backlog or
claim-id prefix. A sha-like token is lowercase hex holding a digit and a letter,
not part of a UUID or a longer hex run, not right after `@`, not 32 long and not
labelled as a `sha256`/`blake3`/`md5`/`hash` digest. W4 is a warning only and
does not run on pull requests.
