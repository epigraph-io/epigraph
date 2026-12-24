//! The request path must stop reaching for the raw application pool.
//!
//! # What this ratchet is for
//!
//! `docs/tenancy/progress.json` records the open decision
//! `D-PR17-request-path-never-stamps-session-gucs`: `ScopedPool::acquire_as`
//! and `::begin_as` had **zero** non-test call sites, so everything migrations
//! 077/078/079 armed was inert, and §9.2 step 11d — repointing `DATABASE_URL`
//! at `epigraph_app` — was a total read/write outage waiting to happen. Every
//! `state.db_pool` site in a handler is one instance of that: the in-query `$V`
//! predicate is filtered correctly, the connection carries no tenancy GUCs at
//! all, and under FORCE the two disagree. Rows go invisible to their own
//! owners, with a 200 and no log line.
//!
//! # Why it is SEEDED rather than asserted at zero
//!
//! PR-17 deliberately declined to ship this file, for a stated reason: *"the
//! lint would fail on day one"*. It would — there were 391 unconverted sites
//! when this file landed, and a lint that fails on day one is a lint someone
//! deletes in week two. (298 today; the assertions below measure the tree and
//! are what a reader should trust over any integer in this prose.)
//!
//! Seeding fixes that without weakening it. The table below is the measured
//! per-file site count, so the lint **passes today** and can only shrink. Each
//! conversion shard lowers its own entries, and the exactness of the assertion
//! is what forces the shard to say so in its diff.
//!
//! # The rule for shard authors
//!
//! * Counts are asserted **exactly**, in both directions, for BOTH tables. A
//!   shard that converts sites must lower its number here in the same commit; a
//!   number that is too high is as much a failure as one that is too low,
//!   because a register nobody prunes is folklore rather than a ratchet.
//!   [`HIGH_WATER`] additionally makes growth structural rather than a matter
//!   of a reviewer noticing an edited literal.
//! * A file driven to zero must have its key **REMOVED**, not set to `0`. The
//!   scanner only ever produces non-zero entries, so a `0` row can never be
//!   satisfied — the same rule `epigraph-api/tests/viewer_route_table_lint.rs`
//!   documents on its removed `webhooks.rs` entry.
//! * **Reads** convert onto `AppState::read_as`, which dispatches on
//!   `SessionGucMode` and refuses when no `ScopedPool` was built. Do **not**
//!   convert a site to a literal `acquire_as`: it hard-refuses
//!   `EPIGRAPH_SESSION_GUC_MODE=transaction`, the pooler fallback
//!   `bin/server.rs` advertises to operators, so a site converted that way is
//!   unservable in a configuration this project supports.
//! * **Writes are NOT `read_as`'s job and there is deliberately no
//!   `AppState::begin_as`.** Their target is `ScopedPool::begin_as`, reached
//!   through `AppState.scoped`. `read_as` is documented read-only for a
//!   substantive reason — in `SessionGucMode::Session` its arm is a bare
//!   connection, so a multi-statement write through it is not atomic, while the
//!   identical code in `Transaction` mode is; atomicity that depends on an
//!   environment variable is a data-integrity landmine. A write-side
//!   `AppState` twin was deliberately NOT added here: a second entry point with
//!   zero production callers is the very defect `read_as`'s own doc argues
//!   against, and the write-side predicate is 16b's, not this PR's. Measured on
//!   this tree with a same-line name needle (create / insert / update / delete
//!   / upsert / supersede / revoke / mark_ / record_ / append): **30** of the
//!   sites below were visibly write-shaped when that sweep ran against 355 of
//!   them; the sweep was not re-run for shard 6, which converted reads only and
//!   left every write-shaped site counted. Led by
//!   `routes/experiment_loop.rs` (5), `routes/tasks.rs` (4) and
//!   `routes/crud.rs`, `routes/claims.rs`, `routes/workflows.rs`,
//!   `routes/webhooks.rs` (3 each). That is a LOWER bound — the needle only
//!   sees a write whose verb appears on the same line as the pool access — so
//!   a shard must classify its own sites rather than trusting this figure.
//! * **Two files below must still NOT be converted, and the reason has
//!   changed — read this before assuming it is stale.** `routes/webhooks.rs`
//!   and `routes/events.rs` both suppress on
//!   `ClaimRepository::hidden_claim_ids`, whose two arms need *different*
//!   authority and got the same authority once RLS was FORCEd on an
//!   application role. That was the reason not to convert them: converting
//!   would have turned this ratchet green over a control that had stopped
//!   working. **PR-24 repaired the probe itself** — migration 086 moves both
//!   arms into a `SECURITY DEFINER` frame, so the answer no longer depends on
//!   the connection's session GUCs at all, and
//!   `F-PR23-existence-probe-collapses-under-force` is closed.
//!
//!   **DO NOT convert `routes/webhooks.rs` or `routes/events.rs`. Closing the
//!   probes did not make them safe to convert, and a shard must not read it that
//!   way.** As of PR-25 the prohibition stands on reason (2) ALONE — reason (1)
//!   is closed and is kept, not deleted, because the hazard it names is general.
//!   `docs/tenancy/progress.json`'s `prs.next` is worded to match — if the two
//!   ever disagree about the FORCE of this rule, that disagreement is itself the
//!   finding:
//!
//!   1. **CLOSED BY PR-25, recorded rather than removed.**
//!      `F-PR24-event-list-existence-arm-collapses-under-force` was the SQL twin
//!      of the repaired probe — `EventRepository::list`'s suppression predicate,
//!      which serves the *persisted* half of `GET /api/v1/events`, all of
//!      `GET /api/v1/graph/snapshot/:version`, and all of MCP `list_events`. It
//!      read `claims` directly on both arms and collapsed the same way. PR-25
//!      moved both arms into 086's `SECURITY DEFINER` frame; no migration was
//!      needed. This reason no longer holds the prohibition up — reason (2)
//!      does, on its own — but the sentence stays, because the hazard is not
//!      specific to that finding: converting a file whose suppression control
//!      has stopped working turns this ratchet green over nothing, and the next
//!      shard must check the control before it checks the counter. **The
//!      separate hold on `crates/epigraph-mcp/src/tools/events.rs` is NOT
//!      lifted and never was about conversion**: it calls
//!      `EventRepository::list` with no Rust backstop at all, and this ratchet
//!      cannot see it, because its scan root is `crates/epigraph-api/src` and
//!      `epigraph-mcp` appears only in the Known-limits section above. No
//!      counter protects that file, so this sentence is still the only control
//!      on it.
//!   2. `D-PR17-request-path-never-stamps-session-gucs`, which still blocks
//!      §9.2 step 11d with 298 unconverted sites. **This alone is sufficient for
//!      the prohibition above.** PR-24 discharged one precondition and PR-25 a
//!      second; PR-26 converted the first shard's seven sites, PR-28 the
//!      second shard's five, PR-29 — the first MULTI-FILE shard — the third
//!      shard's eleven, across `routes/search.rs`, `routes/voids.rs` and
//!      `routes/methods.rs`, and shard 4 nineteen more across
//!      `routes/belief.rs` (14) and `routes/computation.rs` (5), and shard 5
//!      seventeen more across `routes/political.rs` (7), `routes/context.rs`
//!      (4), `routes/perspective.rs` (3), `routes/graph_neighborhood.rs` (2)
//!      and `routes/structural.rs` (1), and shard 6 twenty-five more across
//!      `routes/edges.rs` (7), `routes/hypothesis.rs` (6), `routes/agents.rs`
//!      (5), `routes/experiments.rs` (3), `routes/community.rs` (2) and
//!      `routes/rag.rs` (2), and shard 7 — the LAST read shard — twenty-seven
//!      more across `routes/workflows.rs` (10), `routes/entities.rs` (5),
//!      `routes/claims.rs` (4), `routes/crud.rs` (4), and one each in
//!      `routes/versioning.rs`, `routes/conventions.rs`, `routes/graph.rs` and
//!      `routes/challenge.rs`. None
//!      discharged the gate — 298 is not 0 — and no shard in the series may be
//!      read as unblocking step 11d. A SMALLER number is not a discharged
//!      decision: 113 of the 416 sites the series began with are converted, and
//!      298 are not.
//!
//!      **What remains is NOT read-shard work, and that is the closing
//!      measurement of the read programme rather than a to-do list.** Shard 7
//!      exhausted the sites PR #460 classified `A` that any shard may take: of
//!      the 26 it was sized for, 24 landed, 2 were declined at SITE level (an
//!      authorization read in `routes/claims.rs`, argued at the site), and 3
//!      more landed that the classification filed `C` on a rule that does not
//!      match reachability. The residue is ~39 category `B`, behind an open
//!      operator decision, and ~265 category `C`, every one blocked by its
//!      HANDLER — overwhelmingly because the handler WRITES, which
//!      `AppState::read_as` is documented not to serve.
//!
//!      **Shard 4 is also the first shard to end with rows it did not empty,
//!      and that is the honest outcome rather than a shortfall.** It was sized
//!      from a read/write classification that put all 40 of its sites in three
//!      files at "read"; re-measured from the tree, 7 of the 40 write and 9 more
//!      are in handlers that hold no `Viewer` at all. So `routes/belief.rs`
//!      keeps 3 and `routes/computation.rs` 10, `routes/papers.rs` is unchanged
//!      at 8, and [`HIGH_WATER_FILES`] does not move. A shard lowers its rows to
//!      what it converted; it does not delete a row it did not empty, and it
//!      does not convert a site to make a planning figure land.
//!
//!   And independently of both, the conversion is unargued: each file takes a
//!   raw `&PgPool` as a *parameter* (from `state.db_pool` and from the
//!   webhook-dispatcher handoff in the EXEMPT `bin/server.rs`), so a conversion
//!   is a signature change across a process-lifetime task boundary rather than a
//!   `read_as` swap — and BOTH probes (the Rust `hidden_claim_ids` and, since
//!   PR-25, the SQL `EventRepository::list`) are now correct on an unstamped
//!   connection, so stamping buys nothing *for those controls*. See
//!   `hidden_claim_ids`' and `EventRepository::list`'s own doc comments for the
//!   mechanism.
//! * **The repo layer did not serve this at scale. PR-27 fixed the REPO-LAYER
//!   HALF, for the 188 single-statement viewer-taking reads, and nothing else.**
//!   Measured under `crates/epigraph-db/src/repos/` before PR-27: 206
//!   `pub async fn` took both a `pool: &PgPool` and a `Viewer`, and only 14
//!   `*_conn` siblings existed at all — of which exactly 5 took a `Viewer`
//!   (`ClaimRepository::{get_by_id_conn, list_conn, count_conn}` and, from
//!   PR-26, `LineageRepository::{get_lineage_conn, get_descendants_conn}`).
//!   The pilot worked only because one of those happened to exist. PR-27
//!   re-measured that set and found 188 of the 206 run exactly one statement on
//!   the pool parameter and reference it exactly once, so they need no sibling
//!   at all: their parameter is now `<'e, E: sqlx::PgExecutor<'e>>`, and one
//!   body serves a pool and a connection alike. A shard that reaches one of
//!   those 188 no longer has to author a duplicate form for it.
//!
//!   **Read that scope literally, because most of the register is NOT reached by
//!   it.** `prs.next` measures the site distribution as a long tail: 74 of the
//!   registered sites are `let pool = &state.db_pool` aliases and roughly 70 are
//!   raw inline `sqlx` written directly in the handler. Neither class routes
//!   through a repo function at all, so a widened repo-layer bound does nothing
//!   for either, and both remain each shard's own work. PR-27 converts ZERO
//!   sites and moves neither constant below.
//!
//!   Of the remaining 18, 12 are hard exclusions and 6 are deferred wrappers.
//!   The exclusion mechanisms, each derived by counting executions of and
//!   references to the parameter rather than by reading the body narratively:
//!   a body that runs several statements on it (6 — a by-value `E: PgExecutor`
//!   is MOVED by its first use, which is why the compiler, not a reviewer,
//!   enforces this criterion); a body that runs one statement AND then passes
//!   the parameter on to another repo call (2, `claim.rs::graph_expand_seeds_since`
//!   and `workflow.rs::resolve_steps_to_heads`); a wrapper that calls
//!   `Pool::acquire`, which is a `Pool` API a `PgExecutor` does not have (2,
//!   `LineageRepository::{get_lineage, get_descendants}`); and a wrapper whose
//!   callee is ITSELF excluded (2, `claim.rs::graph_expand_seeds` and
//!   `workflow.rs::resolve_step_claim`). The other 6 forward, directly or
//!   through one further wrapper, to a callee that DID convert — the two-hop
//!   case is `ClaimThemeRepository::claims_in_themes`, whose callee
//!   `claims_in_themes_at_dim` is itself an unconverted wrapper over the
//!   converted `claims_in_themes_at_dim_since` — so they are convertible
//!   whenever a shard wants them and are deferred only to keep this pass to one
//!   rule. (Those are PR-27's counts. Since then `workflow.rs::resolve_step_claim`
//!   has moved class: it is now a `Pool::acquire` wrapper over the
//!   connection-taking primitive `resolve_step_claim_conn`, which MCP's
//!   `update_with_evidence` and `evolve_step` call on the caller's stamped read.)
//!
//!   Do not read the count of unconverted functions as a count of blockers: the
//!   paragraph this replaced did exactly that. Calling
//!   `read_as` once per statement remains the wrong answer either way: in
//!   `Session` mode it would produce N separately-stamped checkouts with no
//!   transaction tying them, against a pool whose `ScopedPoolOptions::default()`
//!   is 10 connections. Two lints police the two connection-taking shapes:
//!   `visibility_lint.rs::every_conn_taking_repo_fn_takes_a_viewer_or_is_exempt`
//!   stops a shard writing a `_conn` sibling *without* a viewer, and — since
//!   PR-27, because that rule keys on the NAME and so cannot see a generic
//!   function —
//!   `visibility_lint.rs::every_executor_taking_repo_fn_takes_a_viewer_or_is_exempt`
//!   applies the same rule to the `PgExecutor` shape this paragraph recommends.
//!
//!   **PR-26 established the shape, and it is NOT a copy-pasted twin.** The
//!   connection-taking form is the PRIMITIVE and the pool-taking form is a thin
//!   wrapper that acquires and delegates. Two copies of the same SQL is what
//!   produced `get_by_id_conn`'s seven-vs-nine projection drift, which no gate
//!   could see because a dropped column defaults to a plausible value rather
//!   than erroring. One body cannot drift from itself, the wrapper keeps every
//!   existing caller (`epigraph-mcp`, ~20 assertions in
//!   `epigraph-db/tests/lineage_tests.rs`) compiling unedited, and
//!   `visibility_lint.rs` has one SQL text to police instead of two. Note that
//!   `every_viewer_taking_repo_fn_that_runs_sql_spends_the_viewer` already
//!   anticipates the wrapper: a body with no `sqlx::query` is skipped as a
//!   delegating wrapper, because the callee is subject to the same lint.
//!   **Cost metric for sizing later shards: 2 new connection-taking repo forms
//!   for 7 converted sites.** PR-28 then measured ZERO new forms for 5 sites,
//!   and PR-29 TWO new forms for 11 sites across three files — so the cost is
//!   driven by how many distinct callees a shard reaches, not by its site count.
//!   Both of PR-29's are single-statement generic widenings of functions that
//!   take no `Viewer` at all, a category PR-27's pass excluded by construction.
//!
//!   **PR-27 adds a third shape for the single-statement majority, and this
//!   paragraph should be read with that scope attached — it does NOT supersede
//!   PR-26's, and PR-26 did not pay for an overstatement.** Measured on the
//!   shipped tree: `get_lineage_conn` and `get_descendants_conn` run FIVE
//!   statements each on one connection, so they are outside the class PR-27
//!   serves and would have been authored identically had PR-27 landed first.
//!   Nor are they duplicated bodies — `get_lineage` is 16 lines and
//!   `get_descendants` 13, each acquiring and delegating, so what exists is one
//!   primitive plus a thin wrapper and no ~180-line SQL body appears twice
//!   anywhere in the tree. Acquire-and-delegate remains correct wherever several
//!   statements must share one connection, which is exactly what
//!   `LineageRepository`'s walk does and why its two wrappers were left
//!   untouched.
//!
//!   Where a body runs exactly ONE statement there is a third and better shape:
//!   no wrapper, no primitive, one generic body. That form cannot drift from
//!   itself either, and it costs zero new entry points. The duplicate-body
//!   hazard this series keeps naming is demonstrated here by the case PR-27
//!   actually deleted — `ClaimRepository::count_conn`, a genuinely copy-pasted
//!   body that had already drifted from `count` in whitespace, now rewritten to
//!   delegate, so the pool-taking and connection-taking counts share a single
//!   SQL text rather than two copies.
//! * **Handler-side sizing, re-derived from the router** (the recon's 113/113
//!   was flagged by its own author as a regex artifact and is not what the code
//!   says). Enumerating handler idents from every `.route(…)` registration
//!   across the 17 files that contain one, then resolving each ident's
//!   declaration: **233** distinct registered handlers, **108** already take a
//!   `ViewerExtractor`, **125** do not, 0 unresolved. So the split is
//!   materially asymmetric, not symmetric, and roughly half the handler
//!   population needs a `ViewerExtractor` added — a real change, not a
//!   mechanical one. Most of the 125 are write handlers (`create_*`, `add_*`,
//!   `batch_*`) or the pre-auth OAuth surface, i.e. 16b/exempt territory rather
//!   than read-conversion territory.
//!
//! # Two places, or it is not a control
//!
//! Following `visibility_lint.rs` and `no_unmaintained_dsn.rs`: an exemption
//! needs both an in-file `UNSCOPED-POOL-EXEMPT:` marker at the top of the file
//! and an entry in [`EXEMPT`] carrying the reason and the measured site count.
//! The set is asserted in both directions, so a file that gets converted but is
//! left in the table fails too.
//!
//! **The table is authoritative; the in-file marker is a pointer to it.** The
//! test asserts the marker is PRESENT, not that its wording matches the
//! table's — several markers are deliberately abbreviated. Do not read a
//! divergence between the two texts as the table being out of date.
//!
//! # Known limits, so nobody over-claims
//!
//! * **Exemption is per FILE, not per site**, exactly as in
//!   `no_unmaintained_dsn.rs`. That is expressible today because every exempt
//!   file measured here is *wholly* exempt — each one is pre-authentication,
//!   boot/observability, or a detached task, in all of its sites. If a future
//!   file is genuinely MIXED, this rule cannot express it and the scanner will
//!   need a per-site marker pass. It does not have one now, and that is stated
//!   rather than assumed. **`state.rs` is where that limit will break first**,
//!   because it is both file-exempt on boot/observability grounds AND the home
//!   of `AppState::read_as` / `maintenance_viewer` — i.e. the natural place a
//!   shard will want to add a request-path accessor. The exemption there is
//!   enumerated method-by-method and pinned at a site count for that reason;
//!   the next shard that adds an `AppState` request-path accessor must
//!   introduce the per-site marker pass rather than extend the file exemption.
//! * **The needle is `.db_pool`, so this measures a FIELD ACCESS, not a
//!   query.** It is the right key for `epigraph-api` because `AppState.db_pool`
//!   is the only raw pool a handler can reach *through the state*. It is blind
//!   to a function that receives a `&PgPool` as a PARAMETER — and that blind
//!   spot is **not** confined to other crates, which an earlier draft of this
//!   list wrongly implied. Measured inside this very scan root, excluding
//!   `#[cfg(test)]` helpers: production functions across a dozen-odd files take
//!   a `&PgPool` parameter, and the register above sees none of them. This
//!   sentence used to carry the integers "22 production functions across 14
//!   files". Conversion shard 5 falsified them by taking
//!   `routes/graph_neighborhood.rs::{compound_response, atomic_response}` from
//!   `&PgPool` to `&mut PgConnection`, so both are struck from the list below
//!   and that file leaves it entirely — a real reduction in the blind spot, and
//!   for the right reason: the two helpers left because their SIGNATURE
//!   changed, not because the needle learned to see a parameter.
//!
//!   **The integers are deliberately NOT restated, because shard 5 could not
//!   reproduce the old ones and will not replace a number it did not measure
//!   with a number it derived by subtraction.** The enumeration below is a
//!   22-name list against a stated count of 22 only if `tenancy_gauge.rs`'s
//!   second `&PgPool`-taking function is read as part of `sample`; nothing
//!   here pins either reading, and no test asserts the count. Re-deriving the
//!   list properly needs a scanner that can tell a `&PgPool` PARAMETER from a
//!   `let pool: &PgPool = ...` local and a production function from a
//!   `#[cfg(test)]` seeder — which is exactly the follow-up lint named at the
//!   end of this bullet, and is where the count belongs. Shard 5 corrected
//!   only what it falsified.
//!
//!   **Conversion shard 7 struck a second name for the same reason, and no
//!   integer moves here either.** `routes/graph.rs::fetch_subgraph_edges` took
//!   a `&PgPool` PARAMETER and now takes a `&mut PgConnection`, because its
//!   only caller — `routes/graph.rs::expand`, verified as the only one
//!   workspace-wide — is converted. It left the list below because its
//!   SIGNATURE changed, not because the needle learned to see a parameter, and
//!   shard 7 likewise replaces no number it did not measure. Note what did NOT
//!   happen: it was changed IN PLACE rather than split into a `_conn` primitive
//!   with a `&PgPool` wrapper, which is what shard 6 had to do for
//!   `graph_query_utils::load_subgraph`. A wrapper here would have had zero
//!   call sites, and the `_conn` shape would have added a route-layer
//!   connection primitive that `visibility_lint.rs`'s two connection rules
//!   cannot see, because their scan root is `crates/epigraph-db/src/repos`.
//!   Enumerated so no shard author mistakes this table for complete —
//!   `middleware/provenance.rs::record_provenance`,
//!   `oauth/providers/provision.rs::emit_oauth_audit`,
//!   `routes/events.rs::retain_visible_events` (deleted by backlog 8fcc36a0),
//!   `routes/graph_query_utils.rs::load_subgraph`,
//!   `routes/independence.rs::analyze_independence`,
//!   `routes/webhooks.rs::{retain_visible_subscriptions, agent_principal_exists,
//!   agent_is_not_operated, agent_may_receive, deliver_event}`,
//!   `routes/workflows.rs::{get_or_create_system_agent,
//!   auto_wire_inserted_edges}`, `tenancy_gauge.rs::sample`. The webhook
//!   fan-out is the one that matters most and the one this register cannot
//!   see at all: its pool is handed over once in the EXEMPT `bin/server.rs` and
//!   then travels as a parameter, and `agent_may_receive` resolves a real
//!   `Viewer` on it. A second lint keyed on the parameter is a follow-up, not
//!   part of this PR.
//!
//!   **Shard 6 added one name to that enumeration and one shape to the blind
//!   spot, and records both rather than letting the list read as re-derived.**
//!   `routes/graph_query_utils.rs::load_subgraph` was a live instance the list
//!   never named — it takes `pool: &PgPool` as a PARAMETER and ran five
//!   statements on it — and is added above. Shard 6 gave it a
//!   `load_subgraph_conn(&mut PgConnection, …)` primitive so
//!   `routes/edges.rs::graph_full` could stamp, keeping the `&PgPool` spelling
//!   for `routes/graph_query.rs`, which is outside that shard and stays counted.
//!   That primitive is a ROUTE-LAYER `_conn` function, and no lint in this
//!   workspace reaches it: `visibility_lint.rs`'s two connection rules scan
//!   `crates/epigraph-db/src/repos` only, and this register's needle sees
//!   `AppState.db_pool`, not a connection parameter. Its own doc says the caller
//!   owns the stamping and that it cannot verify it, which is documentation
//!   standing in for a control — the same follow-up lint named above is what
//!   would replace it.
//! * **Sibling crates are also invisible, for the same parameter reason** —
//!   `epigraph-engine`, `epigraph-jobs` and `epigraph-ingest-executor` (12, 12
//!   and 7 viewer-less SQL functions respectively), and **`epigraph-mcp`**,
//!   which an earlier draft of this list omitted and which is the more
//!   important of the four: it is the *other* per-principal serving surface,
//!   live in production, with Viewer-taking tools, no `after_release` scrub and
//!   no `acquire_as` path at all. Measured: 534 occurrences of `pool` and 51
//!   `PgPool` mentions under `crates/epigraph-mcp/src`, keyed on
//!   `EpiGraphServer`'s own field rather than on `AppState`. It needs its own
//!   lint and its own workstream. A green run HERE means "no unexempted
//!   `epigraph-api` handler reaches the raw pool through `AppState`", not "no
//!   unscoped read exists in the workspace".
//! * `#[cfg(test)]` is **not** cut, because it does not need to be: measured on
//!   this tree, zero `.db_pool` occurrences live inside a `#[cfg(test)]` item
//!   (verified by brace-matching every such region, not by grep). On THIS tree
//!   a raw `grep -o` finds 465 and this scanner finds 461; the gap of 4 is
//!   whole-line comments alone. (An earlier draft quoted "466 vs 461", which
//!   mixed trees: 466 was the pre-pilot figure.)
//! * **The recon's headline 448 is not this scanner's 461, and neither is
//!   wrong** — they are different needles. `state.db_pool` alone measures 445
//!   here (447 before the pilot, which is the recon's ~448); adding the
//!   `self.db_pool` sites inside `state.rs` (the count [`EXEMPT`] records —
//!   quoted here as 9 when this was written, and authoritative THERE, not
//!   here) and the lines carrying more than one occurrence gives 461. This
//!   scanner's needle is the more complete one and is the right key for the
//!   question it asks.
//!
//!   **These four totals are a measurement of the tree ON THE DAY THIS LINT WAS
//!   WRITTEN and are not re-derived on every change.** Conversions have landed
//!   since; the assertions above measure the tree directly and are what a
//!   reader should trust. The prose is kept for the *relationship* between the
//!   needles, which does not go stale, not for the integers.
//! * Whole-line comments are skipped by prefix, so a `.db_pool` appended after
//!   code on the same line as a trailing comment is still counted (correctly),
//!   while a commented-out call is not.
//! * This proves a handler does not reach the raw pool. It does not prove the
//!   handler acquired the *right* viewer — that is `viewer_route_table_lint.rs`
//!   and `visibility_lint.rs`'s job.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// The field access that denotes "a statement about to run on the raw,
/// untenanted application pool".
const NEEDLE: &str = ".db_pool";

const MARKER: &str = "UNSCOPED-POOL-EXEMPT:";

/// The one tree scanned. See "Known limits" for why this needle does not
/// transfer to the crates that take a `&PgPool` parameter instead.
const SCAN_ROOT: &str = "crates/epigraph-api/src";

/// Files whose every `NEEDLE` site is legitimately unscoped, with the measured
/// site count and the reason. Asserted as an exact set AND at an exact count,
/// in both directions.
///
/// # Why the count is here and not only in [`UNCONVERTED`]
///
/// Membership alone is not enough. Without the count, an exempt file could grow
/// from 13 sites to 50 with every test still green — and these are precisely
/// the surfaces where a new unscoped statement is most dangerous:
/// pre-authentication endpoints and detached tasks, where "no Viewer can exist
/// here" is a file-level argument that a newly added site would silently
/// inherit. A new site now forces its author to re-state that the reason covers
/// it.
///
/// Four classes are represented, and they are different arguments:
/// pre-authentication (no principal exists yet — establishing one is the
/// endpoint's purpose), boot/observability (no request exists), detached
/// long-lived tasks (the request that spawned them is gone), and the bootstrap
/// of an author's stamp (`mcp_write_host.rs`: the pool resolves the viewer the
/// write is then stamped from). One entry — `bin/server.rs` — is deliberately
/// a MIXED argument and says so.
const EXEMPT: &[(&str, usize, &str)] = &[
    (
        "bin/server.rs",
        3,
        "Boot and spawned long-lived tasks — in TWO different senses, and the second is a \
         STANDING exemption as of PR-24, no longer exempt-until-a-follow-up. (a) The \
         webhook-subscription load at startup and the metrics-sampler handoff: no principal \
         exists at process start or inside the sampler, so there is nothing to stamp a \
         connection from. (b) The webhook-dispatcher handoff is NOT of that kind, and an earlier \
         draft of this reason was factually wrong to say so: the dispatcher resolves a real \
         Viewer per subscription three files away (routes/webhooks.rs::agent_may_receive), so a \
         Viewer IS constructible there. The follow-up it was waiting on has LANDED — migration \
         086 repaired ClaimRepository::hidden_claim_ids by putting both arms of its set \
         difference inside a SECURITY DEFINER frame — and the exemption does not dissolve with \
         it: the pool is handed over ONCE at process start and travels as a &PgPool parameter \
         into a detached task, so the site is a process-lifetime handoff rather than a request \
         whose viewer could stamp it, and the probe it feeds is now correct on an unstamped \
         connection anyway. Converting it is a separate decision with its own evidence, not a \
         consequence of 086 — see that function's doc.",
    ),
    (
        "middleware/bearer.rs",
        4,
        "STRUCTURALLY non-exemptable, not merely unconverted. The first site is Viewer::resolve, \
         which BUILDS the viewer every scoped acquire needs; ScopedPool::acquire_as takes the very \
         Viewer this call constructs, so stamping the connection first is circular. Recorded as \
         D-PR17-live-memberships-is-parameterised-not-principal-bound. A shard that 'converts' \
         this deadlocks the bootstrap rather than fixing a leak. The second, beside it and run \
         concurrently with it, is AgentRepository::operator_of_author_pool: migration 107's \
         `epigraph_operator_of_author` SECURITY DEFINER read of the link RECORD, which must \
         answer BEFORE there is a viewer (it decides whether the principal gets one: a linked \
         agent is stdio-only), reads no tenancy-partitioned row, and returns only the named \
         principal's own link. The third is access_token_is_revoked (migration 141): the \
         RFC 7009 denylist lookup both middlewares and /oauth/introspect run after verifying a \
         token's signature and BEFORE any principal exists (a revoked token gets none), keyed by \
         that signature-verified jti, on a non-tenant credential table read by primary key. The \
         fourth is admit_delegated's AgentRepository::delegated_principal_pool: the per-request \
         liveness check of a delegated run token, which both middlewares run (only for a token \
         carrying a `dlg` claim) right after the revocation lookup and for the same reason: it \
         decides whether the verified token yields a principal at all, BEFORE any viewer exists. \
         It reads only through app-executable SECURITY DEFINER functions (migrations 077, 107, \
         122, 149) that do not depend on the session's stamp, and returns only the named \
         delegator's and principal's own binding, link and membership answers. extract_viewer \
         reuses its answer from the request's extensions and reads nothing for it.",
    ),
    (
        "mcp_write_host.rs",
        1,
        "One db_pool.clone() handed to the service crate's `Ctx`, which the HTTP twins of the MCP \
         write tools run on. The same circularity as middleware/bearer.rs, one step later: the \
         write is stamped from the AUTHOR's viewer, and `epigraph_service::ctx::\
         author_write_authority` resolves that viewer (`Viewer::resolve`), so it cannot come from a \
         connection stamped with it. The post-commit embedding store \
         (`claims::store_embedding_author_stamped_for`) resolves its author by the same call, for the \
         same reason. The one other use a document ingest makes of this pool is \
         `resolve_ingest_visibility`, which picks the owner group BEFORE the stamp because a team \
         write grant is part of the stamp; its reads are SECURITY DEFINER functions. No statement \
         on a tenancy-partitioned table runs on it: reads go through `Ctx::read_as`, writes through \
         the author-stamped transaction, and `McpWriteHost::from_state` refuses to build a context \
         without a ScopedPool, so no arm falls back to this pool. A core that would run a tenancy \
         statement on `ctx.pool` does not inherit this reason.",
    ),
    (
        "middleware/rate_limit.rs",
        1,
        "One db_pool.clone() handed to a detached task that records security events. It runs after \
         the rate-limit decision and outside any request's viewer scope, and rate limiting \
         precedes authentication, so the request may have no principal to scope to at all.",
    ),
    (
        "oauth/authorize.rs",
        6,
        "Pre-authentication by definition. The authorize/callback/consent endpoints sit on the \
         anonymous OAuth router — the surface public_router_allowlist.rs pins — and run before any \
         principal exists. Establishing one is what they are for. REVIEWED, NOT RUBBER-STAMPED: \
         this is the one entry whose argument is contingent rather than definitional, because the \
         consent POST (AuthorizeSessionRepository::take) runs after a provider identity has been \
         resolved. It is still pre-authentication in the sense that matters here — no EpiGraph \
         principal has been minted, so there is no agent id a Viewer could resolve from — but a \
         shard should re-read this entry rather than assume it, and it is the first exemption to \
         revisit if the consent step ever mints early.",
    ),
    (
        "oauth/device.rs",
        1,
        "Pre-authentication. The device/redirect exchange endpoint runs on the anonymous OAuth \
         router, before a principal exists, and its whole job is to turn a provider assertion into \
         one.",
    ),
    (
        "oauth/providers/provision.rs",
        7,
        "Pre-authentication provisioning: synthesizes a client and issues its first tokens. It \
         runs before the identity it creates exists, so there is no Viewer it could be scoped to.",
    ),
    (
        "oauth/register.rs",
        3,
        "Pre-authentication. RFC 7591 dynamic client registration CREATES the client; no principal \
         exists until it succeeds, so there is nothing to stamp the connection from. One site \
         (elevation plan EL-9) reads migration 128's admin-scope switch through its \
         app-callable definer, only when the request names an admin-only scope: one control \
         row, no tenancy-partitioned read, before any principal exists. (The agent arm's \
         oldest-human owner lookup was a fourth site until backlog be024524 removed it.)",
    ),
    (
        "oauth/revoke.rs",
        2,
        "Pre-authentication. RFC 7009 revocation authenticates the token being revoked rather than \
         a session principal, and is reachable on the anonymous OAuth router. Two sites, one per \
         token type: the refresh-token definer (118) and the access-token denylist definer \
         (141), the second reached only with a jti read from a signature-verified token.",
    ),
    (
        "oauth/scopes.rs",
        1,
        "Pre-authentication, inside token issuance (elevation plan EL-9). The mint chokepoint \
         reads migration 128's admin-scope switch through its app-callable definer and, while \
         unarmed, records the would-strip measurement through another, both before the \
         principal being minted exists; one pool binding serves both. Neither reads a \
         tenancy-partitioned row: the switch is one control row and the recorder writes one \
         `oauth.` event about the client.",
    ),
    (
        "oauth/run_token.rs",
        1,
        "Pre-authentication, as `oauth/token.rs`: the run-token grant MINTS a token for a \
         principal, so no Viewer can precede it. Its one pool binding serves the delegator \
         client's row (`oauth_clients`, which carries no RLS), the principal's identity-key \
         lookup (`agents`, universally readable by policy), the delegation's liveness (one \
         statement over app-executable SECURITY DEFINER reads that answer without a stamp) and \
         the mint's audit row in `security_events`. None reads a tenancy-partitioned row.",
    ),
    (
        "oauth/token.rs",
        21,
        "Pre-authentication by definition, and the largest such site. Token issuance is the step \
         that MINTS the principal every later request is scoped to; a Viewer cannot precede it. \
         The thirteenth site is `refuse_operated_agent` (migration 107): it asks, before minting, \
         whether the agent has ANY operator link record, through the \
         `epigraph_operator_of_author` SECURITY DEFINER read, which answers without a stamp and \
         returns only the named agent's operator — the same pre-authentication reason, re-read \
         for it. The fourteenth is the refresh grant's `RefreshTokenRepository::family_of` read: \
         before minting, it reads the presented refresh token's rotation family (`id` and \
         `family_id` only, inside migration 118's column grant; `refresh_tokens` has no RLS) so a \
         human client's access token can name it — still before the principal is minted, the same \
         reason again. The fifteenth and sixteenth are the elevate grant's (elevation plan \
         EL-5): the client lookup by its `client_id`, as every other grant does, and the one \
         connection for migration 125's `epigraph_redeem_elevation_ticket`, an app-callable \
         definer keyed by the ticket and its redeem secret's hash (the credential), which needs \
         no stamp. Both run before the elevated principal's token is minted. The seventeenth \
         and eighteenth are migration 174's connector-app binding: the code exchange's lookup of \
         the app that obtained the code (by its `client_id`, any status, as `register` does), \
         and the refresh grant's lookup of the app a chain was issued to (by id), each reading \
         one `oauth_clients` row's status before anything is minted, the same \
         pre-authentication reason. The nineteenth is migration 213's single-use check of an \
         agent's assertion (`AssertionNonceRepository::consume`), an app-callable definer keyed \
         by the verified public key and the assertion's signed nonce, run after the signature and freshness \
         verify and before anything is minted: the same pre-authentication reason. The \
         twentieth is `refuse_non_verifier_agent_key` (backlog 57943a39): between that \
         verify and the nonce record, one read of `agents.key_kind` (universally readable by \
         policy, untenanted) for the verified key, refusing a key held by an agent that is not \
         a signature verifier (any kind but `ed25519`), before anything is minted: the same \
         pre-authentication reason. The twenty-first is `record_v1_assertion` (backlog \
         bada894d): after a VERSION-1 agent assertion verified and its nonce was spent, one \
         `security_events` row (`oauth_agent_assertion_v1_accepted`, `agent_id` NULL, which \
         migration 077's append policy admits from any session, and not under 118's reserved \
         `oauth.` prefix) counting it, before anything \
         is minted; it reads nothing: the same pre-authentication reason.",
    ),
    (
        "oauth/token_exchange.rs",
        1,
        "Pre-authentication, as `oauth/token.rs`: the RFC 8693 token-exchange grant (backlog \
         c9b82fae) mints an extension-audience token from a subject token the request carries, \
         so no Viewer precedes it. Its one pool binding is the subject client's row by id \
         (`oauth_clients`, no RLS), read for its status before anything is returned. The \
         revocation-denylist read goes through `middleware::bearer::access_token_is_revoked`, \
         which is that file's site, not this one's. None reads a tenancy-partitioned row.",
    ),
    (
        "routes/elevate.rs",
        8,
        "Pre-authentication, BY DESIGN rather than by sequence. The passkey enrollment ceremony \
         (elevation plan EL-3, migration 124) is a page the operator opens on the device that \
         holds the authenticator, with no bearer token to present: the enrollment id (random, \
         live for at most 15 minutes, consumed once) and the authenticator are its credentials, \
         so there is no principal a Viewer could resolve and nothing to stamp. The elevation \
         ceremony (EL-5, migration 125) is the same: the ticket id (live for at most 5 minutes, \
         asserted once) and the passkey are its credentials. Three sites are one connection each \
         for the enrollment reader, challenge store and completion; the fourth is the one \
         `ceremony_conn` acquire every ticket handler shares. The fifth is the enrollment \
         anchor reader (migration 200, the anchored passkey path), one connection on the same \
         unauthenticated enrollment page, keyed by the same enrollment id. The sixth to eighth \
         are an anchored enrollment's pending credential (migration 387): its reader, the anchor \
         ceremony's challenge store and the admission, one connection each on the same page, \
         keyed by the same enrollment id. Each calls one of \
         124's, 125's, 200's or 387's ceremony definers, keyed by that id, which need no stamp: their \
         SECURITY DEFINER frame is what the tables' policies admit, and the application role \
         holds no DML on either table. Unlike the OAuth entries this is not 'before a principal \
         is minted': no principal is ever minted here, which is why a later shard must not read \
         it as convertible.",
    ),
    (
        "state.rs",
        9,
        "Boot and observability, including the session-GUC probe itself. ENUMERATED rather than \
         waved at, because this is the one file where the needle is an indirection layer: a \
         `pub async fn` on AppState that reads self.db_pool is exempt-by-file no matter who calls \
         it, and a ViewerExtractor grep cannot detect the mixed case (AppState methods take &self; \
         the Viewer lives in the calling handler). The nine sites are exactly \
         load_entity_type_cache (1), rls_canary_visible (2), begin_claim_write (1), \
         admin_scope_posture (1), and the four one-line boot-posture wrappers \
         assert_tenancy_triggers_armed, probe_rls_posture, assert_rls_posture and \
         warn_on_privileged_connection (1 each), which hand self.db_pool to their `*_on(pool)` \
         associated functions; boot::check_db_posture calls those on the request pool before any \
         AppState exists (backlog 2cb020af). admin_scope_posture (elevation plan EL-10) is the \
         admin-scope switch read for the \
         check chokepoint, `epigraph_admin_scopes_armed()` through AdminScopeArmingCache, called \
         by the bearer middlewares BEFORE any viewer exists (it decides the request's \
         AuthContext); the switch is a one-row control table with no tenancy columns and no row \
         security (migration 128), the same answer for every caller. \
         begin_claim_write's site is the fallback for a TEST-BUILT AppState with no ScopedPool: \
         every server is built through with_scoped_pool and takes the stamped write_as branch, \
         and a claim written by an unstamped application session is refused by migration 122 \
         once armed (OPL01), so the fallback cannot fail open in production. The third query in \
         assert_tenancy_triggers_armed_on is the marker probe of the migration-gated tiers, \
         added with TENANCY_TRIGGERS_089 and since shared by TENANCY_TRIGGERS_173: it reads pg_proc, which carries no tenancy columns and no rows a \
         Viewer could filter. VERIFIED BY CALL GRAPH, not \
         by grep: every caller outside state.rs is bin/server.rs or boot.rs at boot, tenancy_gauge.rs (itself \
         exempt), or a #[cfg(all(test, feature = \"db\"))] module in routes/admin.rs and \
         routes/edges.rs. Scoping the probe to a Viewer would make it prove a property of that \
         viewer instead of the pool. The count is pinned so a tenth site cannot inherit this \
         reason silently — see the `state.rs` note in the module's Known limits.",
    ),
    (
        "tenancy_gauge.rs",
        1,
        "Observability. It counts rows across the whole corpus to measure tenancy coverage; a \
         viewer-scoped gauge would report one tenant's coverage and label it the fleet's.",
    ),
];

/// The never-to-be-raised ceilings, so growth fails STRUCTURALLY rather than by
/// a reviewer noticing an edited literal.
///
/// [`UNCONVERTED`] is an exact-equality table, which fails identically on growth
/// and on shrink — useful friction, but nothing in it encodes monotonicity, and
/// a future author could raise a row and its total together. These two are the
/// ratchet proper: a shard lowering entries touches only its own rows and never
/// these, and any net growth fails here as well.
/// 267 -> 264 in the operator-binding delta review: `create_claim`,
/// `create_hypothesis` and `create_challenge` now write their claim on
/// `AppState::begin_claim_write`. 264 -> 263 in its round 2: REST
/// `evolve_step` authors as the caller's `ViewerExtractor` principal and no
/// longer resolves a viewer on `state.db_pool`. 263 -> 260 in its round 3:
/// `create_hypothesis` reads its frame and writes the frame bind and the prior
/// on the claim's stamped transaction (`routes/hypothesis.rs` 10 -> 7, read off
/// `the_unconverted_register_is_exactly_what_was_measured`'s own failure).
/// 260 -> 259 in its round 4 (COR-R4-3, migration 123's batch):
/// `create_hypothesis` caches its VOI score on that same transaction
/// (`routes/hypothesis.rs` 7 -> 6).
/// 259 -> 258 in U012 (merged onto main d5e8860d; each side removed a different
/// site): the promote arm of `routes/cross_source.rs` writes its matcher edge
/// inside `MatchCandidateRepo::promote_if_pending` instead of on `state.db_pool`
/// (the file 7 -> 6, keeping sites), read off `the_scanner_is_not_vacuous`'s own
/// failure on the merged tree (`left: 258, right: 259`).
/// 258 -> 256 (backlog 5ce88457): `store_workflow` and `ingest_workflow` store
/// their post-commit claim embeddings on a transaction stamped from the
/// workflow-ingest system agent's viewer (`embed_inserted_workflow_claims`)
/// instead of an unstamped `UPDATE` on `state.db_pool` that row security
/// refused. `routes/workflows.rs` 14 -> 12, keeping sites, read off
/// `the_unconverted_register_is_exactly_what_was_measured`'s own failure
/// (`recorded 14, measured 12`).
///
/// 256 -> 253 in U033 (2026-10-13): `report_hierarchical_outcome` runs its
/// counter read, counter write, step lookup and step rows on one
/// `state.db_pool.begin()` transaction (`routes/workflows.rs` 12 -> 9, keeping
/// sites), read off `the_unconverted_register_is_exactly_what_was_measured`'s
/// own failure (`recorded 12, measured 9`).
///
/// -1 more (X12, 2026-10-14) when `routes/reasoning.rs::analyze`'s edge loader moved onto
/// `AppState::read_as`; the file reached zero and its key was deleted.
///
/// Nightly staging 2026-10-14 merged both: 256 - 3 (U033) - 1 (X12) = 252, disjoint
/// files, re-measured by `the_unconverted_register_is_exactly_what_was_measured`.
///
/// 252 -> 249 (backlog 850dcc61): `create_entity`, `batch_create_mentions` and
/// `batch_create_triples` write on `AppState::write_as` transactions;
/// `routes/entities.rs` 3 -> 0 and its key was deleted, read off
/// `the_unconverted_register_is_exactly_what_was_measured`'s own failure.
///
/// 252 -> 251 (#632's own branch): `report_hierarchical_outcome`'s transaction moved from
/// `state.db_pool.begin()` to `AppState::write_as` with the caller's viewer, so
/// its step lookup reads what the caller may read (`routes/workflows.rs` 9 -> 8,
/// keeping sites), read off `the_scanner_is_not_vacuous`'s own failure
/// (`left: 251, right: 252`).
///
/// Nightly staging 2026-10-21 merged both: 252 - 3 (entities, backlog 850dcc61)
/// and then 1 more (`routes/workflows.rs` 9 -> 8) is 248; the two touch disjoint files.
///
/// 248 -> 247 (atom-level belief, BP retirement): `create_edge`'s route-level
/// BP factor INSERT was deleted, not converted (`routes/edges.rs` 5 -> 4,
/// keeping sites), read off `the_unconverted_register_is_exactly_what_was_measured`'s
/// own failure (`recorded 5, measured 4`).
///
/// 247 -> 246 (atom-level belief, the same change): `propagate_beliefs`' factor
/// load moved onto `AppState::read_as` (`routes/computation.rs` 8 -> 7, keeping
/// sites).
///
/// 246 -> 244 (ruling R-CH1, backlog 2f2eeaea): `submit_challenge` writes its
/// challenge and its event on one `AppState::write_as` transaction, so
/// `routes/challenge.rs` 2 -> 0 and its key is deleted, read off
/// `the_scanner_is_not_vacuous`'s own failure (`left: 244, right: 246`).
///
/// 244 -> 232 (backlog 323773fe): the five group management routes run on the
/// caller's stamped connection (`write_as` for create / add / remove,
/// `read_as` for `get_group`; `rotate_key` already did), so `routes/groups.rs`
/// 12 -> 0 and its key is deleted, read off this test's own failure.
/// 244 -> 243 (backlog a0ed0180, ruling R-29): `build_themes_from_corpus` was
/// deleted with the k-means prototype, not converted (`routes/crud.rs`
/// 31 -> 30, keeping sites), read off `the_scanner_is_not_vacuous`'s own
/// failure (`left: 243, right: 244`).
/// 244 -> 243 (rulings R-22 / R-36, backlogs fef24216 / fe3ec493):
/// `propagate_beliefs` loads its CDST seed rows once (`bp_seed_rows`), not once
/// for the auto-mode coverage check and again for the seed, and admits them on
/// a viewer-stamped read (`routes/computation.rs` 7 -> 6), read off
/// `the_unconverted_register_is_exactly_what_was_measured`'s own failure
/// (`recorded 7, measured 6`).
/// Staging union (integration/20261027): the three deltas above from 244 -> 230.
///
/// 230 -> 226 (ruling R-74, migration 183): `get_workflow`'s two reads moved
/// to the caller's stamped read and both post-ingest goal embeds to the
/// system-agent stamp (`routes/workflows.rs` 8 -> 4), read off
/// `the_scanner_is_not_vacuous`'s own failure.
///
/// 226 -> 223 (backlog 1e2315a9): the post-commit embedding stores of
/// `submit_packet` (claim + figure evidence) and `create_claim_core` moved onto
/// the caller's stamp (`routes/submit.rs` 4 -> 2, `routes/claims.rs` 18 -> 17),
/// read off `the_unconverted_register_is_exactly_what_was_measured`'s own
/// failure. No file reached zero.
///
/// 226 -> 225 on its own branch (backlog 08061583): `record_behavioral_execution`'s workflow
/// existence check moved to the caller's stamped read (`routes/workflows.rs`
/// 4 -> 3), read off `the_scanner_is_not_vacuous`'s own failure (`left: 225,
/// right: 226`). No file reached zero.
///
/// 223 -> 222 (staging integration of both entries above): the two moves touch
/// disjoint files (`routes/submit.rs` + `routes/claims.rs` vs `routes/workflows.rs`),
/// so the merged count is 226 - 3 - 1.
///
/// 222 -> 221 (backlog 57917c13, 2026-11-04): `themes_overview` holds a
/// `Viewer` and runs its one read, `ClaimThemeRepository::overview_page`, on
/// the caller's stamped read (`routes/graph.rs` 3 -> 2), confirmed by
/// `the_scanner_is_not_vacuous` passing on the converted tree. No file reached
/// zero.
///
/// 221 -> 211 (HTTP public-only reads, 2026-11-05). Production builds
/// `AppState.db_pool` as `scoped.inner()` on the `epigraph_app` login, and an
/// unstamped `epigraph_app` session there sees 49,407 of 498,171 claims, the
/// public ones: the MCP defect of the same day, on the REST surface. The
/// read-only, viewer-holding handlers moved onto `AppState::read_as`:
/// `routes/graph_query.rs` 1 -> 0 (key deleted), `routes/computation.rs`
/// 6 -> 5, `routes/experiments.rs` 8 -> 4 and `routes/cross_source.rs` 6 -> 2.
/// Pinned on the production pool shape by
/// `epigraph-api/tests/http_public_only_reads.rs`. The files are disjoint from
/// the entry above, so the merged count is 221 - 10, confirmed by this test on
/// the merged tree.
/// 221 -> 220 on its own branch: `set_provenance` holds a `Viewer` and runs every read and
/// write on the caller's stamped transaction, its organization helper on that
/// connection; `routes/provenance.rs` reached zero and its key was DELETED
/// (`HIGH_WATER_FILES` falls by one with it).
///
/// Staging merge (integration/20261109) of both entries above: they are
/// disjoint (`routes/graph_query.rs` and `routes/provenance.rs` both deleted),
/// so the merged count is 221 - 10 - 1 = 210 and the file count 40 - 2 = 38,
/// equal to the `UNCONVERTED` table this test sums.
///
/// 210 -> 207 when `routes/isomorphism.rs` was DELETED (backlog 54db73b5): a
/// removal of never-compiled code, not a conversion, and its key went with it
/// (`HIGH_WATER_FILES` falls by one).
/// 207 -> 206 when `supersede_claim`'s detached factor-count spawn was deleted
/// (backlog 79e1f75d): `routes/versioning.rs` 2 -> 1, the file keeping 1 site.
/// 206 -> 205 when `patch_claim`'s ownership read moved onto the caller's
/// viewer (backlog 4073bbb6): `routes/claims.rs` 17 -> 16.
/// 205 -> 204: `routes/perspective.rs::set_source_reliability` writes on
/// `AppState::write_as` (backlog 0f2f9ddb); the file keeps one site, so the
/// file count does not move.
/// 204 -> 200 on merging backlog f64cf9c6 and 8a168dd6: `create_reasoning_trace`
/// moved its three pool sites onto the caller's `AppState::write_as`
/// transaction (`routes/crud.rs`, keeping sites), and `query_security_events`
/// reads on the caller's `AppState::read_as` (`routes/audit.rs` reached zero
/// and its key was DELETED; `HIGH_WATER_FILES` falls by one with it).
/// 200 -> 198 (backlog 9bef22f3, merged on staging after the line above):
/// `PUT /api/v1/claims/:id/embedding` and `PUT /api/v1/evidence/:id/embedding`
/// were deleted with their handlers; `routes/rag.rs` 2 -> 0, key DELETED.
/// Each side lowered from 204 on its own branch; the merge keeps both drops.
/// 198 -> 197 (backlog dae795f8, merged on staging after the lines above):
/// `promote_staged_edges`'s two one-statement arms became one transaction on
/// the same raw pool, `routes/crud.rs` one site fewer. A merge of two sites,
/// not a conversion.
/// 197 -> 192 on staging batch 4 (backlog batch B37, #895): `routes/conflicts.rs`
/// 10 -> 8, `routes/political.rs` 5 -> 4, and `routes/embeddings.rs` 2 -> 0
/// (key DELETED), each read now on the caller's stamped connection.
/// 192 -> 191 (backlog 01e0b839, #885, merged on staging batch 4):
/// `themes_expand` holds a `Viewer` and runs every read on the caller's
/// stamped read (`routes/graph.rs` 2 -> 1). No file reached zero.
/// 191 -> 187 (backlog fe75ef36, ported from #891): `list_papers` reads its
/// four registry statements on the caller's stamped connection, the one its
/// claim-derived listing already used (`routes/papers.rs` 8 -> 4). No file
/// reached zero.
/// 187 -> 184 (backlog 73d4f7ff): `create_evidence` runs its author-key read,
/// the evidence row and its `DERIVED_FROM` edge on the caller's
/// `AppState::write_as` transaction (`routes/crud.rs` 26 -> 23). Its
/// provenance append stays on the pool. `learn_convention`'s evidence moved
/// onto a stamped transaction too, but its `pool` alias still serves the
/// system-authored claim, so `routes/conventions.rs` keeps its count.
/// 184 -> 182 (backlog 1dea9589): `create_span` writes the span and its
/// `attributed_to` edge on the caller's `AppState::write_as` transaction
/// (`routes/spans.rs` 6 -> 4; `close_span` and `list_spans` keep theirs).
/// 182 -> 181 (backlog 761c2b05; 187 -> 186 on its own branch, staged after
/// 1dea9589): `get_agent` holds a `Viewer` and reads its row and the
/// profile-visibility check on the caller's stamped connection
/// (`routes/agents.rs` 10 -> 9). No file reached zero.
/// 181 -> 176 (backlog 54018ca1, migration 239; 187 -> 182 on its own
/// branch): the key rotate and revoke routes run their reads and the key definers on the caller's stamped
/// transaction (`routes/agent_keys.rs` 6 -> 1, the list read left). No file
/// reached zero.
/// 176 -> 173 (backlog 34864fb5, migration 246; 187 -> 184 on its own
/// branch): `create_paper` writes and reads back on the caller's stamped
/// transaction (`routes/papers.rs` 4 -> 1). No file reached zero.
/// 173 -> 172 (backlog 88cf603b, migration 240; 187 -> 186 on its own
/// branch): `record_behavioral_execution`'s insert moved onto the caller's
/// stamped transaction, because `behavioral_executions` now carries its
/// workflow's tenancy under FORCEd row security (`routes/workflows.rs`
/// 3 -> 2). No file reached zero.
/// 172 -> 170 (backlog 073d24a3; 187 -> 185 on its own branch):
/// `propagate_beliefs` reads its scalar priors and alternative-set classes on
/// the caller's stamped read (`routes/computation.rs` 5 -> 3). No file
/// reached zero.
/// backlog 6492de67 (migration 252; 187 -> 182 on its own branch) moved the
/// same `routes/agent_keys.rs` sites onto the caller's stamped transaction
/// as 54018ca1 above and adds the admin audit row on it: no further change.
/// 170 -> 169 (backlog 74feb76b; 187 -> 186 on its own branch): `assess_claim`
/// runs every read and write on the caller's `AppState::write_as`
/// transaction; `routes/assess.rs` 1 -> 0, key DELETED (`HIGH_WATER_FILES`
/// falls by one with it).
/// 169 -> 165 (backlog b9c4e809; 187 -> 183 on its own branch):
/// `promote_hypothesis` runs its two frame reads, its source-BBA read and
/// every write on ONE transaction from the caller's `AppState::write_as`
/// instead of `state.db_pool.begin()` (`routes/hypothesis.rs` 6 -> 2). No
/// file reached zero.
/// 165 -> 162 (backlog f712db53): the three group membership gates in
/// `routes/claims.rs` (16 -> 13) moved onto the caller's stamped connection.
/// No file reached zero.
/// 162 -> 161 (backlog 7c2a0b36): `patch_claim`'s non-admin branch runs on
/// the caller's `AppState::write_as` transaction instead of
/// `state.db_pool.begin()`, as its admin branch already did
/// (`routes/claims.rs` 13 -> 12). No file reached zero.
/// 161 -> 158 (backlog 52b96600): `compose_subgraphs` reads on the caller's
/// stamped connection; `routes/computation.rs` 3 -> 0, key DELETED
/// (`HIGH_WATER_FILES` falls by one with it).
/// 158 -> 157 (backlog 67c905a3): `routes/clusters.rs::build_from_bridges`
/// moved onto the caller's stamped transaction (`routes/clusters.rs` 1 -> 0,
/// key DELETED).
/// 157 -> 152 (backlog a2d3e945): `update_claim` (PUT /claims/:id) reads its
/// write target through `AppState::read_as` and writes on one
/// `AppState::write_as` transaction (`routes/claims.rs` 12 -> 7). No file
/// reached zero. (Staging 2026-11-25-3: #1101's 158 -> 157 and #1102's
/// 158 -> 153 compose to 152 on the merged tree.)
/// 152 -> 151 (backlog 8fcc36a0): `list_events` reads only the `events`
/// table, and the Rust-side filter of the in-process store it merged
/// (`retain_visible_events`, one `state.db_pool` site) is deleted, not
/// converted (`routes/events.rs` 6 -> 5). No file reached zero.
/// 151 -> 150 (backlog 716288f9): `list_tasks`'s state-and-workflow arm
/// merged into the workflow arm, which applies the state filter in its own
/// query, so the arm's separate `list_by_workflow(&state.db_pool, ..)` call is
/// gone (`routes/tasks.rs` 15 -> 14). Removed, not converted. No file reached
/// zero. (Staging 2026-11-26-2: the PR did not lower this register; its own
/// CI failed on it.)
/// 150 -> 130 (backlog 30c84267): every experiment-loop write
/// (`create_experiment`, `start_experiment`, `submit_results`,
/// `add_measurements`, `analyze_result`) runs on ONE `AppState::write_as`
/// transaction and `list_experiments` reads on the caller's stamped
/// connection; `routes/experiment_loop.rs` 20 -> 0, key DELETED
/// (`HIGH_WATER_FILES` falls by one with it).
/// 130 -> 126 (backlog 30c84267): `add_method` writes its method and
/// capability links on ONE `AppState::write_as` transaction and `find_methods`
/// reads on the caller's stamped connection, both now holding a `Viewer`;
/// `routes/experiments.rs` 4 -> 0, key DELETED (`HIGH_WATER_FILES` falls by
/// one with it).
/// 126 -> 125 (backlog 1c822492; staging 2026-11-27 (2): #1136 measured
/// 150 -> 149 against main, where the base had already lowered this to 126):
/// `learn_convention` writes its convention
/// claim, labels, evidence, trace and structural edges on ONE caller-stamped
/// `AppState::write_as` transaction, authored by the caller and owned by its
/// home group (`routes/conventions.rs` 3 -> 2). No file reached zero.
/// 125 -> 124 (backlog e21530f3): `gap_analysis` searches claims on the
/// caller's stamped read, and the analysis it stores holds claim ids, not
/// claim text (`routes/gaps.rs` 5 -> 4). No file reached zero.
/// 124 -> 121 (backlog 07ef644c): `surface_gaps` runs its analysis lookup,
/// challenges and events on ONE caller-stamped `AppState::write_as`
/// transaction (`routes/gaps.rs` 4 -> 1). No file reached zero.
/// 121 -> 117 (backlog bd13e0e0): the political-monitoring module was deleted
/// from the kernel; `routes/political.rs` 4 -> 0, key DELETED
/// (`HIGH_WATER_FILES` falls by one with it).
/// 117 -> 113 (backlog ec968070): the admin policy writes `record_outcome`,
/// `resolve_challenge` and `decay_sweep` were deleted (`routes/policies.rs`
/// 8 -> 4). No file reached zero.
/// 113 -> 112 (backlog 900c2cb0): the retired `fully_private` create tier took
/// `create_claim_core`'s sealed-submit epoch read off the raw pool
/// (`routes/claims.rs` 7 -> 6). No file reached zero.
/// 112 -> 111 (backlog b8f4cb10): `promote_staged_edges` was deleted with its
/// route (`routes/crud.rs` 23 -> 22). A removal, not a conversion.
/// 111 -> 107 (backlog 34864fb5, migration 405): `list_agents`' label and
/// unfiltered arms read on the caller's stamped connection, since a group
/// author node is shown only to its group (`routes/agents.rs` 9 -> 5). No file
/// reached zero.
/// 107 -> 94 (backlog 95c3f4fc, migration 421): every `record_provenance` row
/// about a record is written on a transaction stamped from the caller's viewer
/// since 421's row security admits it only for
/// a session that reads the record (`routes/agents.rs` 5 -> 4,
/// `routes/claims.rs` 6 -> 4, `routes/crud.rs` 22 -> 17, `routes/edges.rs`
/// 4 -> 0 and `routes/versioning.rs` 1 -> 0, both keys DELETED:
/// `HIGH_WATER_FILES` falls by two with them).
/// 94 -> 88 (backlog d7368e01): `reassign_claim` reads on the caller's
/// `AppState::read_as` connection and writes the claim's theme on its
/// `AppState::write_as` transaction (`routes/crud.rs` 17 -> 11).
/// 88 -> 87 (same backlog): `assign_unthemed` runs each batch on the caller's
/// `AppState::write_as` transaction (`routes/crud.rs` 11 -> 10).
/// 87 -> 86 (same backlog): `forget_convention` holds no pool alias; the truth
/// update of a public convention joins its `AppState::write_as` transaction
/// (`routes/conventions.rs` 2 -> 1).
/// 86 -> 72 (backlog a9ef44ac): the task routes were deleted; `routes/tasks.rs`
/// 14 -> 0, key DELETED (`HIGH_WATER_FILES` falls by one with it).
/// 72 -> 68 (same backlog): the span routes were deleted; `routes/spans.rs`
/// 4 -> 0, key DELETED (`HIGH_WATER_FILES` falls by one with it).
/// 68 -> 67 (same backlog): the gap routes were deleted; `routes/gaps.rs`
/// 1 -> 0, key DELETED (`HIGH_WATER_FILES` falls by one with it).
/// 67 -> 66 (same backlog): `GET /api/v1/policies/network` was deleted
/// (`routes/policies.rs` 4 -> 3). No file reached zero.
/// 66 -> 58 (backlog 30c84267): `resolve_conflict`, `store_counterfactuals`,
/// `get_counterfactuals`, `list_learning_events` and `silence_check` hold a
/// `Viewer` and run on the caller's stamped connection
/// (`routes/conflicts.rs` 8 -> 0, key DELETED: `HIGH_WATER_FILES` falls by one
/// with it).
/// 58 -> 55 (backlog 30c84267): the three activity handlers hold a `Viewer`;
/// the writes run on `AppState::write_as` and the read on the caller's stamped
/// connection (`routes/activities.rs` 3 -> 0, key DELETED: `HIGH_WATER_FILES`
/// falls by one with it).
/// 55 -> 54 (backlog 82d84fc9): the cluster `overview` holds a `Viewer` and
/// recomputes its aggregates on the caller's `AppState::read_as` connection
/// (`routes/graph.rs` 1 -> 0, key DELETED: `HIGH_WATER_FILES` falls by one).
/// 54 -> 53 (backlog d7368e01): `share_skill` reads the workflow and writes its
/// copy on the caller's `AppState::write_as` transaction
/// (`routes/conventions.rs` 1 -> 0, key DELETED: `HIGH_WATER_FILES` falls by
/// one with it).
/// 53 -> 52 (backlog 2e64b8a2): `create_hypothesis` reads its VOI neighborhood
/// on the claim's stamped transaction.
/// 52 -> 50 (backlog 02b9337d): `get_agent_timeline` reads both halves on
/// `AppState::read_as` (`routes/timeline.rs` 2 -> 0, its key deleted).
/// 50 -> 48 (backlog ea506ff9): the theme centroid recompute left the server
/// for a CLI (`routes/crud.rs` 10 -> 8). A removal, not a conversion.
/// 48 -> 38: `update_agent` (`routes/agents.rs` 4 -> 2), `create_community`
/// (`routes/community.rs` 2 -> 1), `update_evidence`, `upsert_cluster`,
/// `assign_claim_to_frame` (`routes/crud.rs` 8 -> 2) and `create_perspective`
/// (`routes/perspective.rs` 1 -> 0, key DELETED: `HIGH_WATER_FILES` falls by
/// one with it) each write on one `AppState::write_as` transaction.
/// 38 -> 36 (backlog 75d6dd3c): `create_analysis` writes on the caller's
/// stamped transactions (`routes/crud.rs` 2 -> 0, key DELETED:
/// `HIGH_WATER_FILES` falls by one with it).
/// 36 -> 35 (backlog 02962931): `revoke_claim_signature` runs on the caller's
/// `AppState::write_as` transaction (`routes/revoke_signature.rs` 1 -> 0, key
/// DELETED: `HIGH_WATER_FILES` falls by one with it).
const HIGH_WATER: usize = 35;
/// Companion ceiling on the file count. See [`HIGH_WATER`].
///
/// Shard 4 converted 19 sites and did NOT move this: none of its three files
/// reached zero, so no key was deleted. A shard whose site count falls without
/// this moving is the ordinary case, not a sign it forgot to lower something.
///
/// Conversion shard 5 is the first to move it since PR-29: `routes/structural.rs`
/// and `routes/graph_neighborhood.rs` both reached zero and their keys were
/// DELETED, so 46 -> 44. Both integers here are what `measure()` reported on the
/// converted tree, read off `the_scanner_is_not_vacuous`'s own failure, rather
/// than 372 and 46 less the sites this shard believed it had converted.
///
/// Conversion shard 6 did NOT move it, and that is the expected outcome rather
/// than an omission: none of its six files reached zero, so no key was deleted.
/// Its 25 sites came off `HIGH_WATER` alone, 355 -> 330 — again read off
/// `the_scanner_is_not_vacuous`'s own failure on the converted tree, not derived
/// by subtracting the count the shard believed it had converted.
///
/// Conversion shard 7 did not move it either, for the same reason: its eight
/// files all retain sites, the smallest residual being `routes/challenge.rs` at
/// 2. Its 27 sites came off `HIGH_WATER` alone, 330 -> 303, and BOTH integers
/// were read off `measure()`'s own failure output with these two constants
/// temporarily set to 1 — never by subtracting the count the shard believed it
/// had converted, which is the method every shard since 5 has used and the one
/// that catches a miscount.
///
/// The workflow-ingest executor conversion did not move it either:
/// `routes/workflows.rs` falls 30 -> 27 and keeps 27 sites, so no key is
/// deleted. Its three sites came off `HIGH_WATER` alone, 303 -> 300, read off
/// `the_scanner_is_not_vacuous`'s own failure on the converted tree. The
/// DS-substrate conversion in the same branch took it 27 -> 25 and `HIGH_WATER`
/// 300 -> 298, by the same method and for the same reason: the file keeps 25
/// sites, so no key is deleted. Unit E's authority fix took it 25 -> 24 and
/// `HIGH_WATER` 298 -> 297, the file keeping 24 sites. Batch F's community
/// membership fix took `routes/community.rs` 3 -> 2 and `HIGH_WATER` 297 ->
/// 296, the file keeping 2 sites, read off `the_scanner_is_not_vacuous`'s own
/// failure on the converted tree. Batch H6 took `routes/versioning.rs` 8 -> 7
/// and `routes/workflows.rs` 24 -> 23 (the two write-path authorization reads
/// moved onto `AppState::read_as`), so `HIGH_WATER` 296 -> 294 with both files
/// keeping sites, read off the same failure (`left: 294, right: 296`). Its
/// `PATCH /claims/:id/labels` sibling took `routes/claims.rs` 21 -> 20, so
/// `HIGH_WATER` 294 -> 293, the file keeping 20 sites. The batch H-a review's
/// success-over-nothing routes moved their writes onto
/// `AppState::write_as` transactions: `routes/versioning.rs` 7 -> 4
/// (supersede), `routes/workflows.rs` 23 -> 15 (deprecate_workflow,
/// report_outcome), `routes/computation.rs` 10 -> 8 (bp/propagate's apply) and
/// `routes/crud.rs` 36 -> 31 (themes/create-with-centroid), so `HIGH_WATER`
/// 293 -> 275 with every file keeping sites, read off this test's own failure
/// on the converted tree. Dropping `PATCH /claims/:id/labels`' author-stamp
/// arm removed its `Viewer::resolve(&state.db_pool, ..)`: `routes/claims.rs`
/// 20 -> 19, `HIGH_WATER` 275 -> 274.
/// Batch W10 (migration 117) moved `mark_duplicate`'s dedup onto a
/// caller-stamped transaction and both cascades onto the maintenance
/// connection: `routes/versioning.rs` 4 -> 2, `HIGH_WATER` 274 -> 272, the file
/// keeping 2 sites, read off `the_scanner_is_not_vacuous`'s own failure.
/// Batch W12b (migration 120) moved the HTTP edge write handlers onto
/// caller-stamped transactions: `routes/edges.rs` 10 -> 5, `HIGH_WATER` 272 ->
/// 267, the file keeping 5 post-commit side-effect sites, read off
/// `the_unconverted_register_is_exactly_what_was_measured`'s own failure
/// (`recorded 10, measured 5`).
/// 44 -> 43 when `routes/reasoning.rs` reached zero (see [`HIGH_WATER`]).
/// 43 -> 42 when `routes/entities.rs` reached zero (backlog 850dcc61).
/// 42 -> 41 when `routes/challenge.rs` reached zero (backlog 2f2eeaea).
/// 41 -> 40 when `routes/groups.rs` reached zero (backlog 323773fe).
/// 40 -> 39 when `routes/graph_query.rs` reached zero (HTTP public-only reads).
/// 39 -> 38 when `routes/provenance.rs` reached zero (`set_provenance` on the
/// caller's stamped transaction; merged with the line above on staging).
/// 38 -> 37 when `routes/isomorphism.rs` was deleted (see [`HIGH_WATER`]).
/// 37 -> 36 when `routes/audit.rs` reached zero (backlog 8a168dd6).
/// 36 -> 35 when `routes/rag.rs` reached zero (backlog 9bef22f3, merged on
/// staging after the line above).
/// 35 -> 34 when `routes/embeddings.rs` reached zero (backlog batch B37).
/// 34 -> 33 when `routes/assess.rs` reached zero (backlog 74feb76b).
/// 33 -> 32 when `routes/computation.rs` reached zero (backlog 52b96600).
/// 32 -> 31 when `routes/clusters.rs` reached zero (backlog 67c905a3).
/// 31 -> 30 when `routes/experiment_loop.rs` reached zero (backlog 30c84267).
/// 30 -> 29 when `routes/experiments.rs` reached zero (backlog 30c84267).
/// 29 -> 28 when `routes/political.rs` was deleted (backlog bd13e0e0).
/// 28 -> 26 when `routes/edges.rs` and `routes/versioning.rs` reached zero
/// (backlog 95c3f4fc).
/// 26 -> 23 when `routes/tasks.rs`, `routes/spans.rs` and `routes/gaps.rs`
/// were deleted (backlog a9ef44ac).
/// 23 -> 22 when `routes/conflicts.rs` reached zero (backlog 30c84267).
/// 22 -> 21 when `routes/activities.rs` reached zero (backlog 30c84267).
/// 21 -> 20 when `routes/graph.rs` reached zero (backlog 82d84fc9).
/// 20 -> 19 when `routes/conventions.rs` reached zero (backlog d7368e01).
/// 19 -> 18 when `routes/timeline.rs` reached zero (backlog 02b9337d).
/// 18 -> 17 when `routes/perspective.rs` reached zero.
/// 17 -> 16 when `routes/crud.rs` reached zero (backlog 75d6dd3c).
/// 16 -> 15 when `routes/revoke_signature.rs` reached zero (backlog 02962931).
const HIGH_WATER_FILES: usize = 15;

/// The seeded ratchet: per-file counts of sites still reaching the raw pool.
///
/// 293 sites across 44 files as of this commit. Lower an entry when a shard
/// converts sites; delete the key when it reaches zero.
const UNCONVERTED: &[(&str, usize)] = &[
    ("routes/admin.rs", 4),
    ("routes/agent_keys.rs", 1),
    // 9 -> 5 (backlog 34864fb5, migration 405): `list_agents`' label and
    // unfiltered arms (rows and counts) read on the caller's stamped connection.
    // 5 -> 4 (backlog 95c3f4fc, migration 421): `update_agent`'s provenance
    // row is written on a transaction stamped from the caller's viewer.
    // 4 -> 2: `update_agent`'s read and write run on `AppState::write_as`.
    ("routes/agents.rs", 2),
    // `routes/assess.rs` was 1 and is GONE (backlog 74feb76b): `assess_claim`
    // reads and writes on one `AppState::write_as` transaction.
    // `routes/audit.rs` was 1 and is GONE, not zeroed (backlog 8a168dd6):
    // `query_security_events` reads on `AppState::read_as` with the caller's
    // viewer.
    // 17 before this PR. Shard 4 converted the FOURTEEN read-only handlers onto
    // `AppState::read_as`. The row SURVIVES at 3 rather than being deleted, and
    // the remainder is a class rather than a leftover: `create_frame`,
    // `submit_evidence` and `refine_frame` each WRITE through their alias. Every
    // site in this file is one handler-level `let pool = &state.db_pool;`, so
    // those three cannot be split off the reads beside them without splitting
    // the handler, and `read_as` is documented read-only — see that file's
    // module doc for why routing a write through it compiles and then discards
    // the write. Their owner is `ScopedPool::begin_as` plus 16b's write gate.
    ("routes/belief.rs", 3),
    // `routes/challenge.rs` was 2 and is GONE: ruling R-CH1 resolved
    // `D-PR16-claim-authorship-is-not-a-credential`, and `submit_challenge`
    // (backlog 2f2eeaea) now writes its challenge and its event on one
    // `AppState::write_as` transaction.
    // 25 before conversion shard 7, which moved `get_claim`, `list_claims`,
    // `list_claim_evidence` and `list_by_labels` onto
    // `AppState::read_as`. FOUR, not six: `get_claim` and `list_claims` each
    // hold a SECOND site that is declined at SITE level rather than handler
    // level — a `GroupMembershipRepository::is_member` authorization gate that
    // completes before any content read begins. The argument is written at the
    // site in that file, and it is the first decline in this series whose
    // blocker is the site and not the handler. The remaining NINETEEN sit in
    // write handlers — `create_claim` (9), `update_claim` (6), `patch_claim`
    // (2), `update_labels` (2) — which with those two gates is 21. (An earlier
    // draft of this comment said "seventeen" and did not close the arithmetic
    // against the row it annotates.) Batch H6 took `update_labels` 2 -> 1: its
    // owner read moved onto `AppState::read_as` and its write onto
    // `ScopedPool::begin_as`. The one site it keeps is the admin arm's
    // `Viewer::resolve(&state.db_pool, author)`, a membership read through the
    // SECURITY DEFINER `epigraph_live_memberships` — the same call
    // `ViewerExtractor` makes on the same pool. 20, the row below.
    // 19 before the operator-binding delta review, which moved `create_claim`'s
    // claim transaction onto `AppState::begin_claim_write` (stamped).
    // 18 -> 17 (backlog 1e2315a9): `create_claim_core`'s post-commit embedding
    // UPDATE moved off `state.db_pool` onto `AppState::store_claim_embedding_as`
    // (the caller's stamp). Read off this test's own failure (`recorded 18,
    // measured 17`).
    // 17 -> 16 (backlog 4073bbb6): `patch_claim`'s ownership read moved off
    // `state.db_pool` onto `AppState::read_as` (`ClaimRepository::write_target_of`
    // through the caller's viewer), as `update_labels`'s did in batch H6.
    // 16 -> 13 (backlog f712db53): the three group membership gates
    // (`get_claim`, `list_claims` and `create_claim_core`'s sealed submit)
    // moved off `state.db_pool` onto the caller's stamped connection
    // (`GroupMembershipRepository::is_member_conn`), the only shape in which
    // migration 236's principal-bound live-membership definer answers on the
    // application role. The SITE-level decline described above is retired.
    // 13 -> 12 (backlog 7c2a0b36): `patch_claim`'s non-admin write moved off
    // `state.db_pool.begin()` onto `AppState::write_as`, the transaction its
    // admin branch already used.
    // 12 -> 7 (backlog a2d3e945): `update_claim` (PUT /claims/:id) reads its
    // write target through `AppState::read_as` and runs its truth, trace,
    // embedding and properties writes on one `AppState::write_as` transaction;
    // its provenance append stays on the pool.
    // 7 -> 6 (backlog 900c2cb0): the retired `fully_private` create tier took
    // `create_claim_core`'s sealed-submit epoch read
    // (`GroupKeyEpochRepository::get_current_epoch(&state.db_pool, ..)`) with
    // it. Read off this test's own failure (`recorded 7, measured 6`).
    // 6 -> 4 (backlog 95c3f4fc, migration 421): `create_claim_core`'s and
    // `update_claim`'s provenance rows are written on a transaction stamped
    // from the caller's viewer.
    ("routes/claims.rs", 4),
    // `routes/claims_query.rs` was 5 and is GONE, not zeroed: PR-28, conversion
    // shard 2, moved all five onto `AppState::read_as`. Same rule as
    // `routes/lineage.rs` below — `measure()` only ever emits non-zero entries,
    // so a `0` row could never be satisfied.
    // `routes/clusters.rs` was 1 and is GONE (backlog 67c905a3):
    // `build_from_bridges` runs its reads and writes on one transaction from
    // the caller's `AppState::write_as` instead of `state.db_pool`.
    // 3 before batch F. `remove_member` no longer touches `state.db_pool` at
    // all: both membership writes run on a transaction stamped from the
    // caller's viewer (`routes/community.rs::membership_tx`), because migration
    // 106's definer takes the actor from the stamped principal. The one that
    // remains is `add_member`'s existence checks; `create_community` runs on
    // `AppState::write_as`.
    ("routes/community.rs", 1),
    // `routes/computation.rs` was 15 and is GONE, not zeroed. Shard 4
    // converted its four read-only handlers; `propagate_beliefs` followed
    // (backlog 073d24a3, finding F-SHARD4-A2). 3 -> 0, key DELETED (backlog
    // 52b96600, finding F-SHARD4-A1): `compose_subgraphs` takes a `Viewer`
    // and runs its two neighborhood walks and its belief read on ONE
    // `AppState::read_as` connection, through repo fns that splice it.
    // `routes/conflicts.rs` was 12 and is GONE, not zeroed. `classify_conflict`
    // was the pilot conversion onto `AppState::read_as` (see
    // `epigraph-api/tests/scoped_read_is_fail_closed.rs`); the last 8 sites
    // followed (backlog 30c84267). Pinned by
    // `epigraph-api/tests/activity_conflict_routes_app_role.rs`.
    // 5 before conversion shard 5, which moved `list_contexts`, `get_context`,
    // `list_active_contexts` and `frame_contexts` onto `AppState::read_as`. The
    // one that remains is `create_context`, which WRITES through its alias:
    // `read_as` is documented read-only, `ScopedRead::commit` is not called by
    // `Drop`, and under `SessionGucMode::Transaction` a write routed through it
    // is rolled back while still type-checking. Its owner is
    // `ScopedPool::begin_as` plus `Viewer::splice_write`, and
    // `ContextRepository::create` takes no `Viewer` at all.
    ("routes/context.rs", 1),
    // 4 before conversion shard 7, which moved `list_skills` onto
    // `AppState::read_as` through the same `WorkflowRepository::list` widening
    // that serves `routes/workflows.rs::list_workflows` — one signature change
    // for two converted sites in two files. 3 -> 2 (backlog 1c822492):
    // `learn_convention` writes every row on the caller's `AppState::write_as`
    // transaction and holds no `pool` alias. 2 -> 0 (backlog d7368e01): nor
    // do `forget_convention` and `share_skill`, so the key is GONE, not zeroed.
    // 7 until U012 (concurrent match-candidate decides), which removed the
    // promote arm's own `EdgeRepository::create_symmetric_if_absent(&state.db_pool, …)`:
    // the edge is now written inside `MatchCandidateRepo::promote_if_pending`,
    // on the same transaction as the status flip, through the repo's own pool.
    // The rest of this note is the measurement that held the count at 7.
    //
    // UNCHANGED at 7, and that is a measurement rather than an omission.
    // Conversion shard 5 was sized to include this file (4 of its 7 sites were
    // classified as convertible reads) and then measured it site by site. Three
    // of the seven construct `MatchCandidateRepo::new(state.db_pool.clone())`,
    // which takes an OWNED `PgPool` and stores it; `read_as` yields a borrowed
    // `ScopedRead<'_>` that cannot be cloned into one, and giving that repo a
    // connection-taking form is a cross-crate signature change reaching
    // `epigraph-mcp`, `epigraph-engine`'s matching pipeline and an
    // `epigraph-cli` binary -- not an executor swap. [6 -> 2, 2026-11-05: that
    // premise no longer holds for the reads. `MatchCandidateRepo` gained
    // executor-taking `list_conn`, `list_for_claim_conn` and
    // `corroborates_edges_for_claim_conn` (the `&self` forms delegate, so the
    // MCP and engine callers are untouched), and the two read-only handlers
    // `get_cross_source_matches` and `list_candidates` moved onto ONE
    // `AppState::read_as` each. The 2 that remain are `decide_candidate`,
    // which writes. The rest of this note is the earlier measurement.] One of those three is also
    // WRITE-BEARING (`set_status`, and a `retire` that opens its own
    // transaction). The remaining four sites are individually swappable, but
    // each shares a handler with one that is not, so converting them would
    // produce a handler whose statements run on two different connections: the
    // `read_as` doc's own stated hazard, and the disposition shard 4 already
    // took when `routes/computation.rs` offered the same choice. Whole handlers
    // or nothing.
    ("routes/cross_source.rs", 2),
    // 40 before conversion shard 7, which moved the four read-only
    // `ClaimThemeRepository` handlers (`get_boundary_claims`,
    // `get_split_candidates`, `get_distant_claims`, `get_theme_embeddings`) onto
    // `AppState::read_as`. Every one of the thirty-six that remain sits in a
    // WRITE handler; this is the densest write-blocked file in the series.
    // 31 -> 30: `build_themes_from_corpus` (the k-means bootstrap, a corpus-wide
    // write on `state.db_pool`) was deleted with the prototype, backlog
    // a0ed0180. A removal, not a conversion.
    // 30 -> 27 (backlog f64cf9c6): `create_reasoning_trace` writes its author
    // key read, the trace and its `HAS_TRACE` edge on one `AppState::write_as`
    // transaction. Its provenance append stays on the pool, as every
    // `record_provenance` call does.
    // 27 -> 26 (backlog dae795f8): `promote_staged_edges`'s two arms (one
    // `&state.db_pool` each) became one transaction begun on it. Still the raw
    // pool, so not a conversion.
    // 26 -> 23 (backlog 73d4f7ff): `create_evidence` writes its author-key
    // read, the evidence and its `DERIVED_FROM` edge on one
    // `AppState::write_as` transaction; its provenance append stays on the pool.
    // 23 -> 22 (backlog b8f4cb10): `promote_staged_edges` and its raw-pool
    // transaction were deleted with `POST /api/v1/edges-staging/promote`. A
    // removal, not a conversion.
    // 22 -> 17 (backlog 95c3f4fc, migration 421): the provenance rows of
    // `create_evidence`, `update_evidence`, `create_reasoning_trace`,
    // `upsert_cluster` and `assign_claim_to_frame` are written on a
    // transaction stamped from the caller's viewer. `create_analysis`'s stayed
    // on the pool until 472 gave `analyses` its conclusions' tenancy.
    // 17 -> 10 (backlog d7368e01): `reassign_claim` (6 sites) and
    // `assign_unthemed` (1) run on the caller's stamped connections.
    // 10 -> 8 (backlog ea506ff9): `recompute_centroids` reads nothing now; the
    // recompute is a CLI on the maintenance login.
    // 8 -> 2: `update_evidence` (1), `upsert_cluster` (3) and
    // `assign_claim_to_frame` (2) each run on one `AppState::write_as`
    // transaction.
    // 2 -> 0 (backlog 75d6dd3c, migration 472): `create_analysis` writes the
    // analysis and its ledger row on transactions stamped from the caller's
    // viewer, so `routes/crud.rs` is GONE, not zeroed.
    // `routes/edges.rs` was 4 and is GONE (backlog 95c3f4fc, migration 421):
    // the provenance rows of `create_edge`, `delete_edge`, `patch_edge` and
    // `relate_claims`, the last post-commit side effects on the raw pool, are
    // written on a transaction stamped from the caller's viewer.
    // `routes/entities.rs` was 8 and is GONE, not zeroed. Conversion shard 7
    // took 5 (`entity_neighborhood` 2, category A; `query_triples` 3, filed C by
    // PR #460 on the handler's verb but measured as a read). Backlog 850dcc61
    // took the last 3, the writes `create_entity`, `batch_create_mentions` and
    // `batch_create_triples`: each now runs on ONE `AppState::write_as`
    // transaction, and the two batches authorize every target claim through the
    // caller's viewer before their first insert.
    // 6 -> 5 (backlog 8fcc36a0): `list_events` no longer merges an in-process
    // store, so its `retain_visible_events` call on `state.db_pool` is gone with
    // it. Removed, not converted; the DO-NOT-CONVERT hold above stands.
    ("routes/events.rs", 5),
    // `routes/experiment_loop.rs` was 20 and is GONE (backlog 30c84267): its
    // five write handlers each run on ONE `AppState::write_as` transaction and
    // `list_experiments` reads on the caller's stamped connection.
    // `routes/experiments.rs` was 4 and is GONE (backlog 30c84267; 8 -> 4 by
    // the HTTP public-only reads of 2026-11-05): `add_method` writes on
    // `AppState::write_as` and `find_methods` reads on `AppState::read_as`,
    // both now holding a `Viewer`.
    // `routes/gaps.rs` was 1 and is GONE: the gap routes were deleted
    // (backlog a9ef44ac).
    // `routes/graph.rs` was 4 and is GONE, not zeroed: `expand` (conversion
    // shard 7), `themes_overview` (backlog 57917c13), `themes_expand` (backlog
    // 01e0b839) and last `overview` (backlog 82d84fc9, 1 -> 0) each hold a
    // `Viewer` and read through `AppState::read_as`.
    // `routes/graph_neighborhood.rs` was 2 and is GONE, not zeroed: conversion
    // shard 5 moved `expand` and `claim_compound_neighborhood` onto
    // `AppState::read_as`. It is one of TWO rows that shard deleted; see
    // `routes/structural.rs` below.
    //
    // Two things this deletion does NOT mean, stated so the row's absence is
    // not over-read. (1) `expand`'s first statement probes
    // `graph_neighborhoods` / `graph_cluster_runs`; measured at migration head
    // 92, row-level security is OFF on both and neither carries a policy, so
    // stamping that connection narrows nothing. The stamp is for the `claims` /
    // `edges` / `claim_neighborhood_membership` reads that follow. (2) The seven
    // inline edge/membership aggregates in this file stayed viewer-less in the
    // statement at conversion; backlog batch B08 later moved the four edge
    // statements into `GraphViewRepository` with the edge predicate
    // (`F-edges-unfiltered`), and conversion neither closed nor worsened it. What DID change beyond the counter is that
    // `compound_response` and `atomic_response` moved from `pool: &PgPool` to
    // `&mut PgConnection`, so they also leave the `&PgPool`-parameter blind-spot
    // enumeration in this file's module doc.
    //
    // `routes/graph_query.rs` was 1 and is GONE, not zeroed (HTTP public-only
    // reads, 2026-11-05): `execute_graph_query`'s `let pool = &state.db_pool;`
    // alias, spent on the node selection and the subgraph load, became ONE
    // `AppState::read_as`, and the load moved to `load_subgraph_conn`.
    // 11 before the operator-binding delta review, which moved
    // `create_hypothesis`'s claim INSERT onto `AppState::begin_claim_write`;
    // 6 since its VOI cache moved onto that same stamped transaction (round 4
    // COR-R4-3); 2 since `promote_hypothesis` runs on the caller's
    // `AppState::write_as` transaction (backlog b9c4e809); 1 since the VOI
    // neighborhood is read on the claim's stamped transaction (backlog
    // 2e64b8a2): the personal-group lookup is what remains.
    ("routes/hypothesis.rs", 1),
    // `routes/isomorphism.rs` was 3 and is GONE, not converted: the file was
    // DELETED with the `episcience` cargo feature that gated it (backlog
    // 54db73b5). It imported a crate that is not a dependency, so it was never
    // compiled and its three sites never ran.
    // `routes/lineage.rs` was 7 and is GONE, not zeroed: PR-26, the first
    // conversion shard, moved all seven onto `AppState::read_as`. `measure()`
    // only ever emits non-zero entries, so a `0` row could never be satisfied.
    //
    // `routes/methods.rs` was 2 and is GONE, not zeroed: PR-29, conversion shard
    // 3, moved both onto `AppState::read_as`. It is one of THREE rows that shard
    // deleted — see `routes/search.rs` and `routes/voids.rs` below — which is
    // what makes it the first multi-file shard in the series.
    //
    // `routes/papers.rs` was 8. Shard 4 measured it and converted nothing:
    // two of the eight sites write, and neither handler held a `Viewer`.
    // Backlog fe75ef36 / b7354adc then gave `GET /api/v1/papers` per-viewer
    // fields (authors, claim count, ingests), so `list_papers` took a
    // `ViewerExtractor`, and its four registry reads moved onto the same
    // `AppState::read_as` connection. The four that remained were
    // `create_paper`'s, two of them writes; migration 246 (backlog 34864fb5)
    // gave `papers` row security, so `create_paper` now writes and reads back
    // on the caller's stamped transaction (`begin_claim_write`). The one that
    // remains is its `default_decl_for_author_pool(&state.db_pool, ..)`, the
    // home-group resolution every claim-writing handler makes on the pool.
    ("routes/papers.rs", 1),
    // `routes/perspective.rs` was 5 and is GONE: its reads run on
    // `AppState::read_as` and its two writes on `AppState::write_as`.
    // 9 before the operator-binding delta review, which moved
    // `create_challenge`'s transaction onto `AppState::begin_claim_write`, and
    // 8 before backlog ec968070 deleted the admin `record_outcome` (1),
    // `resolve_challenge` (2) and `decay_sweep` (1) writes, and 4 before
    // backlog a9ef44ac deleted `list_network_policies` (1).
    ("routes/policies.rs", 3),
    // `routes/political.rs` was 4 and is GONE, not zeroed: backlog bd13e0e0
    // deleted the political-monitoring module from the kernel (its last four
    // sites were `list_techniques`, `list_coalitions` and the two `create_*`
    // writers). `epistemic_profile` moved to `routes/agents.rs` (a1dd9225) on
    // its `read_as` connection and adds no site there.
    // `routes/rag.rs` was 2 and is GONE, not zeroed: backlog 9bef22f3 deleted
    // its two writers, `generate_claim_embedding` and
    // `generate_evidence_embedding` (the `PUT …/embedding` routes).
    // `routes/reasoning.rs` was 1 and is GONE, not zeroed: `analyze`'s edge
    // loader moved onto `AppState::read_as` and
    // `EdgeRepository::claim_edges_for_reasoning` ({EDGE_VISIBILITY:e}), and the
    // handler took a `ViewerExtractor`. Pinned by
    // `epigraph-api/tests/reasoning_analyze_scoped_read.rs`.
    // `routes/revoke_signature.rs` was 1 and is GONE, not zeroed (backlog
    // 02962931): the revocation runs on `AppState::write_as` through migration
    // 443's `epigraph_revoke_claim_signature`.
    // `routes/search.rs` was 6 and is GONE, not zeroed: PR-29, conversion shard
    // 3. Two of the six were inline `sqlx::query*` statements in the handler
    // rather than repo calls; both kept their SQL where it was and changed only
    // the executor, so `viewer_route_table_lint.rs::UNCOMPENSATED_INLINE_READS`
    // still records `("search.rs", 1)` and must not be lowered.
    // `routes/spans.rs` was 4 and is GONE, not zeroed: backlog a9ef44ac
    // deleted the span routes.
    // `routes/structural.rs` was 1 and is GONE, not zeroed: conversion shard 5
    // moved `get_structural_features`'s single alias -- which fanned into NINE
    // sequential `StructuralRepository` round-trips -- onto `AppState::read_as`.
    // It is one of TWO rows that shard deleted; see `routes/graph_neighborhood.rs`
    // above, whose two sites also reached zero, and which additionally left the
    // `&PgPool`-parameter blind-spot list in this file's module doc.
    // 4 -> 2 (backlog 1e2315a9): `submit_packet`'s post-commit claim and
    // figure-evidence embedding UPDATEs moved off `state.db_pool` onto the
    // caller's stamp (`AppState::store_claim_embedding_as` /
    // `store_evidence_embedding_as`). The two that remain are
    // `validate_packet`'s signer-key read and `persist_packet`'s `pool` alias
    // (its agent-existence and dedup reads). Read off this test's own failure
    // (`recorded 4, measured 2`).
    ("routes/submit.rs", 2),
    // `routes/tasks.rs` was 14 and is GONE, not zeroed: backlog a9ef44ac
    // deleted the task routes.
    // `routes/timeline.rs` was 2 and is GONE (backlog 02b9337d).
    // 9 before conversion shard 7, which moved `claim_history` onto
    // `AppState::read_as`. Of the eight that remain, six are `supersede_claim`
    // and two `mark_duplicate` — both write. One of the six is additionally
    // blocked at SITE level: `let pool = state.db_pool.clone()` is moved into a
    // detached `tokio::spawn`, which a `ScopedRead<'_>` borrowed from
    // `AppState` cannot outlive.
    //
    // 8 -> 7 (batch H6): `supersede_claim`'s ownership read
    // (`SELECT agent_id FROM claims WHERE id = $1`) moved onto
    // `AppState::read_as` + `ClaimRepository::get_by_id` with the caller's
    // viewer (F-write-authz-reads-unfiltered). Five `supersede_claim` sites and
    // two `mark_duplicate` sites remain, all write. Read off this test's
    // failure output.
    //
    // 4 -> 2 (batch W10, migration 117): `mark_duplicate`'s dedup moved onto a
    // transaction stamped with the caller's viewer (`AppState::write_as`), and
    // both cascades moved onto the maintenance connection
    // (`AppState::admin_cascade_session`). What remains is `supersede_claim`'s
    // detached factor-query spawn and `mark_duplicate`'s best-effort provenance
    // append. Read off this test's failure output.
    //
    // 2 -> 1 (backlog 79e1f75d): that detached factor-query spawn only logged a
    // count and is DELETED, not converted.
    //
    // 1 -> GONE (backlog 95c3f4fc, migration 421): `mark_duplicate`'s
    // best-effort provenance append runs on a transaction stamped from the
    // caller's viewer.
    // `routes/voids.rs` was 3 and is GONE, not zeroed: PR-29, conversion shard 3,
    // moved all three onto `AppState::read_as` across its two handlers.
    // NOT exempt, and the decision is deliberate: a webhook subscription is
    // owned by the principal that registered it, so these three are ordinary
    // authenticated CRUD, not a pre-auth receiver.
    ("routes/webhooks.rs", 3),
    // 40 before conversion shard 7, which moved `search_workflows` (6 sites),
    // `find_workflow_hierarchical` (3) and `list_workflows` (1) onto
    // `AppState::read_as` — the densest conversion in that shard. Of the thirty
    // that remain, twenty-eight sit in WRITE handlers (`store_workflow`,
    // `report_outcome`, `deprecate_workflow`, `report_hierarchical_outcome`,
    // `ingest_workflow`, `record_behavioral_execution`, `evolve_step`,
    // `add_step`, `delete_step`) and two in `get_workflow`, a routed GET that
    // holds no `Viewer` at all — the same no-Viewer class shard 6 declined in
    // `routes/agents.rs`.
    //
    // 30 -> 27: the workflow-ingest executor conversion moved `POST /workflows`,
    // `POST /workflows/ingest`, `POST /workflows/steps` and
    // `/workflows/steps/delete` off `state.db_pool` and onto a transaction
    // stamped from the `workflow-ingest-system` agent's viewer
    // (`begin_system_ingest_stamped_tx` in that file). FOUR call sites became
    // THREE removals because the new helper reads `state.db_pool` once itself,
    // to resolve that agent's write authority — a read the SECURITY DEFINER
    // `epigraph_live_memberships` makes non-blind on an unstamped session, which
    // is exactly why it is the bootstrap and cannot be stamped.
    //
    // 27 -> 25: the DS-substrate conversion then moved `auto_wire_inserted_edges`
    // — the post-ingest edge-factor wiring for BOTH ingest handlers — onto its own
    // system-agent-stamped transaction, so its two `&state.db_pool` sites went
    // with it. Both counts were read off this test's own failure output rather than
    // derived by subtraction, which is the method every shard since 5 has used.
    //
    // 25 -> 24: the bootstrap read named above no longer takes `state.db_pool`.
    // `system_agent_write_authority` now takes the `ScopedPool`, because deciding
    // whether it may provision needs a PRINCIPAL-stamped read of the agent's own
    // revoked memberships (the first revision minted on an empty live set and
    // revived a revoked admin). Read off this test's failure output.
    //
    // 24 -> 23 (batch H6): `deprecate_workflow`'s existence gate moved onto
    // `AppState::read_as` + `ClaimRepository::get_by_id_with_labels` with the
    // caller's viewer (F-write-authz-reads-unfiltered). Read off this test's
    // failure output.
    //
    // 15 -> 14 (operator binding, round 2): REST `evolve_step` takes the
    // caller's `ViewerExtractor` and authors as its principal, so its
    // `Viewer::resolve(&state.db_pool, ..)` of an OAuth client row id is gone.
    // Read off this test's failure output.
    //
    // 14 -> 12 (backlog 5ce88457): the post-commit claim-embedding `UPDATE` in
    // `store_workflow` and `ingest_workflow` ran on `state.db_pool`, which row
    // security refused for every system-owned claim while the route still
    // answered 200. Both now go through `embed_inserted_workflow_claims`, which
    // stores on a system-agent-stamped transaction. This ratchet had kept the
    // two sites as allowed count, which is how the refusal stayed hidden. Read
    // off this test's failure output (`recorded 14, measured 12`).
    //
    // 12 -> 9 (U033, 2026-10-13): `report_hierarchical_outcome`'s four
    // `state.db_pool` statements (metadata read, counter UPDATE, step lookup,
    // step-row inserts) now run on ONE `state.db_pool.begin()` transaction, so
    // a refused step row rolls the counters back. A plain transaction: neither
    // `workflows` nor `behavioral_executions` has row security. Read off this
    // test's failure output (`recorded 12, measured 9`).
    //
    // 9 -> 8: that `state.db_pool.begin()` became `AppState::write_as` with
    // the caller's viewer. The two writes still need no stamp; the step lookup
    // does, or row security hides every group-private step from the group's
    // own members. Read off this test's failure output (`recorded 9, measured
    // 8`).
    // 8 -> 4 (ruling R-74, migration 183): `get_workflow`'s two reads moved to
    // the caller's stamped read, and both post-commit goal embeds to the
    // system-agent stamp (`store_workflow_goal_embedding`).
    // 4 -> 3 (backlog 08061583): `record_behavioral_execution`'s workflow
    // existence check moved to the caller's stamped read.
    // 3 -> 2 (backlog 88cf603b, migration 240): its insert followed, onto the
    // caller's stamped transaction: `behavioral_executions` now has row
    // security keyed on its workflow's tenancy.
    ("routes/workflows.rs", 2),
];

/// Repo root. `CARGO_MANIFEST_DIR` is `crates/epigraph-db`; two parents up is
/// the workspace root. Same derivation as `no_unmaintained_dsn.rs`.
fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("crates/epigraph-db has two ancestors")
        .to_path_buf()
}

fn collect(root: &Path, out: &mut Vec<PathBuf>) {
    if root.is_file() {
        out.push(root.to_path_buf());
        return;
    }
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            collect(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// Lines that are not whole-line comments.
fn code_lines(src: &str) -> impl Iterator<Item = (usize, &str)> {
    src.lines()
        .enumerate()
        .filter(|(_, l)| !l.trim_start().starts_with("//"))
}

/// Sites in `src` that reach the raw pool, ignoring commented-out ones.
fn count_sites(src: &str) -> usize {
    code_lines(src)
        .map(|(_, l)| l.matches(NEEDLE).count())
        .sum()
}

/// Every scanned file, keyed repo-relative to [`SCAN_ROOT`], with its site
/// count. Only non-zero entries, which is why a `0` in [`UNCONVERTED`] can
/// never be satisfied.
fn measure() -> BTreeMap<String, usize> {
    let root = repo_root().join(SCAN_ROOT);
    let mut files = Vec::new();
    collect(&root, &mut files);
    files.sort();

    let mut out = BTreeMap::new();
    for path in &files {
        let src = std::fs::read_to_string(path).expect("read source");
        let n = count_sites(&src);
        if n > 0 {
            let rel = path
                .strip_prefix(&root)
                .unwrap_or(path)
                .to_string_lossy()
                .replace('\\', "/");
            out.insert(rel, n);
        }
    }
    out
}

fn exempt_names() -> BTreeSet<&'static str> {
    EXEMPT.iter().map(|(f, _, _)| *f).collect()
}

/// The scan must actually read the tree it claims to. A silently-empty scan is
/// how a ratchet certifies a codebase it never opened.
#[test]
fn the_scan_root_resolves_and_is_not_empty() {
    let root = repo_root().join(SCAN_ROOT);
    assert!(
        root.is_dir(),
        "scan root {SCAN_ROOT} does not exist at {}",
        root.display()
    );
    let mut files = Vec::new();
    collect(&root, &mut files);
    assert!(
        files.len() > 80,
        "expected >80 .rs files under {SCAN_ROOT}; found {}",
        files.len()
    );
    // A floor for a broken needle, not a count: >40 until deleting three
    // legacy agent-framework route files took the tree from 41 files to 38
    // (backlog a9ef44ac); conversions lowered it further (backlog 30c84267).
    // The exact-match test below still checks every key.
    let measured = measure();
    // 19 files once `routes/conventions.rs` left (backlog d7368e01), so the floor is
    // 15; it only has to catch a scan that broke.
    assert!(
        measured.len() > 15,
        "expected >15 files to carry at least one {NEEDLE} site; found {}. \
         A scanner that suddenly finds almost nothing has broken, not been fixed.",
        measured.len()
    );
}

/// The ratchet proper: every file's remaining site count is exactly what was
/// recorded, and no unexempted file has appeared.
#[test]
fn the_unconverted_register_is_exactly_what_was_measured() {
    let measured = measure();
    let exempt = exempt_names();
    let expected: BTreeMap<&str, usize> = UNCONVERTED.iter().copied().collect();

    let actual: BTreeMap<&str, usize> = measured
        .iter()
        .filter(|(f, _)| !exempt.contains(f.as_str()))
        .map(|(f, n)| (f.as_str(), *n))
        .collect();

    let mut findings = Vec::new();

    for (file, n) in &actual {
        match expected.get(file) {
            None => findings.push(format!(
                "  {file}: {n} site(s) reaching the raw pool, and the file is in NEITHER register.\n    \
                 Convert them onto `AppState::read_as`, or — if the file is genuinely \
                 pre-authentication, boot/observability, or a detached task — add an \
                 `{MARKER} <reason>` comment at the top of the file AND an entry with the same \
                 reason in EXEMPT."
            )),
            Some(e) if e != n => findings.push(format!(
                "  {file}: recorded {e}, measured {n}.\n    {}",
                if n < e {
                    "FEWER than recorded — a conversion landed without lowering this table. \
                     Lower it in the same commit (and REMOVE the key if it reached zero); the \
                     table is how a reviewer sees what the shard actually converted."
                } else {
                    "MORE than recorded — a new unscoped read was added to a file that was \
                     already being converted. That is the regression this ratchet exists to stop."
                }
            )),
            Some(_) => {}
        }
    }

    for (file, e) in &expected {
        if !actual.contains_key(file) {
            findings.push(format!(
                "  {file}: recorded {e} site(s), measured NONE.\n    \
                 The file is fully converted — DELETE the key rather than setting it to 0. \
                 `measure()` only ever emits non-zero entries, so a 0 row can never be satisfied."
            ));
        }
    }

    assert!(
        findings.is_empty(),
        "the unscoped-pool register is out of date. {} finding(s):\n{}",
        findings.len(),
        findings.join("\n")
    );
}

/// The exemption set is exactly what was reviewed — in both directions.
#[test]
fn the_exemption_set_is_exactly_what_was_reviewed() {
    let root = repo_root().join(SCAN_ROOT);
    let measured = measure();

    for (name, recorded, reason) in EXEMPT {
        let path = root.join(name);
        assert!(
            path.exists(),
            "EXEMPT names {name}, which does not exist under {SCAN_ROOT}"
        );
        assert!(
            reason.len() > 80,
            "the exemption for {name} is {} chars. A REASON is required, not a label: state what \
             the sites do and why no Viewer can exist there.",
            reason.len()
        );
        let src = std::fs::read_to_string(&path).expect("read exempt file");
        assert!(
            src.contains(MARKER),
            "{name} is in EXEMPT but carries no `{MARKER}` comment. The table records the \
             decision; the marker is what a reader of the code finds. Both are required. (The \
             table is authoritative for the WORDING; the marker is a pointer to it.)"
        );

        // And it must still NEED the exemption.
        let measured_here = measured.get(*name).copied().unwrap_or(0);
        assert!(
            measured_here > 0,
            "{name} is listed in EXEMPT but no longer reaches the raw pool. Delete the entry and \
             the `{MARKER}` comment: an exemption list that outlives its subjects stops being a \
             list of decisions and becomes a list of nobody-checked."
        );

        // ...at exactly the reviewed size. Membership alone would let an exempt
        // file grow without limit, and these are the surfaces where a new
        // unscoped statement is most dangerous.
        assert_eq!(
            measured_here,
            *recorded,
            "{name} is exempt at {recorded} site(s) but measures {measured_here}. {}",
            if measured_here > *recorded {
                "A NEW unscoped site was added to an exempt file. The file-level reason does not \
                 automatically cover it: re-read the reason, confirm it still holds for the new \
                 site, and raise the count in the same commit."
            } else {
                "Sites were REMOVED from an exempt file. Lower the count here in the same commit — \
                 and if it reached zero, delete the entry and the marker."
            }
        );
    }

    // The reverse direction: a file carrying the marker must be in the table,
    // or the marker becomes a comment anyone can type to silence the lint.
    let mut files = Vec::new();
    collect(&root, &mut files);
    let exempt = exempt_names();
    for path in &files {
        let src = std::fs::read_to_string(path).expect("read source");
        if !src.contains(MARKER) {
            continue;
        }
        let rel = path
            .strip_prefix(&root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        assert!(
            exempt.contains(rel.as_str()),
            "{rel} carries an `{MARKER}` comment but has no entry in EXEMPT. An in-file marker \
             alone must not exempt anything, or the lint is self-service."
        );
    }
}

/// Calibration. A green run must mean "there is nothing", not "the scanner
/// found nothing".
#[test]
fn the_scanner_is_not_vacuous() {
    // It fires on the real spellings.
    for sample in [
        "    let c = Repo::get(&state.db_pool, id).await?;",
        "        .fetch_one(&state.db_pool)",
        "    let pool = state.db_pool.clone();",
        "        Repo::list(&self.db_pool).await",
    ] {
        assert_eq!(count_sites(sample), 1, "the scanner must detect: {sample}");
    }

    // Two on one line are two sites, or a compound expression would under-count.
    assert_eq!(
        count_sites("    f(&state.db_pool, &state.db_pool);"),
        2,
        "each occurrence on a line is its own site"
    );

    // It ignores whole-line comments, or every doc reference would be a finding.
    for commented in [
        "    // let c = Repo::get(&state.db_pool, id).await?;",
        "//! reads `state.db_pool` directly",
    ] {
        assert_eq!(
            count_sites(commented),
            0,
            "a whole-line comment must not be scanned: {commented}"
        );
    }

    // The exemption marker is not itself a site, and does not suppress one on
    // another line — file-level exemption is what suppresses (see module doc).
    assert_eq!(
        count_sites(&format!("// {MARKER} pre-auth by definition")),
        0
    );

    // And the totals are the ones the module doc quotes, so the prose cannot
    // drift from the tables.
    let recorded: usize = UNCONVERTED.iter().map(|(_, n)| n).sum();
    assert_eq!(
        recorded, HIGH_WATER,
        "the seeded total changed; update the module documentation too"
    );
    assert_eq!(
        UNCONVERTED.len(),
        HIGH_WATER_FILES,
        "the seeded file count changed; update the module documentation too"
    );
}

/// The ratchet may only turn one way.
///
/// [`the_unconverted_register_is_exactly_what_was_measured`] asserts exact
/// equality, which fails identically on growth and on shrink and is therefore
/// accuracy rather than monotonicity: a future author could raise a row and its
/// total together and stay green. This test measures the tree directly and
/// refuses any total above the ceiling, so growth cannot be absorbed by editing
/// the table.
#[test]
fn the_register_can_only_shrink() {
    let exempt = exempt_names();
    let measured = measure();
    let total: usize = measured
        .iter()
        .filter(|(f, _)| !exempt.contains(f.as_str()))
        .map(|(_, n)| *n)
        .sum();
    let files = measured
        .keys()
        .filter(|f| !exempt.contains(f.as_str()))
        .count();

    assert!(
        total <= HIGH_WATER,
        "{total} unexempted sites reach the raw pool, above the high-water mark of {HIGH_WATER}. \
         This constant is never to be raised: the conversion is meant to shrink this number, and \
         a shard that needs a new unscoped read needs an exemption with a reason, not a bigger \
         ceiling."
    );
    assert!(
        files <= HIGH_WATER_FILES,
        "{files} unexempted files reach the raw pool, above the high-water mark of \
         {HIGH_WATER_FILES}. A NEW file reaching the raw pool is a new surface, not a bigger \
         number — convert it or exempt it with a reason."
    );
}
