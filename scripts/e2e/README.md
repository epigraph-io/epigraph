# MCP write-path e2e harness

Runs the **real `epigraph-mcp-full` binary** over a unix socket, as the **real
least-privilege role**, against a **throwaway database**, and reports what the
database actually holds afterwards.

It exists because the unit suite structurally cannot see the defects this branch
is about. `#[sqlx::test]` connects as `epigraph` — superuser, `BYPASSRLS`, owner
of every protected table — so an arm shaped *"the write now succeeds"* passes
identically on a tree where the write is refused. These scripts reach a role with
`rolbypassrls = false`, which is the only way a `42501` can be observed at all.

Every figure quoted in this branch's commit messages came from here. Committing
the harness is what makes those figures re-runnable instead of quoted: a previous
generation of this same evidence was already irreproducible, and `run-e2e.sh` had
referenced `set-config.sh` since it was authored while that file did not exist on
disk.

## Required environment

Nothing in this directory contains a credential. Both DSNs come from the
environment, and every script refuses with a usage message when either is unset.

| Variable | Required | What it is |
|---|---|---|
| `E2E_SU_DSN` | yes | Superuser DSN with DDL rights on the throwaway database — used for migrations, the CONFIG B policy replay, `TRUNCATE`, and the row counts that are the verdict. |
| `E2E_APP_DSN` | yes | The least-privilege DSN the server connects as. **`rolbypassrls` MUST be `false`** or every arm is vacuous. |
| `OPENAI_API_KEY` | for the D1 arm | `probe-embed.sh` **refuses to run without it**: with no key the embedder fails *before touching the database*, so `embedding IS NOT NULL` would measure the absence of a key rather than the presence of a write. The other scripts treat the embedder as best-effort. |
| `E2E_AGENT_KEY` | no | 32-byte hex Ed25519 seed for the server's own agent. Defaults to a deliberately public throwaway seed. |
| `E2E_UNAUTH_WRITES` | no | **Empty by default.** The unauthenticated (`--allow-unauthenticated-http`) listener is read-only and public-only for its callers (batch HTTP-id), and backlog 1646c653 REMOVED the `--allow-unauthenticated-writes` opt-in: a binary that removed it refuses to start when it is passed. So every probe that writes (`run-e2e.sh`, `probe-tools.sh`, `probe-embed.sh`, `probe-workflow.sh`, `probe-unit-e.sh`, `probe-batch-h.sh`) runs its write arms on an **authenticated (`--jwt-secret`) listener** as a bearer for a writer agent of the run's own (`auth-lib.sh`, below); only the arms that measure the unauthenticated listener (`probe-batch-h.sh unauth_listener`, `probe-httpid.sh unauth`) start one. Set `E2E_UNAUTH_WRITES=--allow-unauthenticated-writes` only to run an OLD binary (the BASE side of an a/b run) as it was measured before the removal: the write listener is then the unauthenticated one with that flag, and no bearer is sent. |
| `E2E_OPERATOR_BIN` | for `probe-httpid.sh retired`'s CLI half | An `epigraph-operator` binary. Without it that arm records the link with raw SQL and skips the re-own step. |

> **`E2E_AGENT_KEY` is a parameter for a reason.** An earlier revision of these
> scripts inlined a `--agent-key` value that is the **live production**
> `epigraph-mcp-http.service` / `epigraph-mcp-auth.service` signing key. Never
> point this at a real deployment's key.

Both DSNs must name an **explicit port on the test cluster** (5433 on the
reference host). Every script sources `dsn-guard.sh` first, which refuses a DSN
with no port, on port 5432 (the production cluster), or with no host before
any `psql` or server start, and passes the DSN's port to every `psql` call as
`-p` and its host as `-h` (a `?host=/socket/dir` query parameter is honoured
for the unix-socket form). Before
that guard the scripts ignored the DSN's port, so the superuser half
(migrations, policy replay, `TRUNCATE`) went to libpq's default, 5432, unless
the caller also exported `PGPORT`. The host had the same defect one field
over, and outlived the port fix: every `psql` call hard-coded `-h 127.0.0.1`, so
a DSN naming another host (a container network, a CI service host) had its
verdict queries run against whatever listened on loopback while the server
binary wrote to the host the DSN named.
The parsers and the refusal rule live in `dsn-lib.sh` (which `dsn-guard.sh`
sources before it runs the guard), and `test-dsn-guard.sh` tests them on
synthetic DSNs; CI's lint job runs it.

The database must be migrated `001 → head` from empty and its name should end in
`_test`. `epigraph_db_repo_test` will **not** work: it has no tenancy migrations
and fails closed at 060.

```bash
export E2E_SU_DSN='postgres://<su>:<pw>@127.0.0.1:5433/epigraph_e2e_test'
export E2E_APP_DSN='postgres://<app_login>:<pw>@127.0.0.1:5433/epigraph_e2e_test'
```

`<app_login>` is a login in `epigraph_app` made the way docs/deploy.md
(section 2, step 4) makes the API's: `LOGIN ... INHERIT IN ROLE
epigraph_app`, then `ALTER ROLE <app_login> SET role = 'epigraph_app'`. Not
`epigraph_app` itself: migration 231 makes that role NOLOGIN, and roles are
cluster-wide, so once ANY database on the test cluster is migrated to 231 an
`epigraph_app` DSN is refused (`role "epigraph_app" is not permitted to log
in`), and a migration run while a harness session is logged in as it refuses
instead.

## The two schema configurations

The whole harness turns on the difference between them.

* **CONFIG A** — the clean public migration series, `001 → head`, and nothing
  else. This is what a fresh install gets, and what production becomes after the
  R3 remediation.
* **CONFIG B** — A *plus* the three orphan `PERMISSIVE` `*_privacy` policies
  (`claims`, `evidence`, `edges`) and the two helper functions they call,
  replayed verbatim from production. **This is what production runs today.**

`set-config.sh a|b` switches between them. The orphan policies are `FOR ALL
USING (…)` with no explicit `WITH CHECK`, so PostgreSQL reuses `USING` as the
check — and the predicate reads `app.group_id`, a GUC namespace nothing in this
codebase sets. It returns `NULL`, the check degenerates to `TRUE`, and that is
precisely why production admits writes a clean schema refuses.

## Scripts

| Script | What it measures |
|---|---|
| `run-e2e.sh <binary> [label]` | `submit_claim` / `memorize` / `link_epistemic`, then row counts. The baseline "does the write path work at all" pass. |
| `probe-tools.sh <binary> <label> <a\|b>` | `challenge_claim`, `update_with_evidence`, `submit_ds_evidence`, `update_labels`. Every arm hangs off a claim authored by the server's own agent. |
| `probe-embed.sh <binary> <label> <a\|b>` | The `McpEmbedder::embed_and_store` callers that embed **executor-authored** claims (`store_workflow`, `add_step`) — the arms that distinguish *stamped* from *stamped from the right author*. |
| `probe-workflow.sh <binary> <label> <a\|b\|b2a>` | `deprecate_workflow` and `report_workflow_outcome` on their own populations, hierarchical **and** legacy-flat, in both ownership shapes. |
| `probe-unit-e.sh <binary> <label> <a\|b>` | The R3 gate's remaining tools: `ingest_workflow` (with level-3 atoms), `improve_workflow_hierarchy`, `delete_step`, `link_epistemic`'s belief wiring, `consolidate_claims` (own and foreign sources), `ingest_document_inline` (fresh, re-ingest, converged-foreign-atom) and `ingest_document_spine`, plus the authority arms: the synchronous ingest PREFLIGHT, and a REVOKED / READER ingest-system membership that must not be revived or promoted. Also the REGISTER arm the residual-register reasons cite, and the REVIEW arms: plan order under one transaction (`report_workflow_outcome` attribution), a SECOND `store_workflow` without truncating, transactional event timestamps, a hidden axis frame inside the DS transaction, and a server agent revoked in its PERSONAL group but live in a team group (warm session, fresh MCP session, and a restarted process — each asserted PASS/FAIL: refused, still revoked, +0 claims). Batch F adds the RECALL arm (#493): a recall by a revoked principal must leave it revoked, and a live member's recall must still answer. Batch G-b adds the CHUNKED arm: `ingest_document_spine` for chapter 1, 3 and 3 again must leave one `processed_by` stamp per chapter (`:ch1`, `:ch3`), and `check_already_ingested` must read `:ch3` true and `:ch2` false. |
| `probe-batch-h.sh <binary> <label> <a\|b> [arm ...]` | The arms that need **group-private** rows, which no other script seeds: `patch_claim`, the five edge tools, `resolve_backlog_item` (public and private basis, plus an injected mid-call refusal), `submit_claim`'s DS wiring (plus an injected BBA refusal), `supersede_claim`, `theme_cluster` (removed: refused as an unknown tool, a pre-existing theme untouched), and the three maintenance tools under operator decision D9 (the binary refuses to start with `MAINTENANCE_DATABASE_URL` set to the app login or to `E2E_MAINT_DSN`; with it unset, including a bypass-capable APPLICATION DSN, the tools answer MOVED), plus `maint_auth`: the same tools over authenticated HTTP (`--jwt-secret`, secret random per run) with a `claims:write` and a `claims:admin` bearer; `caller_auth` (batch H-b): a caller that is not the server's signer authors, owns and signs its own claims, writes its own and is refused a foreign one, and a `claims:admin` bearer with a live client grant writes a foreign one through the AUDITED ADMIN PATH (audit row, admin as principal) while one without the grant is refused; `op_http`: the operator's bearer on its linked agent's claims; and the review revision's `review_http` (the H3 lineage takeover, the workflow admin arm with and without a client grant, a teammate's `update_labels`, a forged perspective owner / event actor, a stranger's `patch_edge`, `set_source_reliability` over nothing), `unauth_listener` (the production socket's injected `claims:admin` context on foreign rows) and `cascade` (a supersede whose downstream includes a claim the caller cannot write; since batch W10 the cascade is administrative, reported deferred on a request process and applied by the replay timer). Every case runs on an OWN-group row, which a correctly stamped write must land, and a FOREIGN-group row, which must fail loudly and write nothing on config A. Needs `jq`. |
| `probe-http-labels.sh <server binary> <label> <a\|b>` | **HTTP**: `PATCH /api/v1/claims/:id/labels` on the real `epigraph-api` `server` binary, connected as `E2E_APP_DSN`, with HS256 tokens minted per run under a random secret. Callers OWNER / ADMIN (`claims:admin`) / PEER / RADMIN (`claims:admin`, a READER of the team group) / NOGRANT (`claims:admin` in the token, no client grant) against own-public, own-private, another agent's public, foreign-private, world-owned and team rows. Prints the status, whether the label is on the row and the claim's `claims.admin_write` audit count, read back through the SU DSN. Also `PATCH /api/v1/claims/:id` (labels + properties) for owner / admin / no-grant admin / peer, with the audit count and the recorded principal. ADMIN and RADMIN carry an `oauth_clients` grant, which the audited admin path re-checks. Needs `python3`. |
| `probe-http-writes.sh <server binary> <label> <a\|b> [arm ...]` | **HTTP**: the claim writers batch H-a stamped — `supersede`, `DELETE /workflows/:id` and `/workflows/:id/outcome` on legacy flat workflow claims, `bp/propagate` with `apply_updates`, `themes/create-with-centroid` — for an owner, an admin and a peer, printing the status AND the rows read back (is_current, truth, counters, executions, BetP, themes). Needs `python3`. Starts the server with `EPIGRAPH_BP_APPLY=on`: BP apply is retired and a default server answers the `propagate` arm with 409. |
| `probe-httpid.sh <binary> <label> <a\|b> [arm ...]` | Batch HTTP-id: WHO an HTTP MCP write is authored as. `oauth`: a HUMAN principal (client_type `human`, the consent flow's shape) on an authenticated listener writes `submit_claim` / `memorize` / `update_with_evidence` and retires its own backlog item. `unauth`: the principal-less listener's writes, a `claims:admin` tool, a read and an attempt on the human's item; then, on an OLD binary whose `--help` still lists it, the same with `--allow-unauthenticated-writes`, and on a binary that removed it (backlog 1646c653) that the flag refuses to start, naming `--jwt-secret`. `retired`: a FORMER shared signer (two principals through one key) link-retired to the human: 107's retire, 116's attested retire (through `epigraph-operator link-retired --attest-shared-signer` when `E2E_OPERATOR_BIN` is set), then the human retiring the signer's items over HTTP on a fresh key, re-owning them first where the schema requires it. `startup`: both listener kinds on a link-retired key. The bearer is hand-minted with `/oauth/token`'s claim shape; the mint path is not exercised. |
| `probe-operator.sh <binary> <label> <a\|b>` | OP-AUTHOR (batch H-b): an agent linked on the SU DSN and restarted on the APP DSN authors a stdio `submit_claim` owned by its operator's group, DS-wired and embedded. Every model carries a per-run nonce (agents and links survive TRUNCATE). And the stdio operator self-link's two REFUSALS through the real binary (migrations 105 + 107): `--operator-id` on the least-privilege DSN must exit non-zero with the EXECUTE-grant text and write no link or membership (OP-APP); an operator whose own personal-group row is only revoked must refuse with `RVK01` and stay revoked (OP-RVK01); a live operator on the same DSN must link (OP-LIVE, the calibration). The transport refusal, the HTTP listener's linked-signer refusal and the no-revival restart are `operator_startup_gate_test.rs`'s. OP-RVK01 and OP-LIVE run the server on `E2E_SU_DSN`, because the link function is EXECUTE-able by a maintenance or superuser login only. |
| `probe-visibility-acts.sh <mcp binary> <server binary> <label>` | Share and publicize (`docs/tenancy/share-with-team.md`) through BOTH real servers at once on `E2E_APP_DSN`, one per-run HS256 secret, claims written and moved through the servers. GATE: only a registered person's own sign-in moves a claim (an unregistered person, an agent client's token naming the person, an operated agent on its own stdio server and a dead delegation are refused, nothing moves). SHARE: a teammate cannot open the claim before and can after. HOLD: sealed evidence, a rejected proposal, a reader who would lose access. PUBLISH. TWICE: two simultaneous shares, one audit record. PREVIEW: a call that does not say `dry_run` changes nothing. HISTORY: earlier versions go along, the returned `undo` brings them all back, `hull: false`, a version in another team, a version the caller cannot read. Every arm holds checks. Needs `python3` and a pgvector the `server` binary accepts (0.8.0 or newer); does not truncate. |
| `probe-elevation-no-authenticator.sh <API base URL> <ticket id>` | **Browser** (elevation plan EL-14, DESIGN §10 check 7): the REAL ceremony page of a live, unasserted elevation ticket, opened in headless Chromium by `elevation-no-authenticator.mjs` (Playwright) with a virtual authenticator holding NO credential (NOAUTH-EMPTY) and with no authenticator at all (NOAUTH-NONE). Each arm passes only when the page ends "Not elevated:", sends nothing to `/assert`, and the ticket read back through the SU DSN is still unasserted with no session. Needs a running `server` binary configured with a relying party at that origin, `node` and the `playwright` package with Chromium. **Not yet run against a deployed build**: the protocol-level negatives (no, garbage and foreign assertions) are in `epigraph-api/tests/elevation_ceremony.rs`. |
| `probe-atlas-latency.sh <report dir> [small\|full\|N]` | **Atlas latency gate at staging scale** (backlog W12 824ac5ac, design §6). Unlike the scripts above it needs no `E2E_*` DSN and is given no server binary (the kernel harness builds and starts its own for the fresh-process arm): it runs the two Rust harnesses in `--release` against `DATABASE_URL` (a throwaway Postgres the harness may create databases on; refused like any DSN here when it names no port, port 5432 or no host). KERNEL: `epigraph-api/tests/atlas_latency_gate.rs` at `full` scale by default (210 themes, about 366k claims, 13,860 levels): p50/p95 per level type (root, group, leaf, switch, claim_leaf, themes, maps), warm, cold and fresh-process cold, against the kernel's share (120 ms warm, 420 ms cold; 450 ms for the page-load routes), plus its red-on-regression test. BFF: `services/explorer/tests/atlas_latency.rs` (gzip, br and 304 against the 30 ms share). BROWSER, only with `ATLAS_LATENCY_BROWSER=1`: `atlas-latency-browser.mjs` against the Explorer's `--atlas-fixture-preview`, want-to-drawn per level type against the 50 ms client allowance (needs `node` and `playwright` or `playwright-core`; `ATLAS_BROWSER_EXECUTABLE` may name a system Chrome). JSON reports land in `<report dir>`; one `ATLAS-LATENCY-<arm> PASS\|FAIL` line each. The per-PR CI runs the same kernel and BFF tests at `small` scale (24 themes) in debug. Cold is measured in-process (a fresh pool, server and client per sample) and on a fresh process (backlog 01d7e2ff: one `server` binary per sample, `ATLAS_LATENCY_PROCESS_SAMPLES` per type, 8 here and 3 per PR, its first request timed against the cold budget; start-up is reported in `process_start`, not gated). The fresh process logs in as a throwaway NOSUPERUSER member of `epigraph_app`, so `DATABASE_URL` must also be allowed to create roles and the cluster must accept password logins. |
| `embed-verdict.sh` | How many committed claims carry a vector. |
| `drive.sh <binary> <label> <a\|b>` | `set-config` + `run-e2e` + the embedding verdict, in one call. |
| `set-config.sh a\|b` | Switches the schema configuration. Reads `helper.sql` and `fn2.sql`. |
| `auth-lib.sh` (sourced) | The write listener the probes share (backlog dcfec6b6): `e2e_auth_init` makes a per-run HS256 secret (memory and the server's environment only, never disk or an argv), a WRITER agent with its personal group, and a `claims:read,claims:write,edges:write,evidence:write` bearer for it (`E2E_AUTH`, curl arguments); `e2e_writer_exec` starts the server with that secret and no unauthenticated flag; `e2e_mint` / `e2e_new_agent` make further callers. Each run's writer is a fresh agent, so a probe's "own" rows are that caller's, read back off a write as before (README trap 1). |
| `probe-lib.sh` (sourced) | Checks that fail the run: `e2e_check` / `e2e_check_like` print one PASS or FAIL line, `e2e_finish` exits 1 on any FAIL. And `e2e_register_human`: migration 122 links an agent only to a REGISTERED human operator. `probe-operator.sh` (all arms), `probe-httpid.sh` (`oauth`, `retired`, `startup`), `probe-batch-h.sh` (`op_http`, `review_http`'s workflow half, `cascade`) and `probe-http-labels.sh` hold checks. Every other arm still prints rows for a reader to compare with its "(expect ...)" text, and exits 0 whatever they say. |
| `test-auth-lib.sh` | Self-test of `auth-lib.sh`, of the six probes' use of it, and of `probe-lib.sh` (CI runs it): no database, no network. |

`probe-workflow.sh`'s `b2a` mode **seeds on B, then drops the orphan policies and
measures on A**. That is the R3 remediation itself.

It used to be the only mode that could answer anything about the workflow tools,
because on a clean series `store_workflow` was *itself* refused (`new row
violates row-level security policy for table "claims"`, from the pool-bound
ingest executor), leaving nothing to deprecate and every downstream arm vacuous
by absence. **That is fixed**: the ingest executor now takes a connection stamped
from the CALLER's own viewer (workflow writes are made as the caller, into a
group it writes, private to that group unless the call declares
`{"visibility":"public","owner_group_id":G}`; they were written as the
`workflow-ingest-system` agent before), so mode `a` seeds successfully and is
the primary mode. The old refusal is what mode `a` now regression-tests —
run it against a binary built before the conversion and it reproduces verbatim,
which is how the fixed and unfixed binaries are distinguished.

## Comparing two binaries

The load-bearing shape is *same config, same database, only the binary differs*:

```bash
cargo build -p epigraph-mcp --bin epigraph-mcp-full
cp "$CARGO_TARGET_DIR/debug/epigraph-mcp-full" /tmp/mcp-FIXED
git stash            # or revert the hunk under test
cargo build -p epigraph-mcp --bin epigraph-mcp-full
cp "$CARGO_TARGET_DIR/debug/epigraph-mcp-full" /tmp/mcp-BASE
git stash pop

./scripts/e2e/probe-workflow.sh /tmp/mcp-BASE  baseA b2a
./scripts/e2e/probe-workflow.sh /tmp/mcp-FIXED fixA  b2a
```

All scripts take **advisory lock `918273645`** for their whole run, because they
`TRUNCATE` a shared database and then count rows: two concurrent runs corrupt each
other's verdict, and one truncating while the other counts looks exactly like "the
write path is broken". The lock is load-bearing, not hygiene.

## Traps these scripts have already fallen into

Each was a measured false result, not a hypothetical. They are documented at the
site that hit them; they are collected here because they generalise.

1. **`agents.display_name = 'mcp-agent'` is not unique.** Every run with a
   different `--agent-key` mints another row with that display name (14 of them on
   the shared database at the time of writing). Identifying "the server's own
   agent" by display name picks an arbitrary previous run's agent, and seeding an
   "own group" fixture into it yields a `42501` that looks exactly like the defect
   under investigation. `probe-workflow.sh` reads `claims.agent_id` back off a
   `submit_claim` instead, which cannot drift.
2. **`deprecate_workflow` is polymorphic over its id.** It passes one UUID to both
   `ClaimRepository::deprecate_claim` and `WorkflowRepository::set_truth_value`,
   and those ids come from different derivations. If the id is not a claim id,
   `deprecate_claim` matches **zero rows**, no error is raised, and the tool
   reports success — indistinguishable from "the write was allowed". Read
   `probe-workflow.sh`'s IDENTITY CHECK before any verdict beneath it.
3. **The step-claim label is `workflow_step`, with an underscore.** An earlier
   `probe-embed.sh` asked for `workflow-step`; it matched nothing, every count
   read `0`, and the D1 verdict was vacuous while looking like a measurement.
4. **An absent `OPENAI_API_KEY` makes every embedding arm vacuous.** The embedder
   fails before it reaches the database, so `embedding IS NULL` says nothing about
   the write path. `probe-embed.sh` hard-refuses rather than reporting it.
5. **Every probe TRUNCATEs first, which hides collisions that span runs.**
   A probe that asserts "tool X succeeds" on a truncated database says nothing
   about the second call. This trap hid a real bug: `store_workflow`'s constant
   `"Body"` phase was hashed with plain `content_hash`, so the SECOND workflow
   ever written collided on `uq_claims_content_hash_agent` ("Duplicate entity
   already exists") — on main and in production too — while no probe saw it,
   because each run started from an empty `claims` table and wrote one
   workflow. Commit 3c921b69's acceptance matrix reported `store_workflow` as
   "ingested 4" on both configs, and that was the FIRST workflow only. Backlog
   6178a205 fixed it: workflow thesis/phase/step rows now store
   `compound_content_hash(blake3(text), canonical_name)` (as the document
   builder's structural rows do) and carry a `content_hash_scope` marker, so
   `verify_claim` still reports a tampered pre-fix plain-hash row as
   `mismatch` (`crates/epigraph-mcp/tests/store_workflow_hash_scope.rs`). The
   STORE_WORKFLOW TWICE arm of `probe-unit-e.sh` keeps measuring the second
   call: PASS is now `isError:false` with a positive claims/workflows delta.
6. **One transaction means one `NOW()`.** Since the Unit E conversions a whole
   workflow plan (every claim, every `executes` edge, every `claim.created`
   event) shares one `created_at`. Any ordering keyed on `created_at` over
   rows one walk wrote is an ordering by the tiebreak. The PLAN ORDER arm is
   the measurement; a probe that checks order must also check that the
   timestamps actually tie, or it passes vacuously.
7. **A baseline binary must come from its OWN target dir.** Building an extracted
   copy of the same workspace (`git archive <ref> | tar -x`) with the same
   `CARGO_TARGET_DIR` is unsafe: cargo hashes path packages relative to the
   workspace root, the extracted files carry OLD mtimes, and cargo reports
   `Finished` without compiling and hands back the OTHER tree's binary. MEASURED —
   a "main" binary built that way embedded the worktree's paths. Build the
   baseline with a separate `CARGO_TARGET_DIR`, and check
   `strings <binary> | grep crates/epigraph-engine` names the tree you meant.

## Measured: batch H-a (the R3 prerequisites) at the revised tip

Every script in this directory was run on both configurations with the revised
tip's binaries, built in one worktree, and with the pushed tip before the
revision (`80398b7a`). Test cluster only, as a role with `rolbypassrls = false`.
**drive, probe-tools, probe-embed, probe-workflow (a, b, b2a) and probe-unit-e
produced the same verdicts and row counts for both binaries.** Their only
differences are log lines and run-to-run noise (agent and frame counts, a
similarity of 0.9999995 vs 1.0, and which revoked-membership warning a run
logged, which depends on agent rows that `TRUNCATE` does not clear).

The tables below are the discriminating scripts. "own" = the server agent's (or
the HTTP owner's) personal group; "foreign" = a group it is not in. Row counts
are the database's, not the response's. **Bold** = a success-over-nothing or
partial-state shape the R3 gate forbids, or an authority leak.

### MCP (`probe-batch-h.sh`, all arms)

| tool / case | A before (`a3fbc4ce`, or the hunk reverted) | A tip | B tip |
|---|---|---|---|
| patch_claim own public / own private | ERR 42501 / ERR not found | OK / OK | OK / OK |
| patch_claim foreign private / foreign public | ERR / ERR | ERR not found / ERR 42501, 0 rows | ERR not found / OK (orphan policy) |
| link_hierarchical, link_alternative own private | ERR not found | OK, edge owned by own group | OK |
| link_* touching foreign private | ERR not found | ERR not found, 0 edges | ERR not found |
| link_epistemic own→own private | ERR not found | OK, belief wired, BBA 1→2 | OK |
| patch_edge + delete_edge, own-group edge | ERR not found | OK, patched, retracted, 2 events | OK |
| patch_edge + delete_edge, edge the caller cannot read | ERR not found | ERR not found, untouched | ERR not found, untouched (**was OK on B before the read gate**) |
| resolve_backlog_item public / own-private basis | **ERR after writing a resolution** / ERR | OK 1/1/1 / OK 1/1/1 | OK / OK |
| resolve_backlog_item foreign-private basis / injected edge refusal | ERR / **resolution left behind** | ERR, 0/0/0 / ERR, 0/0/0 | same |
| submit_claim / memorize, injected BBA refusal | **OK over a claim with no BBA** | ERR, 0 rows | ERR, 0 rows |
| supersede_claim own public / own private | ERR 42501 / ERR not found | OK, retired, 1 replacement / OK | OK / OK |
| supersede_claim foreign private / foreign public | ERR / ERR | ERR not found / ERR 42501, untouched | ERR not found / OK (orphan policy) |
| theme_cluster (wipe_first) over the server agent's public claims | **ERR 42501 with an orphan theme, previous themes wiped** | ERR 42501, previous themes intact | OK, 2 themes |
| theme_cluster since its retirement (backlog a0ed0180) | n/a | ERR `status=retired`, themes unchanged | ERR `status=retired`, themes unchanged |
| theme_cluster since its removal (backlog 90993e95) | n/a | ERR unknown tool (`status=-`), themes unchanged | ERR unknown tool (`status=-`), themes unchanged |
| maintenance x3, `MAINTENANCE_DATABASE_URL` unset or = app login | ERR (hard gate) | ERR, rows unchanged | ERR, rows unchanged |
| maintenance x3, configured bypass-capable DSN | ERR (hard gate) | OK on FOREIGN rows (cache written, dup retired, vectors stored) | OK |
| maintenance x3, unset but the APP DSN bypass-capable | ERR (hard gate) | ERR, rows unchanged (**was OK at `80398b7a`**) | ERR |
| maintenance x3 over HTTP, claims:write bearer | n/a | Forbidden, nothing listed or retired (**was OK at `80398b7a`: foreign ids listed, one retired**) | Forbidden |
| maintenance x3 over HTTP, claims:admin bearer | n/a | OK, pair listed, one retired | OK |
| **after batch W12a (D9)**: binary started with `MAINTENANCE_DATABASE_URL` set (app login or bypass-capable) | n/a | refuses to start, exit 1, D9 text | same |
| **after batch W12a (D9)**: maintenance x3, variable unset (either APP DSN), and over HTTP with claims:admin | n/a | MOVED (`-32600`, `data.status=moved`, the CLI named), rows unchanged | same |

### HTTP (`probe-http-writes.sh`, `probe-http-labels.sh`, real `server` binary)

| route / case | A at `80398b7a` | A tip | B tip |
|---|---|---|---|
| supersede owner own public / own private | 500 / 404 | 201, retired, version row / 201 | 201 / 201 |
| supersede admin other agent's public | 500 | 403, nothing written | 201 |
| DELETE /workflows/:id owner own flat public / private | **200, `is_current` still true** | 200, `is_current=f` | 200, f |
| DELETE /workflows/:id peer other's flat | **200, nothing written** | 403, untouched | 200 (no ownership check, see below) |
| POST /workflows/:id/outcome owner own flat public | **200, truth unchanged, execution +1** | 200, truth, counters and execution together | same |
| POST /workflows/:id/outcome owner own flat private | 404 | 200 | 200 |
| POST /bp/propagate apply, own factor | **200 `applied:true`, 0 rows** | 200, BetP 0.20→0.39 | same |
| POST /bp/propagate apply, factor into a stranger's claim | **200 `applied:true`, 0 rows** | 403, nothing written | 200 |
| POST /bp/propagate apply, factor naming a non-claim id | **200 `applied:true`, 0 rows** | 200, real claims written, `skipped_not_visible: 0`: the factor is no longer loaded (backlog 073d24a3; was `1` before it) | same (**was 409 at 2fe34e17**) |
| POST /bp/propagate apply on a server WITHOUT `EPIGRAPH_BP_APPLY=on` (atom-level belief retired BP apply) | n/a | **409**, nothing written | 409 |
| POST /themes/create-with-centroid own / other's claims | **500 with `claim_themes +1`** / same | 201, themed / 403, +0 | 201 / 201 |
| PATCH /labels owner own public / own private | 200 / 200 | 200 / 200 | 200 / 200 |
| PATCH /labels admin other agent's public | 200 (**author's stamp lent**) | 403 | 200 |
| PATCH /labels READER-member admin, team private / public | **200 / 200 (author's stamp lent)** | 403 / 403 | 200 / 200 |
| PATCH /labels admin foreign unreadable / world-owned / peer | 404 / 403 / 403 | 404 / 403 / 403 | 404 / 200 / 403 |

The batch H-a reviewer's own scratch probes (`probe_http.py`, `probe_http2.py`,
`probe_mcp.py`, `probe_mcp_auth.py`: about 80 HTTP routes, 78 MCP cases and the
authenticated MCP arm) were re-run at the tip on both configs and diffed against
their saved `80398b7a` runs. On B the only moved rows are supersede's new
`claim_versions` row and counts that depend on accumulated test-database state
(evolve_step's factor delta, `frames/evidence`'s leftover edges, theme counts,
and one `batch_submit_claims` novelty-gate dedup that did not reproduce on a
re-run); the stale-factor `bp/propagate` 409 they exposed is fixed. On A the moved
rows are exactly the conversions in the tables above.

On config A every row above now either succeeds or fails loudly with nothing
written. Config B is unchanged except where a row is marked as a tightening
(an edge the caller cannot read, the maintenance fallback, a claims:write
bearer on the maintenance tools) or an improvement (supersede now records its
version row, which the unstamped INSERT never did on either config).

## Measured: batch H-b (cross-agent authority) at its tip

Binaries: `TIP` is this branch; `BASE` is `origin/main` at `e507a1fc` (#505 on
#503), built from the same worktree by checking the crates out at that ref.
Database: `epigraph_*_test` on the test cluster, migrated `001 -> 111` (`001 -> 112`
for the review revision below), the
server on a login in `epigraph_app` (`rolbypassrls = false`), `E2E_MAINT_DSN` a
login in `epigraph_maintenance`. "Caller" is an agent that is NOT the server's
signer. Every figure below is the database's, read back through the SU DSN.

### MCP over authenticated HTTP (`probe-batch-h.sh caller_auth op_http`)

| case | A BASE | A TIP | B TIP |
|---|---|---|---|
| caller `submit_claim`: author / owner / signer | **SERVER / server's group / none** | CALLER / caller's group / SERVER | same as A |
| `verify_claim` on it | **signed=false, signature_valid=false** | signed=true, signature_valid=true, hash match | same |
| caller `patch_claim` / `update_labels +resolved`, its OWN claim | **ERR (gate: principal is not the author), 0 rows** | OK, patched / labelled | OK |
| caller `patch_claim` / `update_labels +resolved`, a FOREIGN claim | ERR, 0 | ERR (not the author, not its operator, no admin), 0 | ERR, 0 |
| caller `update_labels` foreign, a non-retirement label | ERR 42501, 0 | ERR 42501, 0 | OK (orphan policy) |
| admin (live grant on its client record) `update_labels` / `patch_claim`, foreign public | **ERR 42501, 0 rows, no audit** | OK `admin_path=true`, written, 1 audit row each, principal = ADMIN, author recorded as target | same |
| admin, foreign PRIVATE it cannot read | ERR not found | ERR not found | ERR not found |
| admin token whose `sub` grants nothing | ERR 42501 | ERR `ADM02`, 0 rows, 0 audit rows | same |
| operator's `claims:write` bearer on its linked agent's claims: `patch_claim` / `update_labels +resolved` / `resolve_backlog_item` | **ERR 42501 x3, 0 rows** (gate admitted, stamp was the server's) | OK x3, written; the resolution is authored by the OPERATOR | OK x3 |

### stdio operator authoring (`probe-operator.sh`, OP-AUTHOR)

An agent linked on the SU DSN, restarted on the APP DSN without
`--operator-id`: `submit_claim` is authored by the agent, OWNED by the
operator's personal group, DS-wired (1 BBA) and embedded, on A and on B. OP-APP,
OP-RVK01 and OP-LIVE PASS on both, with a per-run nonce in every model so a
re-run with the same label no longer re-derives an already-linked agent.

### HTTP `PATCH /api/v1/claims/:id/labels` (`probe-http-labels.sh`, real `server`)

| caller / row | A at #505 (README table above) | A TIP | B TIP |
|---|---|---|---|
| owner own public / own private | 200 / 200 | 200 / 200, no audit | same |
| admin other agent's public | 403 | 200 via the audited path, 1 audit row | same |
| admin foreign unreadable | 404 | 404 | 404 |
| admin world-owned | 403 | 200 via the audited path, 1 audit row | same |
| READER-member admin, team private / public | 403 / 403 | 200 / 200 via the audited path: the ADMIN is the recorded principal, not the author | same |
| peer other's public | 403 | 403, 0 rows | 403 |
| admin token with no client grant | n/a | 403 ("the audited admin path refused this token"), 0 rows | same |

### The review revision (`probe-batch-h.sh review_http unauth_listener cascade`, `probe-http-labels.sh` PATCH lines)

The batch H-b review's 18 findings, re-measured on the real binaries and
committed as arms. `PRE` is the first H-b tip (`945ea3c2`), `TIP` this revision,
the same database migrated `001 -> 112`. Every row is identical on A and B
unless it says otherwise.

| case | PRE | TIP |
|---|---|---|
| stranger ingests generation 1 of the victim's workflow, NO parent | **OK; rows `0:VICTIM 1:ATTACKER`; then the attacker's `add_step` OK and the VICTIM's refused** | ERR (names the workflow and its submitter); rows `0:VICTIM`; victim `add_step` OK |
| `add_step` by a `claims:admin` token whose client grants nothing | **OK, steps +1, 0 audit rows** | ERR `ADM02`, steps +0 |
| `add_step` by a `claims:admin` token with a live client grant | OK, **0 audit rows** | OK, 1 `workflows.admin_write` row (migration 112) |
| teammate (team writer) `update_labels` on a colleague's team claim | **OK, `{wontfix}`** | ERR, `{backlog}` (`patch_claim` ERR on both, the calibration) |
| `create_perspective {owner_agent_id: victim}` | **OK, row + `PERSPECTIVE_OF` edge** | ERR, 0 / 0 |
| `publish_event {actor_id: victim}` / no actor | **OK, event acted by the victim** / actor none | ERR, 0 events / actor = the caller |
| stranger `patch_edge {valid_to: 2020-01-01}` on a world-owned edge | **OK, retired** | ERR, still open |
| `set_source_reliability` random uuid / foreign lens | **OK / OK, stored** | ERR not found / ERR owned-by, nothing stored |
| `supersede_claim`, downstream FOREIGN public target T (A) | **T's edge BBA 1 -> 0, belief 0.7 stale** | T's BBA 1 -> 1, belief 0.7, named in `belief_cascade.errors`; own target repaired |
| same (B) | T repaired (unbacked) | same |
| HTTP `PATCH /api/v1/claims/:id`, admin, world-owned / other agent's claim (B) | 200, **0 audit rows** | 200, 1 audit row, principal = ADMIN |
| same (A) | 500 (RLS) | 200 through the audited path |
| HTTP `PUT /api/v1/claims/:id`, admin, other agent's claim | B 200, 0 audit rows; A 500 | **unchanged: B 200, 0 audit rows** (open D2 gap, R3 item 2) |

### What moved on config B, stated

Every row below is a change on B (production today), measured `BASE`
(`e507a1fc`) or `PRE` against `TIP`. None writes more than before; each either
refuses a write B used to admit, or records one it did not.

* **The `--allow-unauthenticated-http` listener** (one shared bearer in front of
  a unix socket; `auth.rs::unauthenticated_context`). Its injected context
  carries `claims:admin` with a NIL `client_id`, and D2's audited path needs a
  real client record to name the admin, so every cross-group write there is
  refused `ADM02`, nothing written. Measured with `unauth_listener` and the
  review's `compat-probe.sh`:
  - `patch_claim` on a foreign claim: BASE OK (orphan policy), TIP ERR;
  - `update_labels` on a foreign claim, a FREE label (`+free`): BASE OK, TIP ERR;
  - `update_labels +resolved` on a foreign claim: BASE OK, TIP ERR;
  - `resolve_backlog_item` on a foreign claim: BASE OK (item resolved, one
    resolution claim), TIP ERR, 0 / 0;
  - `add_step` on a workflow another agent submitted: PRE OK, TIP ERR (the
    workflow admin arm re-checks the client record too).
  Whether the production socket should keep cross-group writes (and under
  which audited principal) is an **open operator decision**; see the deploy
  preconditions below.
* **Authenticated HTTP, non-admin.** `update_labels` with a free label on a
  claim the caller does not own: BASE OK (orphan policy), TIP ERR (the whole
  mutation now needs ownership, as `patch_claim` and `PATCH /labels` did). The
  teammate case above is the same rule on A.
* **Authenticated HTTP, a caller whose agent has no live writable membership**
  (a legacy OAuth client never provisioned a personal group; the cold mint
  provisions one): `submit_claim` / `memorize` BASE OK authored as the SERVER
  agent, TIP refused ("no live writable group membership ... Nothing was
  written"). Measured by the review (`auth-probe.sh`, 0 memberships). Reads are
  unchanged. Before rollout, confirm the tenancy backfill gave every OAuth
  client agent a personal group on the deployed database.
* **HTTP `PATCH /api/v1/claims/:id` by `claims:admin` across groups**: now
  audited (table above), same status.
* **stdio, the #374 gate**: a declared-signer stdio agent adding `resolved` to a
  claim by an agent it shares no operator with: BASE OK, TIP ERR. An
  undeclared-signer stdio server (no `--agent-key` / `--agent-model`) adding
  `resolved` to a claim it did not author: BASE and PRE OK (the review's
  `stdio.sh`, config B), TIP ERR (a Rust-side gate, pinned by
  `retirement_label_ownership::an_undeclared_stdio_signer_cannot_retire_a_claim_it_did_not_author`,
  which FAILS against PRE's source).
* **The review's attacks** (table above): each was OK on B through either no
  check or the orphan policy, and is now refused.
* Every other row of the H-a tables above is unchanged on both configs.

### What else changed on stdio and the unauthenticated socket

"stdio unchanged except the #374 gate" was imprecise. The complete list, every
item additive or a fix (measured by the review, TIP vs BASE, unless noted):

* the #374 gate and the undeclared-signer refusal (above);
* `submit_claim` now stores the signature and `signer_id` (`signed=t`, was
  `f`); `verify_claim` on pre-existing rows (NULL signature, signed by another
  path, tampered) is identical;
* `mark_duplicate` with a belief-wired supporter now succeeds (was refused on
  both configs: `claims` RLS on A, `claim_frames` on B);
* `find_workflow_hierarchical` responses carry `metadata.epigraph_submitted_by`
  (additive; a naive UUID scrape now also picks up an agent id);
* a new workflow generation records the lineage head's submitter rather than
  the stdio agent (this revision);
* response shapes are additive only (`admin_path`); no field was removed or
  renamed.

### Deploy preconditions (record these in the PR body)

1. **Fleet backlog retirement.** The #374 gate removes the agent fleet's
   backlog-retirement workaround, its instructions' step 8
   (`update_labels(original_id, add=["resolved"])`, described there as "not
   ownership-gated over MCP"). If the fleet runs with a declared signer
   (`EPIGRAPH_AGENT_MODEL`) and its agents have no #503 operator links, fleet
   retirement of other agents' items stops (measured: TIP ERR, BASE OK, stdio,
   config B). Before deploying: confirm the fleet's signer mode, create #503
   operator links for the declared-signer fleet agents, and change step 8 to
   `resolve_backlog_item` in the same rollout. Neither can be checked from this
   repository; if they cannot land together, open a cross-repo backlog item.
   Since ownership P1 an operator link grants no control: a fleet agent
   retires an item only when it holds writer (or admin) membership in the
   group that owns the item, so the precondition is now that membership.
2. **The unauthenticated socket's cross-group writes** stop (above). Identify
   what uses that listener in production before deploying, or decide that it
   should keep them under an explicit audited principal.
3. **OAuth client agents without a personal group** lose `submit_claim` /
   `memorize` (above).
4. **Migrations 111 and 112** must be applied, and their definers owned by
   `epigraph_maintenance` (`tenancy_backfill verify` checks both); without them
   the admin paths refuse with 42883, writing nothing.

## Measured: batch HTTP-id (caller identity) at its tip

`probe-httpid.sh`, all four arms. `BASE` is batch H-b's tip (`1a08ad89`),
`TIP` this branch; the same fresh `*_test` database on the test cluster
(001 -> 112 for BASE, -> 116 for TIP), the server on a login in
`epigraph_app`, the link functions on a login in `epigraph_maintenance`,
`reown-claims` on the SU DSN (it must switch `session_user`). A and B gave the
same verdicts except where a row says otherwise.

| case | BASE | TIP |
|---|---|---|
| human OAuth principal: `submit_claim` / `memorize` | author HUMAN, owner HUMAN-GROUP, signer = the listener | same |
| human: `update_with_evidence` | evidence owned by HUMAN-GROUP, mass source HUMAN | same |
| human retires its own backlog item | OK, resolution authored by HUMAN | same |
| principal-less listener: the three writes | **OK, authored by the listener's SIGNER, in its group (0 -> 2)** | Forbidden at the scope gate (named cause), 0 rows |
| principal-less: a `claims:admin` tool (`sweep_semantic_duplicates`) | reached the tool | Forbidden at the scope gate |
| principal-less: a read (`query_claims`) | OK | OK |
| principal-less: retire the human's item | ERR (`ADM02`), nothing written | Forbidden, nothing written |
| `--allow-unauthenticated-writes`: the three writes / the human's item | n/a | authored by the unlinked SIGNER / ERR `ADM02`, nothing written (the opt-in was REMOVED later by backlog 1646c653: a binary without it refuses to start when it is passed) |
| former shared signer (lineage to 2 principals): 107's retire | refused (55000, shared-signer fingerprint) | same |
| 116 attesting only the human | n/a | refused, names the unattested principal, 0 links |
| 116 via `link-retired --attest-shared-signer`: dry run / `--apply` | n/a | LINKED-RETIRED, 0 links / retired link, 0 memberships, 1 audit row, exit 0 |
| human retires the former signer's items (its group, world-owned, `resolve_backlog_item`) after the link | n/a | B: OK x3, resolution by HUMAN. A: **42501 x3** (the human cannot write those owner groups) |
| same on A after `reown-claims --derived follow-claim` of the 3 items | n/a | 3 moved, invariants held; OK x3, resolution by HUMAN |
| a listener on a link-retired key (both kinds) | refuses to start | same |

`probe-batch-h.sh patch_claim resolve caller_auth op_http unauth_listener` at
TIP on A, with the scripts' new opt-in: every verdict as in the batch H-b
tables above.

### What moved, stated

* **The `--allow-unauthenticated-http` listener is read-only for its callers
  by default.** Every write that listener used to author as its signer is now
  refused before dispatch. Anything that writes through such a listener must
  move to an authenticated listener (its writes are then its own). (Batch
  HTTP-id also offered `--allow-unauthenticated-writes`, an author that
  belongs to no human; backlog 1646c653 removed it, and a unit that still
  passes it refuses to start.) Identify what writes through it BEFORE
  deploying.
* **`EPIGRAPH_MCP_AGENT_KEY`** now supplies `--agent-key`, so a listener's key
  can live in a 0600 environment file instead of its command line.
* **A former shared signer can be link-retired** (migration 116), on a
  maintenance login, with the other principals it carried attested. On a
  clean schema its items then still need `reown-claims` before their human can
  retire them over HTTP; on today's configuration B they do not.

## R3 checklist: what still blocks dropping the orphan policies

This branch closes the write paths above. It does **not** make the whole write
surface ready for R3. Each item below was measured by the batch H-a review (the
`probe_*.py` scratch probes) unless it says otherwise, and each needs its own
decision or conversion before the operator drops `claims_privacy`,
`evidence_privacy` and `edges_privacy`.

1. **CLOSED by batch H-b: authenticated MCP stamped from the SERVER agent, not
   the caller.** Every MCP write now authors and stamps as
   `EpiGraphMcpFull::write_identity(auth, viewer)` (the caller over HTTP, the
   server agent on stdio), measured by `probe-batch-h.sh caller_auth` above.
   Two rows that belong to it, also closed and measured there:
   - **The HTTP operator arm.** An HTTP MCP server on the app DSN with an
     unrelated signer, and the OPERATOR's `claims:write` bearer acting on public
     claims authored by its linked agent: `patch_claim`, `update_labels
     +resolved` and `resolve_backlog_item` all passed `require_owner_or_admin`
     through #503's operator arm and then failed 42501 on A with nothing
     written, because the transaction was stamped from the server agent; on B
     they succeeded only through the orphan policy. Now OK on both
     (`probe-batch-h.sh op_http`).
   - **`claims:admin` into a group the admin cannot write.** Refused on A,
     admitted on B only by the orphan policy. Now the audited admin path
     (migration 111) on both surfaces, with the admin recorded as principal and
     a `security_events` row. Supersede is deliberately NOT on that path: an
     admin supersede into a group it cannot write stays refused on A.
2. **HTTP writes still on the unstamped pool** (A refuses the owner, B admits):
   - `POST /api/v1/claims` and `POST /claims`: opaque 500;
   - `PUT` and `PATCH /api/v1/claims/:id`: 500 42501 on own public, 404 on own
     private (the `claims:admin` cross-group case of `PATCH` is now the audited
     admin path; the owner's own `PATCH` stays 500 on B too, "Failed to record
     provenance", before and after the review revision);
   - **OPEN D2 GAP: `PUT /api/v1/claims/:id` by `claims:admin` across groups is
     NOT on the audited path.** Measured (`probe-http-labels.sh`, the `PUT`
     line), before and after the review revision: B 200 with the property on
     the row and **0 audit rows**; A 500. PUT also writes `truth_value` and
     `embedding`, which migration 111's definer does not carry, so routing it
     there is its own decision (extend the definer, or refuse cross-group PUT
     for admins and point them at PATCH). An R3 blocker either way;
   - `PATCH /api/v1/edges/:id`: no ownership check in the route, only
     `edges:write`; since migrations 117 and 120 an edge UPDATE is owner-scoped
     in the database (MCP `patch_edge` relies on that, on the caller's stamp);
   - `POST /claims/:id/dedup` (claims:admin at the time; since batch OA1,
     claims:write plus write authority over both claims): 409 "already superseded or
     invalid input", a misleading status for an RLS refusal;
   - `PUT /claims/:id/embedding` (route since removed, backlog 9bef22f3);
   - `POST /api/v1/evidence`, `PUT /evidence/:id`, `PUT /evidence/:id/embedding`
     (the last since removed, backlog 9bef22f3);
   - `POST /api/v1/edges` from an own-private source: 404;
   - `POST /workflows/steps/:id/evolve`;
   - `POST /skills/share` on an own flat workflow (since stamped, backlog
     d7368e01).
   `crates/epigraph-db/tests/no_unscoped_pool.rs` is the register (274 sites) and
   `crates/epigraph-api/tests/discarded_route_writes.rs` pins the 46 `let _ =`
   writes. The remedy is the one this branch used: `AppState::write_as` plus
   `errors::write_refused` for `42501`.
3. **Workflow ingest drops embeddings on A.** `POST /workflows`,
   `/workflows/ingest` and `/workflows/steps` commit their claims, but on A every
   embedding store fails with a WARN ("Failed to store embedding for ingested
   workflow claim"). Measured 8/8 workflow claims with a NULL embedding on A, 3/9
   on B. This breaks the CLAUDE.md embedding invariant (every current,
   non-telemetry claim has a vector), so it is an R3 blocker in its own right,
   not a cosmetic warning.
4. **MCP tools still on the unstamped pool** (`residual_unstamped_writes.rs` is
   the register):
   - `evolve_step`: 42501 on A. Its population was step claims authored by
     `workflow-ingest-system`; since workflow writes moved to the caller, new
     steps are authored by their caller, and `evolve_step` writes as its caller
     under the lineage authority gate (a live writer of the workflow's owner
     group, or the audited admin path; since ownership P1 the recorded
     submitter admits nobody).
   - `refresh_workflow_promotion`: CONVERTED (backlog d7368e01). The verdict is
     written on the caller's stamped transaction and needs a writer of the
     variant's owner group; another group's variant is refused `not_claim_writer`
     (`epigraph-mcp/tests/write_tool_source_reads_app_role.rs`).
   - `mark_duplicate`: CONVERTED in batch H-b (gate read, dedup and cascade on
     one caller-stamped transaction); both retraction cascades are stamped from
     the caller with a savepoint per edge and per target. A downstream claim the
     caller cannot write is left exactly as it was: the invalidation of its edge
     BBA is rolled back with the failed repair, so its belief still matches its
     evidence, and it is named in `belief_cascade.errors` (review revision;
     before it, the BBA was deleted and the belief left stale, measured on A).
   - `mass_functions_tenancy` is `FOR ALL` and a DELETE is checked against
     USING only, which admits any PUBLIC row: a caller can delete another
     group's public BBA directly. The cascade no longer does, but the policy
     shape needs its own decision before R3 (and a look at the sibling
     `*_tenancy` policies for the same USING-only DELETE).
   - `consolidate_claims` with a foreign public source: 42501. Authority-correct.
   - `report_workflow_outcome` / `deprecate_workflow` on FOREIGN-owned legacy flat
     claims: 42501. Authority-correct.
   - `theme_cluster`: atomic now, but a corpus-wide job with no author stamp that
     covers it, so it fails loudly on A. It needs a maintenance path that config B
     does not lose. (Moot since backlog a0ed0180: the tool is retired and refuses.)
4a. **A real `epigraph_maintenance` login cannot write `factors`.** MEASURED in
   batch H-b with `E2E_MAINT_DSN` a login role in `epigraph_maintenance` (every
   earlier run defaulted it to the superuser DSN): `sweep_semantic_duplicates`
   over authenticated HTTP lists the pair and then fails every merge with
   `permission denied for table factors`, identically on `BASE` and `TIP`.
   Migration 070 grants the role `SELECT, INSERT, UPDATE ON ALL TABLES` as of
   070, and says a later table must re-issue the grant; `factors` did not. A
   deployment whose `MAINTENANCE_DATABASE_URL` is a non-superuser maintenance
   login has a dedup sweep that retires nothing.
5. **Pre-existing failures on BOTH configurations** (base == tip on B, so not
   regressions, but several leave partial state on B, which is production):
   - `POST /api/v1/hypothesis`: B 500 "hypothesis_assessment frame not found",
     claim +1 left behind (A atomic). Depends on whether production has that
     frame.
   - `POST /api/v1/conventions`: A 500 leaving an agent, a group and a membership;
     B 500 leaving claims +1 and evidence +1.
   - `POST /frames/:id/evidence`: B 500 with an edge +1 left behind.
   - Refused on both configs: `POST /claims/:id/challenge` (own and foreign:
     challenge cannot serve its core use case on either config),
     `/reasoning-traces`, `PUT /perspectives/:id/source-reliability`,
     `/entity-mentions/batch`, `/triples/batch`,
     `/conflicts/:a/:b/resolve` and `/groups`. (`/communities` and
     `/frames/:id/assign-claim` left this list: each writes on the caller's
     stamped transaction, pinned by
     `crates/epigraph-api/tests/write_routes_app_role.rs`.)
   - `POST /submit/packet` with a real Ed25519 signature: A fails on `claims`, B
     on `reasoning_traces`. This is the host-telemetry path.
   - MCP `challenge_claim`, `update_with_evidence` and `submit_ds_evidence` on a
     foreign public claim. (`mark_duplicate` with a belief-wired supporter left
     this list: fixed by batch H-b, measured OK on both configs by the review.)
   - Dead routes: `/coalitions` and `/propaganda-techniques` named relations that
     did not exist; both routes were later deleted (backlog fc12975c) and now
     answer 404.
6. **Known shapes that meet the R3 gate's "succeeds while writing nothing"
   definition**, the same on both configs; each must be accepted or fixed:
   - MCP `deprecate_workflow` on a hierarchical id: `deprecated_ids=[id]`, but the
     id is not a claim (README trap 2);
   - HTTP `/workflows/:id/outcome`, `/behavioral-executions`, `/skills/share` and
     `DELETE /workflows/:id` return 404 for hierarchical `workflows`-table ids.
7. **No ownership check on the HTTP flat-workflow writers.**
   `DELETE /workflows/:id` and `POST /workflows/:id/outcome` let any
   `claims:write` caller act on another agent's workflow. On B the orphan
   policies admit it; on A the stamped write now refuses it (403). The authority
   decision is #374 / H3.
8. **H3, hierarchical workflows: PARTLY closed by batch H-b, forward-only.**
   SUPERSEDED by ownership P1: the workflow's OWNER GROUP controls it on every
   transport (a live writer edits it and publishes the next generation, plus the
   audited admin path over HTTP; only a live admin of the group retires it, with
   no `claims:admin` arm, ruling 99bf36ee), and the recorded submitter admits
   nobody. What batch H-b did, as measured then:
   `add_step` / `delete_step` (MCP and HTTP) and every NEW GENERATION check the
   caller against the workflow's recorded submitter (the submitter, its
   operator, or the audited admin arm; over HTTP only, stdio unchanged). A new
   generation of a canonical name that already has rows is a generation of that
   lineage, parent or no parent (the review's takeover), and a named parent is
   checked on exactly the row the executor links. The admin arm re-checks the
   token's client record and writes a `workflows.admin_write` audit row through
   migration 112. `workflows` recorded no owner before batch H-b, so every
   EXISTING workflow has no record. U005 (default decision A) made those
   platform corpus: over HTTP only the audited admin arm admits them (audit row
   `"submitter": null`), anyone else gets 403 / "no recorded submitter", a new
   generation of a legacy lineage records no submitter either, and stdio is
   unchanged. The `--allow-unauthenticated-http` context (claims:admin, no
   client record) now gets ADM02 on legacy rows.
   `evolve_step` and `report_hierarchical_outcome` (item 4; the last is an
   unguarded read-modify-write of `workflows.metadata` counters) are not
   covered. Measured by
   `epigraph-mcp/tests/workflow_caller_authority.rs`, the API
   `workflow_lineage_and_admin_arm_are_checked_over_http` and
   `a_legacy_workflow_is_refused_to_a_stranger_over_http`, and
   `probe-batch-h.sh review_http`.
9. **MCP writes that work on B only through the orphan policy** (measured on B
   by the review; A 42501): a stdio `patch_claim`, and a stdio free-label
   `update_labels`, on a claim owned by a group the server agent cannot write.
   Over HTTP both now need ownership; on stdio they are ungated by design (the
   batch H-b bar), so after R3 they stop for cross-group claims. The decision
   they need: whether cross-group taxonomy maintenance on stdio should keep
   working (through an audited path, which stdio has no principal for) or be
   refused explicitly.
10. **Open decisions recorded by the review revision**: whether removing the
   `backlog` label is a retirement (it also takes an item out of the open-backlog
   query; it is free vocabulary on stdio today); whether the production
   unauthenticated socket keeps cross-group writes (above). Which authority
   legacy workflows carry is decided (item 8, U005 default decision A).

## What this harness does not cover

It exercises tools, not the repository layer, and apart from
`probe-http-labels.sh` and `probe-http-writes.sh` it says nothing about the HTTP
surface. The in-repo complement is
`crates/epigraph-mcp/tests/residual_unstamped_writes.rs`, a source ratchet over
`crates/epigraph-mcp/src` that pins which write sites still take the unstamped
pool. That ratchet catches *a converted site reverted to `server.pool`* — verified
by doing it. It does **not** catch *a site stamped from the wrong author*, because
that is invisible to a syntactic scan. These scripts are currently the only
instrument for that axis.
