# Tenancy: what an "undeclared write" means, and what to do about it

This file exists because migration `070_tenancy_triggers.sql` names it in a
`RAISE WARNING` HINT that operators and developers will actually see:

```
WARNING:  epigraph tenancy: undeclared INSERT INTO claims (id=…). This will
          raise 23502 after migration 074. See docs/tenancy.md.
```

Before PR-12 that path pointed at a file that did not exist.

This file is the history: each layer of tenancy and authority as it was added,
with its reasoning. For the authority model as it stands now (database roles,
the privileged policy arms, write authority on claims, the custodian role,
elevation and admin acts) in under 200 lines, read
[`tenancy/AUTHORITY.md`](tenancy/AUTHORITY.md).

## The one-sentence version

Every row in a tenancy-partitioned ("tier-A") table carries an explicit
`(visibility, owner_group_id)` pair. `visibility` is `public` or `group`;
`owner_group_id` names the group that owns the row. A write that does not
declare them is **undeclared**, and undeclared is on its way to being illegal.

## Why you are seeing the warning

Migration 062 added the columns with transition `DEFAULT`s — `visibility
'public'` and `owner_group_id` = the *world* group, the all-zero UUID. Those
defaults exist so the columns could be added without rewriting 25 tables or
breaking every existing `INSERT` on the same day.

Migration 070 arm (a) is a `BEFORE INSERT` trigger on `claims` that notices when
a row arrives still carrying the world default. It tries, in order:

1. `supersedes` — inherit the predecessor's tenancy. Without this, superseding a
   private claim silently **declassifies** it.
2. `step_lineage_id` — `evolve_step` inserts a successor without setting
   `supersedes`, linking through the lineage id and an edge instead.
3. Otherwise: bump `tenancy_undeclared_writes` for the table, emit the warning
   above, and let the row through with the default.

Step 3 is deliberately loud and deliberately non-fatal. It is an instrument, not
a gate.

## What changes, and when

| Migration | PR | Effect |
|---|---|---|
| **070** | PR-12 | Warns and counts. Nothing fails. |
| **074** | PR-16 | Drops the defaults and replaces arm (a) with the final, `RAISE`-terminated form. An undeclared insert becomes a hard **`23502` not-null violation**. |
| **077 / 079** | PR-17 | RLS policies, then `FORCE ROW LEVEL SECURITY`. A row you cannot see is absent, not blanked. |
| **080 / 082 / 083** | PR-18a | The D4 privatization schema and the `instance_admins` authority. **These are additional FORCE sources.** 079 is applied and immutable, so each of them `ENABLE`s and `FORCE`s the tables it creates, on the precedent 078 set for `rls_canary`. The FORCE-protected set grows **35 → 39**; see the kill switch below. |

The gate between 070 and 074 is plan §9.2 week **11b**: the
`tenancy_undeclared_writes` counter must be **flat at zero for 24 hours across
every tier-A table**. That is what the `epigraph_tenancy_undeclared_writes`
Prometheus gauge exports (scraped from the internal metrics listener,
`EPIGRAPH_METRICS_ADDR`, default `127.0.0.1:9090`).

> §9.2 has no row labelled "W11". PR-12's *Acceptance* line cites one; the real
> instrument row is week 11b, and the only `W`-prefixed gate in the plan is W10
> (§9.4, pre-RLS).

## What you should do about it

**If you are seeing this from application code:** the write path needs to
declare tenancy. PR-16 patched the thirteen production `INSERT INTO claims`
call sites plus the nine on the parentless root tables, so a warning from a
path other than those is a NEW writer that was added without one — see
[Declaring visibility on write](#declaring-visibility-on-write). Report the
table and the code path; do not add a `DEFAULT`.

**If you are seeing this from a test:** most test fixtures insert claims
directly. Migration 074 arm 4 gives them an escape hatch — as a member of the
database role `epigraph_seed`, an undeclared insert succeeds and yields
`('public', <seed group>)`. That is what the seed group is *for*, and it is why
~160 test statements do not need rewriting. Since migration 216 the membership
must be an **explicit grant**: a superuser no longer counts by implication. If
every fixture in your run raises `23502`, your harness role lacks the grant:
`GRANT epigraph_seed TO <harness role>` once per cluster, or migrate with
`EPIGRAPH_MIGRATE_GRANT_SEED_TO_SELF=1` (CI's job env sets it).

**What you must not do** is stamp the seed group from application code, or from
the backfill. Seed has no `group_memberships` rows by design, so a
`('group', seed)` row is a black hole nobody — including its author — can read
back. Migration 062 forbids that pairing outright with
`<table>_group_needs_real_group`.

## Where rows actually get their owner

| Case | Owner |
|---|---|
| Pre-existing rows (the one-shot backfill) | the **author's personal group**, `visibility = 'public'` — plan D2. Those rows were already world-readable, so declaring `public` is a no-op, not a new disclosure. |
| A new claim from an authenticated principal | the principal's declared write target |
| A new workflow (its row, claims and `executes` edges) that declares no `tenancy` | what an undeclared claim of the caller gets. See [claim visibility controls](tenancy/claim-visibility-controls.md), section 3.7 |
| A claim-derived row (`evidence`, `triples`, …) | inherited from the parent claim by 070 arm (c), at insert |
| A visibility change on a claim | propagated to 17 derived tables, `harvester_fragments` and `edges` by 070 arm (d), in the same transaction |
| A `harvester_fragments` row whose provenance row arrives later | stamped from the cited claim by **089**, when the `harvester_claim_provenance` row linking them is inserted — but only if the fragment is still unstamped. With several citing claims the most restrictive wins (**218**). See the note below the table. |
| An edge | the **meet** of its two endpoints, 070 arm (b); an edge between two public claims is owned by the **group that owns its source claim** (**482**), one between public nodes with an `evidence` end (or a `synthesis` source) by its **writer's group** (**120**, operator decision D8), and both stay public; every other public-meet edge (an agent, paper, workflow, trace ... endpoint) stays `('public', world)`. See "Who owns an edge between public nodes (120, 413, 482)" below. |
| A row with no derivable owner (`frames`, `contexts`, `perspectives`, `communities`, `recall_events`) | **must be declared by the writer.** Before 074 these landed on `('public', world)`; after 074 there is no default to land on. See the next section. `harvester_fragments` is in this set too, with one qualification — see below. |

> **The harvester tables are dropped since migration 354** (backlog c7752f07,
> a6e3dba2). The in-repo harvester crate and proto were already gone, and the
> operator decided on 2026-11-27 to drop `harvester_sources`,
> `harvester_fragments`, `harvester_audit_reports`,
> `harvester_claim_provenance` and `harvester_enriched_concepts` with their
> grants. Measured first, read-only, on the deployed database the same day:
> all five had no live row and no insert, update or delete since their
> statistics were reset, so nothing external was writing them, and there was
> nothing to archive. 354 refuses to run while any of them holds a row, and
> `docs/runbooks/354-undo.sql` recreates them empty. The two rows above that
> name the harvester tables, and the notes on fragments below (089, 115, 218,
> `F-089-*`, `F-218-A`), describe the schema before 354; on a database at
> head there is no fragment to stamp, hold or blank.

**`harvester_fragments` is the one table in two rows of that table, and the
order of the two writes decides which.** It has no `claim_id`, so it is a
parentless root and its writer must declare tenancy (074) — but it does reach a
claim, through `harvester_claim_provenance`. Until migration 089, a fragment
written *before* that link existed was stamped by nothing: arm (c) has no column
to key on, and arm (d) fires only when a claim's tenancy actually changes. 089
closes that with an AFTER INSERT trigger on the provenance side.

It stamps **only a still-unstamped fragment** — one owned by the world or seed
group, the two sentinels 062's `*_group_needs_real_group` CHECK names as
non-owners. A fragment already owned by a real group keeps that owner when a
second claim cites it, because re-stamping it to the second claim's group would
widen access to the first group's content.

**089 does not relieve the writer of declaring, and is not a substitute for it.**
Its target predicate matches only the two sentinel owners, and under 079's FORCE
`harvester_fragments_tenancy`'s `WITH CHECK` admits a write naming a sentinel
owner only through a bypass disjunct. So the rows 089 reaches are the ones written
by a bypassing or `epigraph_seed`-member session — today's connection regime, and
the `#[sqlx::test]` harness — plus everything already on disk. **Declare both
columns at the fragment's own insert site.** 089 is a backstop for the rows that
predate a declaration, not a default to lean on.

**Since migration 115 the stamp also runs only for a privileged session**
(`epigraph_bypass()`: a maintenance-member or superuser `session_user`). A
provenance INSERT from any other session leaves a sentinel-owned fragment
exactly as it was. Such a session cannot write a sentinel-owned fragment in the
first place (the `WITH CHECK` above), so the only fragments it could have
stamped were somebody else's, and owning one would have let it DELETE the
fragment and, through the FK cascade, every other claim's provenance row for
it. The unstamped fragment was already public and stays so.

One consequence worth knowing before you rely on it: a still-unstamped fragment
cited by **both** a public claim and a group-private one becomes group-private the
moment the private link is inserted, and so leaves the public claim's provenance.
That is intended and fail-closed — it is the same stance
`seal_side_channels.rs::a_shared_source_fragment_is_blanked_for_every_claim_that_cites_it`
already takes for the seal — and it is a second reason to declare a fragment's
tenancy yourself rather than let a later link decide it.

**Several citing claims: the most restrictive wins (migration 218).** When more
than one claim is a candidate for a fragment's tenancy, the winner is `group`
before `public`, then a real owner before the seed sentinel, then the lowest
`owner_group_id`, so the result does not depend on row order. Before 218 an
`UPDATE … FROM` applied whichever joined row the plan produced. Only a claim the
firing act names is a candidate:

* the provenance stamp ranks the citing claims of the rows its own `INSERT`
  statement wrote, not every provenance row of the fragment, so a link an
  earlier, unstamped session wrote never decides the fragment;
* arm (d) ranks the claims its `UPDATE` changed that cite the fragment, as 168
  did, and never moves the fragment to a claim it did not change. One guard is
  added: when every changed citer ends `public`, a `group` fragment that another
  group-private claim still cites is left exactly as it is. Publicizing one
  citer therefore no longer makes a fragment public while another citer is
  group-private, and it does not hand the fragment to that other citer's group
  either. A share, re-own or regroup to a group still carries the fragment with
  the claim exactly as before;
* `epigraph-tenancy-backfill`'s fragment arm ranks every non-world citer of a
  sentinel-owned fragment (it is operator-run and has no statement to scope to).

What 218 does **not** do: a fragment already owned by a real group and `public`
is not narrowed by the stamp or the backfill when a group-private claim later
cites it. The operator tools' node rule (`restrict-claims` / `regroup-claims`
keep a shared fragment on its tuple unless every claim citing it ends in the
target) governs that shape today; which rule should win there is an open
operator question (`F-089-A`, `F-089-C` in `docs/tenancy/progress.json`).

**The harvester ingest path is trusted to name any citing claim (operator
decision 2026-09-22, finding `F-089-F`).** The stamp copies tenancy from the
claim the provenance row's writer names, and nothing constrains which claims it
may name. Since 115 only a privileged session (`epigraph_bypass()`) reaches the
INSERT-time stamp, and since 218 it reads only that statement's rows, so the
writer that can name a claim to it is a privileged one: the harvester on a
maintenance or superuser DSN. The exposure is to **integrity and availability**,
not **disclosure**: a wrong citation can make a fragment private to the wrong
group, or hide it from a public claim's readers, but a stamp only moves a
sentinel-owned (hence public) fragment to public or group, never to something
more readable. A harvester deployment must therefore be operated as a trusted
writer: its DSN is a maintenance credential, not an application one.

**What the trust model did not cover (finding `F-218-A`; closed, moot since
migration 354 dropped the table).** `epigraph_app`
still holds INSERT on `harvester_claim_provenance`: 115 skips the stamp for an
application session's link but keeps the row. Arm (d) re-stamps a fragment from
whichever of its linked claims a later tenancy change names, without asking who
wrote the link, so a link written on an application connection can still
influence a fragment's tenancy through arm (d). This predates 218 (168 behaves
the same) and 218 does not widen it. The candidate repair, revoking that INSERT
from the application role, waited on the operator confirming which role the
external harvester connected as. The measurement that answered it found no
external writer at all, and the table was dropped (354) instead.

**`epigraph_app` holds no UPDATE on `harvester_claim_provenance` (migration
218).** The stamp is AFTER INSERT only, so an UPDATE that re-pointed a row's
`fragment_id` or `claim_id` would stamp nothing (finding `F-089-E`). No
application writer updates that table. A link that must be re-pointed is the
harvester's or an operator's job, on the maintenance DSN.

## Declaring visibility on write

This is the section migration 074's error `HINT` points at. If you got here from
a `23502` whose message begins `epigraph tenancy:`, the write path you are on
did not declare tenancy and the database could not derive it.

Every tier-A table carries two columns, both `NOT NULL` and — from migration
074 — both with **no `DEFAULT`**:

| Column | Values |
|---|---|
| `visibility` | `'public'` or `'group'` |
| `owner_group_id` | a real `groups.id` |

`'public'` under D3 meant *any authenticated agent*, not *anonymous*. Since the
guest read surface (backlog `1deb9dbf`) it can also mean *anyone*: the Atlas
design (`docs/superpowers/specs/2026-11-04-epigraph-explorer-atlas-design.md`,
§5) gives signed-out callers, including link-card fetchers, the public graph.
`GET /api/v1/guest/*` serves a public claim's card and ego and the theme
overview and layout, read as `Viewer::public_only()`, and answers a non-public
id exactly as an absent one. Those routes are OFF unless the server is started
with `EPIGRAPH_GUEST_READS=on`. Rows were written as `public` while it meant
"signed-in readers only", so switching it on opens all of them to the internet;
check the public corpus first. With the switch off, D3 holds as written. A
public row still carries a real owner group: `visibility` says who may read it,
`owner_group_id` says who owns it. Pairing `'group'` with the `world` or `seed`
group is refused outright (`<table>_group_needs_real_group`) — both are
memberless by design, so such a row is a black hole nobody, including its
author, can read back.

### Three ways a write can satisfy the requirement

**1. Name both columns.** The normal case for a root row.

```sql
INSERT INTO claims (id, content, content_hash, truth_value, agent_id,
                    visibility, owner_group_id)
VALUES ($1, $2, $3, $4, $5, $6, $7);
```

In Rust this is `epigraph_core::TenancyDecl` — `TenancyDecl::public(group)` or
`TenancyDecl::group(group)` — threaded into the repository call. The type has no
`Default` and no zero-argument constructor, for the same reason `Viewer` has
none: a constructor that needs no argument is a decision nobody made.

**2. Bind a parent the database can read the tenancy off.** This is *preferred*
over restating, because restating invites an accidental downgrade.

| Table | Parent column | Trigger arm |
|---|---|---|
| `claims` | `supersedes` | 074 arm 1 |
| `claims` | `step_lineage_id` | 074 arm 2 |
| the 17 claim-derived tables (`evidence`, `triples`, `claim_versions`, …) | `claim_id` | 074's `epigraph_derived_require_tenancy` |
| `edges` | `source_id` / `target_id` | `epigraph_edges_tenancy` (120, last re-stated by 544, which locks both ends first: the endpoint meet, or between two public claims the source claim's group) |

**Inheritance is checked even when you also declare.** The parent arms run
*before* the "fully declared" arm, so binding `supersedes` to a group-private
claim and declaring `('public', world)` in the same statement raises `42501`,
not a silent declassification. A declaration may narrow or move a row between
groups; it may never widen it past its parent.

**3. Be a member of `epigraph_seed`.** The escape hatch, and it is for test
fixtures only. An undeclared insert by a member of that role yields
`('public', <seed group>)` rather than raising. It is **role membership**, not a
GUC an application can `SET`, it is keyed on `session_user` (so `SET ROLE` does
not reach it — `SET SESSION AUTHORIZATION` does), it is revocable with one
`REVOKE`, and every row it stamps is greppable. Since migration 216 the
membership is an **explicit** `pg_auth_members` grant chain that confers the
role (`epigraph_session_is_seed()`): a superuser is NOT a member by implication
(before 216 it was, through `pg_has_role`, so every superuser-DSN service
stamped its undeclared rows onto the seed group), and an ADMIN-only grant does
not count. A deployed cluster must grant it to no service login.

```sql
SELECT count(*) FROM claims
 WHERE owner_group_id = '00000000-0000-0000-0000-00000000dead'::uuid;
```

Production code must never rely on it. At boot the API **logs a warning** when
its connecting role can take the hatch (`AppState::warn_on_privileged_connection`).
It is a warning and not a refusal today, deliberately: the connecting role is
still `epigraph` — a superuser, which satisfies `pg_has_role` for every role —
so refusing would stop the API booting in CI and in development before the
credential split has happened. PR-17 repoints `DATABASE_URL` (plan §9.2 week
11d) and its acceptance line already owns turning this into a refusal.

### The six tables with no parent at all

`frames`, `contexts`, `perspectives`, `communities`, `harvester_fragments` and
`recall_events` have no `claim_id` and no predecessor, so route 2 does not exist
for them. Their writers declare, or the write raises. In this tree that is nine
production statements, in `repos/community.rs`, `repos/context.rs`,
`repos/frame.rs`, `repos/perspective.rs`, `repos/recall_event.rs` and
`bin/dekg.rs`.

**`harvester_fragments` is a partial exception since migration 089, and only
partial.** It still has no `claim_id` and its writer must still declare — nothing
about the `23502` changed. What 089 adds is a *second chance*: the fragment does
reach a claim through `harvester_claim_provenance`, and when that link is
inserted the fragment inherits the claim's tenancy, provided it is still
unstamped. So route 2 exists for it one step removed, keyed on a later write
rather than on its own — and only for rows a bypassing or `epigraph_seed`-member
session wrote, because a sentinel owner is what the predicate matches and the
policy does not admit an application-role write that names one. The other five
have no such path and never will.

### What you must not do

Do not add a `DEFAULT` back. Do not stamp the seed or world group from
application code — the prohibition binds application writers, and it is not
contradicted by 070's and 089's stamping bodies, whose target-side predicates
treat both sentinels as "no owner yet" and may therefore copy a sentinel owner
from a claim. Do not "fix" a `23502` by widening the row to `'public'` when
the caller meant `'group'` — a failed write is recoverable, a disclosure is not.

## Running the backfill

```bash
# 070 MUST be applied first — the backfill relies on arm (d) to propagate to the
# 17 claim-derived tables. The binary refuses to start otherwise.
epigraph-tenancy-backfill run --legacy-owner operator|platform --batch-size 5000

# The deploy pre-flight. Exit code is the guard; it prints offending ids.
epigraph-tenancy-backfill verify [--legacy-owner operator|platform]
```

**`--legacy-owner` is required on `run`**: who owns the legacy corpus is an
operator decision, not a default. `operator`: a world-owned row of an author
linked to a human (live OR retired) goes to that operator's group, an unlinked
author's to its own personal group. `platform`: only rows of authors with a LIVE
link to a registered human operator move (to that operator's group), and a
registered human operator's own rows (to its personal group); rows of
retired-linked and unlinked authors, and their derived rows, stay world-owned as
the platform corpus (the walk itself skips them, so a re-run never revisits
them). In both modes the run re-stamps a world-owned edge that touches a
non-public endpoint, of any type that carries tenancy, to its endpoints' meet
(arm (d) repairs such an edge only when one of its endpoint claims moves, and
the platform corpus never moves). An edge that also names an endpoint which no
longer exists cannot be updated, so the run skips it and prints how many it
skipped, and `verify` fails on it until an operator deletes it or restores the
endpoint. `verify` fails on the same edges the run re-stamps, and `run
--dry-run` prints both counts. `verify` takes the same flag: without it the check is strict (no
world-owned residue at all); under `platform` it fails only on rows that should
have moved and REPORTS the platform corpus.
A claim's author here is the author of its supersede chain's root, not a
successor's credit: a successor is credited to the agent that wrote it (a
custodial one to the custodian, a registered human), but it restates its
predecessor's claim, so the claims arm selects, counts and stamps it as that
claim (an unlinked author's corpus claim's successor stays corpus).

It is resumable across a `kill -9`: the `tenancy_backfill_progress` cursor is
committed in the same transaction as its batch.

**Bounded runs.** `--entity claims|communities|perspectives|recall-events|registry-edges`
runs one arm alone (no settle, no final verify). `--max-runtime 2h` (or `90m`,
`3600s`) stops cleanly between batches and exits **3**: partial, re-run the same
command to resume. A walk that begins from a cursor an earlier run left (an
aborted run, or one under the other `--legacy-owner`) and finds rows below it
rewinds and walks again in the same run; a walk that covered the table from
the start and still leaves rows (an author that resolves to no group) resets
its cursor, and under `--entity` exits **1**, so `0` always means that arm is
done. Use them to run the claims walk in windows with a `VACUUM`
between (below).

**Cost model (measured on a 5433 `*_test` seed: 200k claims, 400k edges, rows
in all 17 derived tables).** A batch resolves each distinct author's group once
and updates its rows with one join; arm (d) then issues one UPDATE per derived
table and one edges statement per batch (migration 122 made the edges meet
set-based). A 5,000-claim batch of UN-embedded claims takes ~4.5 s (~1,100
claims/s). A claims row that carries an embedding costs ~5 ms more per row,
because every UPDATE of `owner_group_id` is non-HOT and inserts a new entry into
each HNSW index on `claims.embedding` (~30 s per 5,000 embedded claims on the
seed; more on a larger graph). Two ways to run a large corpus:

* keep the HNSW indexes (recall stays fast; the walk takes roughly
  `claims x 6 ms`), in `--max-runtime` windows; or
* in a maintenance window, `DROP` the HNSW indexes on `claims`, run the walk at
  ~1,100 claims/s, then `CREATE INDEX CONCURRENTLY` them again (a build costs
  ~1 ms per vector serially on the seed, ~5x less than the incremental
  inserts; semantic recall is slow until they are back).

Before the walk, `ANALYZE claims` (the backfill's batch selection and the
trigger's joins read its statistics). Each moved claim leaves one dead tuple in
`claims` and in each derived row; public edges are not rewritten. Between
windows: `VACUUM (ANALYZE) claims, evidence, claim_cluster_membership, triples,
entity_mentions, mass_functions;`.

**It is single-operator.** `FOR UPDATE SKIP LOCKED` is on the batch selection so
a batch does not block behind an unrelated application transaction — it does
**not** make two concurrent operators divide the work. Both processes share one
`last_id`, and the cursor advances to the last id *returned*, so rows a peer had
locked are stepped over. Run one.

**Never run it against production without a restored snapshot to rehearse on.**

### What `run` does, in order

1. `preflight` — refuses to start unless migration 070's
   `claims_propagate_tenancy` trigger exists and is enabled.
2. **Phase 0** — mints a personal group, plus a live membership in it, for every
   claim author that lacks one (migration 057 documents ~1,198 orphan agents
   that have never authenticated).
3. The entity arms: `claims`, `recall_events` (and `harvester_fragments` until
   migration 354 dropped it).
   (`--entity perspectives` and `--entity communities` are accepted and do
   nothing; see below.)
4. `settle_remaining`, then `verify`.

**`perspectives` is not re-owned, and `verify` does not count it.** Every
writer of `perspectives` (`PerspectiveRepository::create`; before migration
267 also `ensure_evidence_perspective` and `ensure_edge_perspective`, whose
per-evidence and per-edge keys 267 moved onto `mass_functions.slot_kind` /
`slot_id`) declares `TenancyDecl::instance_wide()`, `('public', world)`, on
purpose. 077's registry
WITH CHECK admits exactly that declaration, as it does for `frames` and
`contexts`. The backfill used to walk `perspectives` on `owner_agent_id` like
`recall_events`. Since the DS auto-wire records an `owner_agent_id` on its
per-evidence and per-edge perspectives, that walk made `verify --legacy-owner
platform` fail after every perspective an operator-linked agent wrote, until a
re-run moved the row into the operator's group, against the writer's
declaration. A moved perspective stays `public`, so nobody lost read access. Its
owner group can UPDATE it (117) where nobody could before. Rows an earlier run
moved are left as they are.

**`communities` is not re-owned either, for the same reason.** Its one writer,
`CommunityRepository::create`, declares `TenancyDecl::instance_wide()` and
projects the community's own group (068's id-preserving shape) without making
that group the row's owner: a community's directory entry is how others decide
whether to join it. The backfill used to re-stamp every world-owned community
to `('public', communities.id)`, and `verify` counted every world-owned
community as residue in every mode, so each community created after a run
failed the pre-flight until a re-run moved it, against the writer's
declaration. A moved community stays `public`; its own group can UPDATE or
DELETE it (115, 117) where nobody could before. Communities an earlier run
moved are left as they are.

A fifth arm, **legacy `ownership` transcription**, ran between (3) and (4) until
PR-22. It re-fired migration 071's write-through trigger over every `ownership`
row with no `tenancy_transcription_log` entry, and `verify` carried two matching
checks. Migration 084 retires the table, and its second pre-flight now holds
that gate: it **refuses to drop `ownership`** while any non-public row lacks a
ledger entry. Run the backfill to completion BEFORE applying 084 — if the
pre-flight fires, that is what it is telling you.

### When the backfill leaves rows behind

`verify` fails and names the offending ids. The usual cause is a claim whose
`agent_id` names an agent that does not exist — `claims.agent_id` has **no
foreign key** to `agents`, so a dangling author is possible and phase 0 (which
joins `agents`) cannot mint a group for it. Those claims are deliberately left
`('public', world)` rather than mis-stamped.

`backfill_claims` detects a non-zero residual and **resets `last_id` to NULL**
so a re-run genuinely retries instead of finding nothing past a stale cursor.
To rewind by hand:

```sql
UPDATE tenancy_backfill_progress SET last_id = NULL WHERE entity = 'claims';
```

Fixing the underlying rows means repointing `claims.agent_id` at a real agent
(or creating the missing `agents` row). Do not stamp them by hand.

### If `verify` complains about function ownership

```
FAIL: public.epigraph_node_tenancy is owned by 'epigraph_app', not 'epigraph_maintenance'.
```

Migration 070 skips its `ALTER FUNCTION … OWNER TO epigraph_maintenance` when
that role does not exist, because migration 060 only `RAISE NOTICE`s if the
migration role lacks `CREATEROLE`. The migration still reports success. Provision
`epigraph_maintenance` out of band and **re-apply 070** (it is idempotent).
Deploying past this is not safe: 070's bodies become RLS-filtered at PR-17 and
arm (b) then stamps a private endpoint public. Migration 086's read helper is
subject to the same check; 071's shim was too, until PR-22 retired it.

## Operator binding

**The invariant.** Every writing agent is irrevocably tied to one individual
human account, and there may be many humans. Once a database is ARMED (below),
a claim may be INSERTED only when its author is BOUND, and, when the session's
authenticated principal is not the author, only when that WRITER is bound too
(see "Who is checked" below; the supersede exceptions, restating a retired
claim, are under "A linked agent writes only where its own operator
writes"). `claims.agent_id` of an existing claim is changed
only by a privileged session (since migration 123, not by a platform-custodian
principal on an application session either: "The custodian role" below),
`OPL02` for anyone else, and is then checked like an insert. Bound means:

* (a) a **human operator**: an agent with a live row in the maintenance-only
  registry `human_operators` whose recorded OAuth client (the one client the
  registration was made for) is still an ACTIVE `client_type = 'human'` client
  of that agent. Neither half alone counts: being named as some link's operator
  never makes an agent a human, and a dynamic client registration is typed
  `human` too. Keying on the recorded client means suspending it suspends the
  human: minting a fresh active client for the same agent (the application
  role may register clients, but not update them) does not revive it, and
  neither does the admin approval (`epigraph_oauth_client_approve`, which
  since migration 188 only a maintenance session may EXECUTE; the REST route
  `POST /api/v1/admin/clients/:id/approve` answers 501 MOVED): only a
  privileged session takes a client out of `suspended` or `revoked`
  (`oauth_clients_reactivation_guard`, `42501` otherwise; promoting a
  `pending` client is unaffected). Register
  and revoke with `epigraph-operator register-human-operator --agent <id>
  --client <oauth client id> --reason <text> [--apply]` /
  `revoke-human-operator --agent <id> --reason <text> [--apply]` (maintenance
  DSN). `--client` is REQUIRED: the operator names the human's own OAuth client
  rather than letting it be inferred, because the application role may insert
  `oauth_clients` rows, so "the agent's one active human client" could be a row
  an application session planted before the human was registered. Register
  refuses a client that is not an active `human` client of that agent, and an
  agent already registered for a different client. Verify the recorded
  `human_operators.client_id` after registering. Match `--client` to an
  out-of-band record of the person's own client (when and how it was created),
  never to a listing of active `human` clients: `oauth_clients` carries no
  provenance column, so a row an application session inserted (with an id,
  name and timestamp of its choosing) looks the same as an administrator's. The registry's rules and its audit live on
  the table itself, so a direct maintenance `INSERT` / `UPDATE` meets the same
  checks and leaves the same `security_events` row as the command; revoke is
  final (a revoked row takes no change at all) and stops every agent
  live-linked to that human at once; or
* (b) the holder of a **live link to a human operator**: an `operator_links`
  row for the agent with `retired = false` whose operator is (a) (recorded by
  `epigraph-operator link`, or by a stdio process's own startup on a
  maintenance DSN). An agent has ONE operator for life: a link to a second
  human is refused, live or retired, and never re-pointed. And a NEW link can
  be recorded only to a registered human operator, armed or not
  (`operator_links_operator_is_human`; link rows are permanent, so a link to a
  non-human could never be corrected); an exact re-link of an existing link is
  never refused by it. Every link row recorded, by any path, writes one
  `operator.link_recorded` `security_events` row.

Anything else is refused with SQLSTATE **`OPL01`**.

**Who is checked.** `claims.agent_id` is a column the writing session supplies
(REST takes it from the request body), so binding it alone would let any
session write as any bound author. The trigger therefore also binds the
session's authenticated PRINCIPAL (the one `ScopedPool` stamps from the
request's viewer) whenever it differs from the author: that writer must be
bound (`OPL01`), must write the owner group (`OPL02`, below), and may name as
author only a bound agent of its OWN human (`OPL01` / `OPL02` otherwise). The
one exception is the author a supersede INHERITS, which is exactly what the
supersede act writes: a new row naming `supersedes` whose predecessor is a
DIFFERENT claim that carries the same author, is owned by the same group, is
already retired (the act retires it first, in the same transaction), and has
no other current successor; and, on an application session, that predecessor
has never been restated by that author before, current or retired (migration
123: before it, "no other CURRENT successor" alone re-admitted a predecessor
whose successor had been retired, so retire-and-restate doubled the current
claims under the identity each round). The supersede act
(`ClaimRepository::supersede_act_conn`, since ownership P3, backlog 3d02368f)
credits the successor to its writer (the stamped actor, or on a claims:admin
borrow the calling admin) and records that writer as the successor's
`AUTHORED` act edge, so the act meets the writer branch of this rule with
author == writer, and the predecessor keeps its author; successors written
before P3 keep the author they inherited (no backfill). Since migration 439
(backlog 09c2f9d0) an application INSERT of the inherited shape gets no
relief: a writer that is not the successor's author is checked like any other
writer (bound, a writer of the owner group) and the author is attributed to
the writer's human, so another human's agent is refused `OPL02` (migration
185, ruling R-85, had checked such an INSERT on its writer alone). A retired
inherited author is still relieved of `ROL01` inside
`epigraph_require_attributable`; a RE-OPEN of such a successor is attributed
the same way. A fresh claim never names a retired identity,
however `supersedes` is posed (at a current claim, at a claim in another
group, as a second successor, at an already-restated claim, or at the claim
itself). A privileged session keeps
the "no other current successor" rule, so a custodial revision of a canonical
claim that retired duplicates point at still works. No claim names ITSELF in
`supersedes`: a statement that sets it to the row's own id is refused
(`OPL02`) on every session, armed or not (migration 123). Nor can an existing claim's lineage be laundered: once
armed, an application session may not clear `claims.supersedes`, nor re-point
it on a claim that stays current (`OPL02`); setting it on a claim that had
none, and re-pointing it while retiring the claim in the same statement (the
dedup and consolidate acts), are unchanged, except that a claim that stays
current never names a predecessor in another owner group (below); re-opening
such a claim later is checked as an insert ("Scope" below).

**A lineage stays in its owner group (`OPL02`, migration 153).** Once armed, on
every session but a privileged one, a claim that is CURRENT after the
statement and names `supersedes` must be owned by the same group as that
predecessor: at its insert, at a re-open, and when `supersedes` is first set
on a claim that stays current. Before 153 a writer could declare its own
group on a claim naming, say, a world-owned corpus claim it cannot retire;
that current successor blocked the corpus claim's custodial supersede (the
inherited-author rule needs "no other current successor") and showed up in
the claim's version history. The supersede act declares no owner, so it
inherits the predecessor's group and never meets this; a writer that writes
both groups supersedes in place. A retired row may still name a claim in
another group (the dedup and consolidate acts' shape), and a privileged
session is not checked. The rule compares groups only: a writer of the
predecessor's OWN group can still attach a second current successor there,
with the same effect on that claim's inherited-author supersede. The world
group has no writer memberships by design, which keeps the corpus out of that
reach; `docs/deploy.md` (migration 153) checks it before arming. Rows written
before arming are not revisited; the census is in the same section. With a principal
equal to the author, or a privileged session, the author is the one checked.
An APPLICATION session with NO principal (a write on an unstamped connection)
is an unbound writer: refused `OPL01` once armed, so a path that forgot to
stamp its viewer fails closed instead of writing as the author its request
named (with the valve open, the author is then the one checked). The REST
handlers whose request may name an author (`POST /api/v1/claims`,
`/api/v1/submit/packet`, `/api/v1/hypothesis`, `/api/v1/policy-challenges`)
write on a transaction stamped with the caller's viewer, so the caller is the
writer the trigger binds; any other claim write on an unstamped application
connection (a CLI run on an application DSN, a job with no viewer) is refused
once armed and must be stamped or run on a maintenance DSN. Consequences to
decide before arming: a write whose principal is an identity that can never be
bound (a non-human OAuth client authoring on another agent's behalf, such as a
decomposition tool posting atoms under the parent claim's author) is refused
once armed. The MCP `claims:admin` borrow is bound on its CALLER, not on the
server agent whose stamp it borrows (migration 389), so an admin bound to no
human is refused there (`OPL01`) however the server agent is bound. The borrow
is RECORDED (migration 439): `begin_claim_act` calls the definer
`epigraph_record_admin_borrow` on the borrowed transaction, which refuses
unless the session principal is the registered 'mcp-server' system agent
(`ABR02`) and the caller's client is a live `claims:admin` grant (`ADM02`),
writes a `claims.admin_borrow` audit row, and records (transaction,
predecessor, caller). A successor of that predecessor written on that
transaction by that server agent is credited to the recorded caller, which
must still be bound (`OPL01`), hold its own declared `claim_write` scope in
the group (`AGS01`) and meet the role-holder rule (`ROL01`), but is not held to
its own human's membership of the group (`OPL02`): the audited admin grant is
that authority, and row security still holds the act to the server agent's
writable groups. The record is the only thing that names the caller (migration
440; the transaction setting 389 used, which any session could set, has no
reader): the claims trigger, `claims.retired_by` (398's guard and the retiring
statements) and the supersession act edge (432's guard) all read it, the last
two through `epigraph_admin_borrow_caller(claim)`, which answers only for the
recorded claim, in the recording transaction, under the recording principal.
Without a record the act is the server agent's own, and the record is not
keyed on the login. Every borrowed claim has its own record
and audit row: a batch dedup records each source on its one transaction. The
act names the calling admin in what it writes about itself (a mark's
`marked_by`, the cascade deferral and the applied row its replay writes),
never the lending agent: the deferral definer admits the caller of a borrow
recorded for its own subject on its own transaction beside the session
principal, and refuses anyone else (`CX02`). An un-mark is the one borrow whose
act commits on another connection: its gate records the borrow through the
recorder and rolls back, and the maintenance transaction that carries the
un-mark re-checks the registration and the grant and writes the
`claims.admin_borrow` row itself (`details.act = 'unmark_duplicate'`, no
`admin_borrow_acts` record), so the row stands exactly when the un-mark does.
The server agent's registration is an
operator step (`epigraph-operator register-system-agent --role mcp-server`);
until it is made every borrow is refused `ABR02`.

**A linked agent writes only where its own operator writes (`OPL02`).** A claim
written by a live-linked agent must be owned by a group its operator holds a
live `writer`/`admin` membership in: normally the operator's personal group,
never another human's group, and never the agent's own personal group. A claim
written by a human must be owned by a group that human writes (on the claims
path a human is scoped like everyone). The
same rule guards the membership door: a `writer`/`admin` row for a live-linked
agent is refused unless its operator writes that group, so another human
cannot enrol my agent to write evidence, edges or beliefs in their group. Both
refusals are SQLSTATE **`OPL02`**. Only a privileged (maintenance) session
crosses groups and humans. Since migration 123 (operator ruling OQ-1 (b)) a
session whose principal holds `role:platform-custodian` is relieved of
nothing on an application session: the principal is a stamp the application
role sets, and holding the role is not using it. A custodial write is made on
the maintenance DSN with `epigraph-operator custodial-supersede`, which
records a `platform.custodial_act` against the actor's live assignment. The
privileged session is not relieved of `OPL01` either, except for a supersede
whose successor inherits a retired predecessor's author and group: that
supersede is admitted whatever the author's binding, retired-linked or
unlinked (the platform corpus's edit path, "Existing rows"). Since ownership
P3 `custodial-supersede` credits the successor to the CUSTODIAN (the actor)
in the predecessor's group, and rolls back unless the successor's author is
the actor; its `platform.custodial_act` record names the writer and the
predecessor's author. A re-open of a
claim, and any change of an existing claim's lineage, on an application
session is checked exactly as that session's insert would be. A consequence: an
agent whose membership in its operator's group was REVOKED writes nothing (its
default declaration falls back to its own personal group, which `OPL02`
refuses); ending an agent's writes is a revoke or a retire. Residual, named: a
writer row that predates the link, or outlives the operator's own membership,
is not revisited by the door; `epigraph-operator link` lists such rows as
`FOREIGN-WRITE` and revokes them with `--revoke-foreign-writes`, except a
group's last admin row, which it keeps and reports (in a team, make another
member an admin and run it again; in a personal group no command does that, so
the row stays). It does not refuse the link, because any application session can
enrol an unlinked agent as a writer in its own group. The query in "Existing rows"
audits them. `OPL02` holds whenever the database is armed, whatever the valve says. The refusal is a
trigger on `claims` (`claims_require_tenancy_then_operator_binding`, migration
122, named to fire after the tenancy trigger fills an inherited owner), so it
holds for every claim INSERT on every path: REST, MCP over HTTP and stdio, the
CLIs, workflow ingest, default and explicit tenancy declarations, and a raw
`INSERT` on any role (an unstamped application session included, as above).
`ClaimRepository::default_decl_for_author` runs the same check before it
resolves a personal group, so no group is provisioned for a refused author.
The MCP document ingests (`ingest_document`, `ingest_document_inline`,
`ingest_document_spine`) resolve their owner group with reads only
(`IngestTx::owner_decl`) and ask the claims trigger's own questions first:
`OPL01` for an author not bound to a registered human (asked of every author,
since an acting link does not read the human registry), then an acting link's
operator group or else the author's own personal group, then the trigger's
writer scope on that group (`OPL02` for a link that is not acting, and for an
author bound only through the client allowlist). The detached ingests run
that check synchronously, before they spawn the walk (which writes the paper
row inside its own transaction), so a refusal reaches the caller instead of
the background task.
Workflow ingest authors every row as ONE shared system agent under that agent's
own stamp, so the database sees only it; its request paths therefore bind their
real CALLER before writing (`OPL01` for an unbound caller, `OPL02` for a caller
whose human does not write the group the system agent's rows land in, and
`OPL02` for a caller that does not belong to the system agent's human, which
holds with the valve open too: the valve never lets an unbound caller write as
the bound system identity). Once the
system agent is live-linked to one human, another human's callers are refused
rather than writing into that human's group; a per-operator system identity is
the follow-up that lets them ingest workflows.

**A personal group carries no curator boundary for workflow plans
(accepted, ruling be6ab08c; backlog 9d734ac3).** A group-tenancy workflow
ingest (`tenancy: {"visibility": "group", "owner_group_id": G}`) admits a
caller that ITSELF holds a live writer or admin membership of `G`. Linking an
agent to a human `H` gives it a writer row in `H`'s personal group, so in
that group every agent linked to `H` passes the own-membership check and
can ingest, `add_step` and `evolve_step` the private plans there (the
owner-group writer arm). This is accepted. A plan that needs a curator
boundary, such as an approved science lineage or a pinned workflow, must be
owned by a TEAM group, whose membership is granted agent by agent
(`crates/epigraph-api/tests/workflow_ingest_group_tenancy.rs` pins both
ownerships).

### System agents (migration 148)

Which agent IS that shared system agent is recorded, not derived. Migration
148's `system_agents` maps a role (`workflow-ingest`) to an agent; it is written
only by a maintenance session (`epigraph-operator register-system-agent`),
audited (`operator.system_agent_registered`) and immutable. Both resolvers
(the executor's `get_or_create_system_agent`, which the REST policy route
delegates to) read it first:

* a registered row wins, always: no key lookup, no create;
* no row on an ARMED database refuses before writing anything (the session
  valve does not change that: it relieves the binding only);
* no row on an unarmed database keeps the pre-148 behaviour (look the agent up
  by the key derived from the public constant `"workflow-ingest-system"`,
  create it on a miss), so fresh installs and test databases need nothing.

Registration records the agent's key at that moment, and the `agents` table
then refuses that key to any other agent, on every path and every role. So
the order is: register (its own committed transaction) BEFORE rotating the
system agent's key, then live-link it, then arm. A document, a workflow or a
provenance request can never name the system identity as an author: the
legacy key, and any author that resolves to a registered system agent, is
skipped by ingest and refused (400) by `POST /api/v1/claims/:id/provenance`
and `POST /api/v1/agents`.

A registered system agent is bound with a LIVE link only. No definer may give
it a RETIRED link (a retired link is permanent and never promoted, so it would
leave the agent unbindable behind an immutable registration), and it is never
registered as a human. `epigraph-operator link-legacy-authors` excludes every
registered system agent itself and prints an `AUTO-EXCLUDED` line for each; a
direct call of the bulk tie that does not exclude one is refused as a whole.

**Scope: claim INSERTs.** The trigger governs claim INSERTs, changes of
`claims.agent_id`, the clearing or re-pointing of an existing
`claims.supersedes` (above), and a claim becoming current again
(`is_current` false to true), which the trigger checks as an INSERT of that
row on every session but a privileged one (a custodian principal included,
since migration 123; before it the instance-admin exemption skipped the
check). The inherited-author rules therefore hold across statements: retiring a successor, adding a second one and re-opening the
first, or re-pointing a successor while retiring it and then re-opening it,
meets the same refusal as the one-statement form. No repository or route
re-opens a claim. A first `supersedes` on a claim that stays current is
checked for its predecessor's owner group (migration 153, above). Every other
claim UPDATE (content, truth value, labels,
retiring a claim, a first `supersedes` set while retiring the claim, properties,
embedding: the retire half
of a supersede, a dedup, a relabel, a re-score) is gated by tenancy row
security alone, not by `OPL01` / `OPL02`. On a schema with only this series' policies
that is the owner-group rule: an update needs the row readable and its owner
group in the session's writable set, so one human's agent cannot update
another human's claim, but an UNBOUND agent can still update claims in a group
it writes (its own). A database that still carries the orphan permissive
`*_privacy` policies (no `WITH CHECK`, `USING` true for every non-sealed row,
OR'd with the tenancy policy) admits ANY claim UPDATE from any application
session, other humans' group-private claims included, and arming does not
change that. So for claims too, do not rely on arming for update isolation
until those policies are removed. Other rows that name an agent (evidence,
challenges, DS mass, edges, perspectives, recall events) are likewise gated by
tenancy (row security and the `OPL02` membership door), not by `OPL01`: an
unbound agent that holds a writer row in a group can still write those rows
there once armed. Extending the binding to updates and to those rows is an
open decision, not an oversight. Surfaces:

| surface | what the caller sees |
|---|---|
| HTTP | `403`, body starts `OPL01:` (and names the fix) or `OPL02:` |
| MCP | `INVALID_REQUEST`, message carries `OPL01` / `OPL02` |
| Rust | `DbError::OperatorLinkRequired` / `DbError::OperatorScopeRefused` (`is_write_authority_refusal()`) |

**The fix** is an operator action on a maintenance DSN:

```bash
EPIGRAPH_OPERATOR_MAINTENANCE_DSN=... \
  epigraph-operator link --agent <agent id> --operator <human operator agent id> [--apply]
# or, for a stdio fleet identity, before its first start:
EPIGRAPH_OPERATOR_MAINTENANCE_DSN=... \
  epigraph-operator link --agent-model <model> --agent-system-prompt-hash <hash> \
    --operator <human operator agent id> [--apply]
```

`link` refuses an operator that is not a human operator, and refuses an agent
that is the principal of an un-revoked OAuth client (see "HTTP principals"
below). It is idempotent; a dry run is the default.

### Arming, and the valve

Applying migration 122 enforces nothing. Enforcement starts when a maintenance
session arms the database, once:

```bash
EPIGRAPH_OPERATOR_MAINTENANCE_DSN=... epigraph-operator arm-operator-binding            # census only
EPIGRAPH_OPERATOR_MAINTENANCE_DSN=... epigraph-operator arm-operator-binding --apply    # arm
```

The census lists every agent that authored claims in the last `--recent-days`
(14) and is not bound; `--apply` refuses while that list is non-empty unless
`--allow-unbound-writers` records that stopping them is the decision. Arming is
**one-way**: there is no disarm function, and the maintenance role holds no
UPDATE or DELETE on `operator_binding_arming`. The api and mcp servers log at
boot whether the database is armed, and REFUSE TO START (exit 1, `ERROR:
refusing to start: ...` on stderr) when their DSN is privileged
(`epigraph_bypass()` is true) on an armed database, whatever the valve says:
on such a DSN the trigger checks the author column alone and relieves the
cross-human scope (operator ruling OQ-7 (b)). `epigraph-mcp` refuses on every
transport, stdio included. An unarmed database is not refused at boot, but a
unit keeps re-reading its posture while it serves
(`EPIGRAPH_REQUEST_UNIT_RECHECK_SECS`, 30 s by default, clamped to 1..300 s)
and exits 1 (`ERROR: stopping: ...`) once it finds itself on a privileged DSN
of an armed database, so arming under a running privileged unit stops it. A
failed re-read is a WARN and the unit keeps serving; only the boot read fails
closed.

The only runtime relief is per process:
`EPIGRAPH_OPERATOR_LINK_ENFORCEMENT=off`. It is read once at boot, logs a WARN
on every boot while set, and makes every connection the process's `ScopedPool`
opens carry the session setting `epigraph.operator_link_enforcement = 'off'`,
which the binding check honours. It relieves `OPL01` ONLY: the cross-human
scope (`OPL02`) keys on arming alone, so no valve lets one human's agent write
into another human's group, and no valve lets an UNBOUND writer, or another
human's agent, name a bound author (a human, any human's agent, or a RETIRED
identity tied to a human): with the valve open an unbound writer may author
only as itself or as another unbound identity. A RETIRED identity stays scoped
by its human too: stamped as itself, or named on an unstamped session, it
writes only into a group its human writes, never into another human's group or
the world group (`OPL02`). What the valve does relieve
inside one human is the binding itself: a fresh claim naming the writer's own
human's retired identity is `OPL01` with the valve closed and admitted with it
open. Any other value, including a typo, leaves
enforcement ON. It reaches only `ScopedPool` connections (every request unit
and operator CLI); any other pool, and a transaction-mode pooler, stay
enforced. The setting is a transport, not an authority boundary: any raw
session can set a custom setting.

**Trust boundary: the principal is a stamp, too.** The session principal the
binding checks (`epigraph.principal_id`, with the group settings) is set by the
application role itself, which is how `ScopedPool` stamps a request, and
tenancy row security trusts the same stamp. A holder of the APPLICATION DSN
that issues raw SQL can therefore stamp any identity it knows the id of (agent
and human ids are not secrets: they author ordinary claims): a bound agent, a
human, or a platform custodian (since migration 123 the last gains it
nothing: no application session is relieved of `OPL02`). The
binding constrains the code paths that stamp from an authenticated viewer; it
is not a defence against a process that holds the application DSN and
misbehaves (a compromised request unit, or any agent container given that
DSN). That boundary is the DSN: who holds it, and a separate maintenance DSN
for every privileged act. Arming is no substitute for it.

### Stdio agents under D9

A request-serving process holds only the application DSN (operator decision
D9), where `epigraph_link_operator` is refused (`42501`). A stdio agent with
`EPIGRAPH_OPERATOR_ID` therefore cannot record its own link. The host records
it first (`epigraph-operator link`, above); the agent's startup reads the actor
record and, when it already names the declared operator, starts without calling
the link function. Without a recorded link the startup exits with a message
naming that command. A fleet identity is derived from the model and a hash of
its stable prompt files, so a changed prompt file is a new, unlinked agent:
run `link` at every spawn.

### HTTP principals

An agent with ANY operator link is refused an OAuth token and a viewer over
HTTP (migration 107: operated agents are stdio-only). So a non-human OAuth
principal (a `service` or `agent` client) that writes over REST can be neither
linked (it would lose HTTP) nor left unlinked once armed (`OPL01`). `link` and
`link-legacy-authors` refuse or skip such agents rather than cut them off, and
the arming census lists them if they wrote recently. Decide how each is bound
before arming: the author-binding allowlist below is the way to bind one.

### Arm (c): the author-binding allowlist (migration 149)

A third way to be bound, after (a) and (b): **the agent of an OAuth client the
operator NAMED** on the maintenance-only registry `author_binding_clients`,
bound to the registered human operator its row names. `epigraph_author_binding`
reads `client_allowlist` for it and `epigraph_human_of` returns that human, so
every check above applies unchanged: a bound allowlisted writer writes only
into groups its operator writes (`OPL02`) and names only authors of its own
human (`OPL02`).

* **What it binds.** One client's AGENT, keyed on the session stamp (the
  agent), not the client: any process holding that agent's private key writes
  as the bound agent too. Every condition is re-read on every check: the row is
  not revoked; the client is `active`, a `service` or `agent` client, still on
  the agent the row pinned, and that agent's only non-revoked client; the agent
  is not a human, holds no link of any state (a link always wins), operates no
  agent and is not a registered system agent; the operator is a live
  registered human that is not itself linked. Suspending or revoking the
  client, revoking the human, or creating a second client for the agent
  unbinds it at once.
* **What it does not do.** It is not an operator link: the mint's
  operated-agent refusal does not consult it, so the client keeps minting
  tokens and keeps its viewer, and an operated agent is still refused whether
  or not it is allowlisted. The registry is still read on the request path,
  for other questions: the bearer layers read it to check a DELEGATED run
  token's delegator, and the run-token grant before it mints one (below); and
  viewer resolution (`epigraph_live_memberships`, so webhook delivery too)
  reaches it through `epigraph_human_of` and role derivation and, for
  personal-group rows, reads it directly (migration 235); and the agent card
  (MCP `find_agent` / `get_agent`, the REST agent search) reads it on the
  caller's own connection to show an allowlisted agent's operator. The 149
  entry of `migrations/README.md` lists the readers found on 2026-11-23;
  grep `author_binding_clients` for the current set. It is
  not an ownership relation (the human does not own the agent's claims). And
  it does not reach the membership door (`epigraph_require_operator_scope`
  reads links only).
* **The door gap.** Because of that last point, an allowlisted agent's
  evidence, edge and belief writes into a group its operator does not write
  are not refused by the binding, although its claims there are (`OPL02`).
  `allow-author-binding-client` lists the agent's live writer/admin rows in
  such groups (`FOREIGN-WRITE`) and revokes them under
  `--revoke-foreign-writes`, except a group's last admin row, which it keeps
  and reports. Each revoke marks the group for re-keying, and the run writes
  one audit row.
* **Authoring as itself.** The allowance binds a WRITER into its operator's
  groups; it does not re-home the agent's own authorship. A write that names
  the allowlisted agent as its own author on the default declaration lands in
  the agent's own personal group, which its operator does not write, so it is
  refused `OPL02` once armed, also with the session's valve open (where,
  without the allowance, it was admitted). Allowlist a client only when its
  writes land in groups the operator writes, for example packets authored by
  the operator's live-linked agents.
* **Operating it.** `epigraph-operator allow-author-binding-client --client
  <oauth client id> --operator <human operator agent id> --reason <text>
  [--revoke-foreign-writes] [--apply]` and `revoke-author-binding-client
  --client <id> --reason <text> [--apply]` (maintenance DSN; a dry run rolls
  back with its audit row). The client must have minted once (its agent is
  pinned from it). The command prints the binding the agent actually has and
  exits non-zero with `ALLOWED-BUT-INEFFECTIVE` when the allowance does not
  bind. Each allowance and revoke writes one `platform.` `security_events`
  row, which no application session can forge. Revoke is FINAL for that
  client (mint a new client to allow again); no session deletes a row, and
  the FKs are `ON DELETE RESTRICT`, so an agent, operator or client ever
  allowlisted cannot be deleted (122's `human_operators` parity). The revoke
  command prints `REVOKED`, `ALREADY-REVOKED` (with when and by whom; exit 0)
  or `NOT-ALLOWED` when no allowance row names the client (exit 1: usually a
  mistyped id, and the real allowance is still live).
* **After a revoke** the agent belongs to no human again. A revoked allowance
  has no retired state (unlike a retired link, whose agent still belongs to
  its human): `epigraph_human_of` returns NULL for it, so its past claims,
  including those in its operator's groups, are attributable as an unbound
  agent's are, exactly as before the allowance.
* **Incident response.** Revoke the allowance AND the client. Suspending the
  client alone is not a durable unbind: a privileged re-activation re-binds.
* **Links.** A new operator link of an allowlisted agent is refused (`55000`)
  while its client is not revoked, because a link would make the agent
  stdio-only and end its client's HTTP access; revoke the allowance first. The
  legacy-author tie skips such an agent as an OAuth principal and never meets
  the refusal.
* **The MCP HTTP listener** refuses to start, and refuses every call, while
  its signer agent is allowlisted, as for a human signer.
* **The arming census** counts an allowlisted author as bound and lists, as
  `OUT-OF-SCOPE`, its recent claims in groups its operator does not write;
  `--apply` refuses on them under the same `--allow-unbound-writers`
  override. The census reads authors, not writing principals: it sees writer
  scope only where the author was also the writer.

### Non-interactive service filer

A filing service (for example a daemon beside an experiment orchestrator or an
instrument driver) writes claims, evidence and edges as ITS OWN agent, shown
as operated by a named human. It uses arm (c) above. It is never an operator
link, because a link makes the agent stdio-only and ends its HTTP access
(migration 107; `operated_agent_token.rs`). The end-to-end test is
`crates/epigraph-api/tests/service_filer_identity.rs`, which runs armed, on
the application role, with the token the client really mints.

**Setting one up (operator, in order).**

1. Register a `client_type = 'service'` OAuth client (legal-entity fields,
   approved to `active`), with `granted_scopes` limited to `claims:read
   claims:write evidence:write edges:write`. Give it no admin scope. Keep its
   secret in a file that only the filer process reads.
2. Mint one `client_credentials` token for it. The first mint creates the
   client's agent and pins it to the client; an allowance needs that agent.
3. On the maintenance DSN, run `epigraph-operator allow-author-binding-client
   --client <oauth client id> --operator <human operator agent id> --reason
   <text> --apply`. This calls migration 149's
   `epigraph_allow_author_binding_client`, and the binding it prints must be
   `client_allowlist`.
4. Give the agent a `writer` membership of the ONE team it files into:
   `epigraph-operator group-member add --group <team> --agent <filer agent>
   --role writer --reason <text> --apply`. The command refuses with `GRP04`
   before step 3 (the agent belongs to no human yet) and with `GRP03` for a
   team the operator does not write; the test asserts both.

**Writing.** Call the kernel REST API (for example `POST
/api/v1/submit/packet`, a claim with its evidence) with the client's bearer
token, and name the team: `group_id = <team>`.
* Without `group_id` the route picks a default
  (`docs/tenancy/claim-visibility-controls.md`). That default can be the
  agent's own personal group, which is refused `OPL02` once armed
  ("Authoring as itself" above).
* The operator's personal group is refused 403, because a personal group is
  never a team.
* `GET /api/v1/claims/:id` shows the filer's agent as `authored_by.agent` and
  the operator as `authored_by.human`.
* Report a workflow run with `POST /api/v1/workflows/hierarchical/:id/outcome`
  (`claims:write`). For a workflow the team owns, the report is recorded with
  the filer's agent as its reporter and counts toward promotion, as any writer
  of the owning team's does. Send an `idempotency_key` so that a retried
  report is recorded once. After the allowance is revoked the workflow reads
  as missing (404) and nothing is recorded.

**What the one membership does and does not confine.** The `OPL01` and
`OPL02` refusals here hold only once the binding is ARMED ("Arming, and the
valve" above). Before that, only row security and the route's team-write
check apply.
* Armed, a team the operator does not write is refused `OPL02` for claims,
  even if the agent holds a writer row there. Unarmed, that writer row admits
  the claim.
* The filer's CLAIMS can go into EVERY team its operator writes, not only the
  team of step 4. Migration 206's `epigraph_writable_teams` gives an agent
  each team its live human writes (owner decision D-V3), and 149 makes the
  operator that human, so the packet route admits a claim into such a team
  with no membership of the filer's own. The test pins this as observed.
* Migration 149 leaves evidence, edge and belief writes outside a packet to
  the membership, not to the binding (the door gap above). For those writes,
  the membership is the limit. The test shows it: `POST /api/v1/evidence` on
  the filer's claim in its own team is written, and on its claim in another
  team of the operator it is refused 403.
* So a claim the filer files into another of the operator's teams (for
  example by omitting or mistyping `group_id`) is stranded: the filer cannot
  later attach evidence or edges to it outside a packet.
* To keep a filer's claims out of the operator's other teams, choose an
  operator who writes only the target team. Whether D-V3 should exclude
  allowlisted agents is an open question.

**Extensions.** The token exchange (`grant_type` token-exchange at
`/oauth/token`, audiences in `EPIGRAPH_TOKEN_EXCHANGE_AUDIENCES`) works for the
filer's token. It returns a token for the same agent with the same scopes, for
at most five minutes, and the kernel refuses that token.

**Not the MCP HTTP listener.** The listener refuses to start, and refuses every
call, while its SIGNER agent is allowlisted (149). So never run a listener as
the filer's agent; the filer writes over kernel REST.

**Incident response.** Revoke the allowance AND the client (above). Once the
binding is armed, the filer's next claim write after the revoke is refused
`OPL01`. That happens at once, with the same token and its membership still in
place.
* Its other writes to the team fail because the membership no longer counts:
  a membership of a keyless team made by the team verb (step 4, a
  `did:epigraph:group:` key) counts only while the agent has a live human
  (migration 236's `epigraph_live_memberships_unbound`), so once the
  allowance is revoked the team's claims read as missing to the filer (404),
  armed or not. The test shows this, armed, for an evidence write.
* A membership of a group with its own key (not made by the team verb) does
  not lapse that way. Unarmed, revoking the allowance does not stop the
  writes such a membership admits, so revoke that membership as well,
  through the group's own membership path (the team verb's `group-member
  remove` acts only on verb-made teams).

### Delegated run tokens (dormant until armed)

An operated agent is stdio-only, with ONE carve-out: a delegated run token.
Such a token is an ordinary `agent` access token for the operated agent
whose `dlg` claim names the agent of the OAuth client that asked for it (the
DELEGATOR). The run-token grant below mints one.

**What is checked, on every request that carries `dlg`.** The REST bearer
middlewares (`middleware/bearer.rs::admit_delegated`, right after the
revoked-token check) and the MCP dispatch (`call_tool`, before any other gate,
the lineage write or the tool) check a delegated token on EVERY request,
whether or not the route or tool resolves a viewer. A token without `dlg`
reads nothing extra. A delegated token is refused unless:

* it carries no scope outside the delegated ceiling,
  `epigraph_auth::DELEGATED_SCOPE_CEILING` (`claims:read claims:write
  evidence:submit edges:read edges:write agents:read`): no group or agent
  management, no webhooks, no client or admin-only scope. A retired scope
  (`epigraph_auth::RETIRED_SCOPES`) a token still carries is ignored, not
  refused. `AuthContext::has_scope` also never answers `true` outside
  the ceiling for a delegated context, so no `claims:admin` arm runs for one;
* the process read `EPIGRAPH_RUN_TOKENS=on` at boot (both `epigraph-api` and
  the MCP HTTP listener; unset or any other value, every `dlg` token is
  refused with no read, and a value other than `on`/`off` is warned about at
  boot);
* `AgentRepository::delegated_principal_pool` answers `Some`, in one read:
  * the delegator is bound through arm (c) above (`client_allowlist`: the
    allowance is live, its client `active` and the agent's only client);
  * the delegator's human (`epigraph_human_of`) is the operator of the
    operated agent's ACTING link (not retired, writer row live);
  * the delegator itself holds a live `writer`/`admin` membership of that
    operator's group. Grant it as a membership; a link would make the
    delegator operated.

The viewers and the ownership gate reuse that one answer for the request.
Refusals are logged (`auth.delegation.rejected`) with the principal, the
delegator and the jti, never the token.

**What a live delegation can do.** The viewer is the operated agent's OWN
membership set, exactly as on stdio: never the delegator's. The delegator's
writer row is a precondition of admission, not a bound on the token. What the
token may WRITE is bounded by the database's operator-scope rule (migration
122, `OPL02`, armed): only into groups the operator writes, never into the
agent's own personal group or another human's. Claim OWNERSHIP follows the
stdio actor arm: the token may retire, supersede or relabel a claim authored
by ANY agent whose link record, in any state, names the same operator,
including the operator's other live agents, not only its retired
predecessors.

**Revocation.** Each of these refuses the next request, on a long-lived MCP
session too, with no restart: revoking the allowance (final), suspending the
delegator's client, giving the delegator's agent a second client, revoking the
delegator's writer row, retiring the agent's link or revoking its writer row,
and revoking the token's jti. Disarming the switch needs a restart.

| Site | A live delegation |
|---|---|
| Any REST route or MCP tool | admitted within the ceiling |
| REST viewer (`middleware/bearer.rs::extract_viewer`) | the agent's own viewer |
| MCP viewer (`tools/viewer.rs::request_viewer`) | the agent's own viewer |
| Claim ownership (`require_owner_or_admin`) | the actor arm, as on stdio; never the `claims:admin` arm |
| Federated tools (`enforce_federated_scope`) | refused (the bearer is never forwarded) |
| Webhooks | refused on every route: registration (outside the ceiling), and list, get and delete (a delegated request); delivery keys on the principal, which is operated |

Webhooks are principal-only; a delegate acting under a delegated run token
gets no webhook authority (backlog 9cd4592b). The list, get and delete routes
resolve no viewer, so they refuse a delegated request themselves
(`routes/webhooks.rs::refuse_delegated`), before they read the subscription
store: a delegated token neither lists nor reads nor deletes any
subscription, the operated agent's own included.

**Delegator credential reach (accepted, R-183; backlog 1dcb2b7d).** The
delegator's `client_secret` is the only credential the grant asks for: it
names the principal by its identity public key, which is not a secret. So
whoever holds that secret (a leaked host file, say) can mint a run token for
ANY identity that is live-linked to the delegator's operator `P`, whose
delegation is live, and whose attested model `EPIGRAPH_RUN_TOKEN_MODELS`
lists. The models list narrows which identities qualify; it is not
authority. Through such a token the holder reads what the identity reads and
reaches what ruling R-183 gives an agent acting for `P`:

* **it can read** every claim, edge and agent row the operated agent's own
  viewer sees (`claims:read edges:read agents:read` lie inside the ceiling).
  Linking gives that agent a writer row in `P`'s personal group, so this is
  every private claim and edge in `P`'s personal group, and in every team
  group the identity belongs to;
* **it can** edit every workflow owned by a group the operated agent writes,
  `P`'s personal group included (the owner-group writer arm), and retire one
  owned by a group it is an admin of (the same arm at admin control). That
  arm is its only one: the workflow authority check decides on the owner
  group alone (ownership P1), and its `claims:admin` arm never runs for a
  delegated context. Having submitted a workflow, or being linked to the
  agent that did, grants nothing;
* **it can** retire, supersede or relabel a claim authored by `P` or by any
  agent linked to `P` (the actor arm above), and write new claims, but only
  in groups `P` writes (`OPL02`);
* **it cannot** register, list, read or delete a webhook. Webhooks are
  principal-only (backlog 9cd4592b, above);
* **it cannot** change a group or its membership, or manage an agent or a
  client: every such scope lies outside the delegated ceiling;
* **it cannot** write into the agent's own personal group or another human's
  (`OPL02`), and it cannot reach any human but `P`, because the allowance
  names one operator.

The revocations above cut it. Suspending the delegator client is the
one-step cut. This reach is accepted while run tokens are armed for the
operator alone (ruling fcacc1b4 on backlog 1dcb2b7d). Before
`EPIGRAPH_RUN_TOKENS` is armed for any other human, the delegated authority
must first be narrowed by the declared per-agent (group, action-class)
scope model of backlog f8cde19f. Arming it for another human before that
model lands extends this whole reach to that human.

An old binary decodes a `dlg` token as an ordinary token for an operated agent
and refuses it, so any deploy order fails closed.

**The grant (`grant_type=urn:epigraph:grant:run-token`,
`oauth/run_token.rs`).** A host that runs operated agents asks
`POST /oauth/token` for a token for the agent it is about to run:

| Field | Value |
|---|---|
| `client_id`, `client_secret` | the delegator: an `active` `service` client (hex secret, checked as client_credentials checks it) |
| `agent_public_key` | the principal's IDENTITY public key, 64 hex (a host-keyed identity cannot be derived by the server, so the host names it) |
| `run_label` | optional free text, at most 64 characters, naming the schedule or run; audit only |
| `scope` | optional; absent means the delegator's granted scopes |

The answer is an `agent` token for the principal (`sub` the delegator client,
`dlg` the delegator's agent, no `owner_id`), at most 900 seconds, with NO
refresh token: the host mints again before it lapses. Its scopes are the
asked-for ones that the delegator is granted AND that lie inside the delegated
ceiling, through the mint chokepoint. Nothing else in the request matters:
a field naming a group is ignored, because the token's viewer is resolved by
the server on every request from the principal's own memberships.

It is refused (`invalid_request`, `invalid_client`, `invalid_grant` or
`invalid_scope`, RFC 6749 §5.2) unless all of these hold, in this order:

* the process read `EPIGRAPH_RUN_TOKENS=on` (else `unsupported_grant_type`:
  the grant does not exist, and nothing is recorded);
* the delegator client authenticates and has an agent (never created here);
* an agent has the identity key (never created here: the host registers an
  identity and links it before it runs it);
* `EPIGRAPH_RUN_TOKEN_MODELS` lists at least one model (comma or whitespace
  separated; EMPTY refuses every mint, `no_model_allowed`);
* `AgentRepository::delegated_principal_pool` answers `Some`, the same
  question every request then repeats;
* the agent has an ATTESTED registration (migration 161's
  `agent_prompt_snapshots`, written only by the host attestor's definer or a
  maintenance session, never by the application role; else
  `no_attested_model`), and the model it was registered under is listed in
  `EPIGRAPH_RUN_TOKEN_MODELS` (else `model_not_allowed`). The model is read
  through migration 199's `epigraph_agent_prompt_snapshot_at`, never from
  `agents.properties ->> 'llm_model'`, which is display state the
  application role may rewrite on the agent's own row. This narrows which
  identities the grant serves; it is not authority. It is checked after the
  delegation, so a caller with no live delegation over an identity is
  answered `delegation_not_live` and learns nothing of its registration.

Every mint writes one `security_events` row `oauth_run_token_minted` (the
principal as `agent_id`; details: delegator, delegator client, operator,
operator group, jti, exp, scopes, run label) BEFORE the token is returned,
and a mint whose row cannot be written returns no token. Every refusal
writes one `oauth_run_token_refused` row with a machine reason. Neither
carries the secret or the token. A single token can be revoked by the jti
its row names.

**Arming it (operator, in order).** (1) Create the delegator `service`
client (legal-entity fields; approve it to `active`) with `granted_scopes`
inside the ceiling, and keep its secret in a host-only file. (2) Mint one
`client_credentials` token for it so its agent exists. (3)
`epigraph-operator allow-author-binding-client` naming the operator
(maintenance). (4) Give that agent a `writer` MEMBERSHIP of the operator's
personal group (never a link): `epigraph-operator group-member add --group
<operator's personal group> --agent <delegator agent> --role writer --reason
"<why>" [--apply]` (migration 235; it requires the allowance of step 3, so the
order matters). (5) Set `EPIGRAPH_RUN_TOKENS=on` on BOTH `epigraph-api` (the
grant and the REST check) and the MCP HTTP listener (the MCP check), and
`EPIGRAPH_RUN_TOKEN_MODELS` on `epigraph-api` (an identity the host has not
registered through the attestor is refused, whatever its properties say). (6) Verify with one mint and
its `oauth_run_token_minted` row. Disarming is the reverse; suspending the
delegator client stops every token on its next request.

Deploy 149 with or after the system-agent registry (148): its
"not a registered system agent" conjunct reads `system_agents` softly and is
absent while that table is.

Undo: `docs/runbooks/149-undo.sql` (it records one
`platform.author_binding_allowlist_dropped` event first).

### Existing rows

* `epigraph-operator link-legacy-authors --operator <human> [--apply]` records
  a RETIRED link to the human for every agent that authored a tier-A row and
  has no link (migration 122's `epigraph_link_legacy_authors`, one
  `security_events` row per call). It skips, and names, humans, OAuth
  principals, holders of write authority in the operator's group, 107's
  shared-signer fingerprint (use `link-retired --attest-shared-signer`),
  agents whose own OPERATED_BY lineage names ANOTHER registered human
  (`operated_by_other_human`),
  `--exclude-agents-file` ids, and agents that authored a claim within
  `--quiet-days` (30; they may still be running and want a live link), and
  agents holding write authority in a group the operator does not write
  (`foreign_write_authority`: they act in someone else's group), and, from
  migration 123, principals still holding an un-ended, un-lapsed role
  assignment (`role_holder`: typically a departed holder whose registration
  was revoked; end the assignment with `end-role-assignment` and re-run, which
  links it then). `--operator`
  is always explicit, and a run ties EVERY untied candidate to that one operator
  (there is no include list): with many humans, scope each run with
  `--exclude-agents-file` listing every agent that is not that human's (a later
  run skips everything an earlier one tied). "Authored" means named in an
  author column (`claims.agent_id`, `evidence.signer_id`,
  `claim_versions.created_by`, `mass_functions.source_agent_id`,
  `challenges.challenger_id`, `challenges.resolved_by`,
  `claim_signature_revocations.revoked_by`, `perspectives.owner_agent_id`,
  `recall_events.agent_id`); the signing-key columns (`edges.signer_id`,
  `claims.signer_id`, `claim_signature_revocations.previous_signer_id`) name a
  key, not a writer, and are excluded.
* **Register every human before tying legacy authors.** The
  `operated_by_other_human` skip consults the REGISTRY: an agent whose
  OPERATED_BY edge names a person who holds an active `human` client but is not
  yet registered is tied to `--operator`, permanently (a link is never
  re-pointed). The skip is deliberately not widened to "any active human
  client", because a dynamic client registration is typed `human` too and such
  a rule would leave an operator's own agents untied. Before `--apply`, list the
  candidates whose lineage names an unregistered human-client agent and decide
  each one (register that person first, or exclude the agent):

  ```sql
  SELECT DISTINCT e.source_id AS agent, e.target_id AS unregistered_human_client_agent
    FROM edges e
    JOIN oauth_clients c ON c.agent_id = e.target_id
                        AND c.client_type = 'human' AND c.status = 'active'
   WHERE e.relationship = 'OPERATED_BY'
     AND NOT public.epigraph_is_human_operator(e.target_id)
     AND NOT EXISTS (SELECT 1 FROM operator_links l WHERE l.agent_id = e.source_id);
  ```
* Audit writer rows that predate a link (the `OPL02` door does not revisit
  them):

  ```sql
  SELECT m.agent_id, m.group_id FROM group_memberships m
    JOIN operator_links l ON l.agent_id = m.agent_id AND NOT l.retired
   WHERE m.revoked_at IS NULL AND m.role IN ('writer', 'admin')
     AND NOT public.epigraph_operator_writes_group(l.operator_id, m.group_id);
  ```
* The backfill (`epigraph-tenancy-backfill run --legacy-owner ...`) stamps a
  world-owned row of a linked author to the operator's group: any link state
  under `operator`, LIVE links only under `platform`, where a registered human
  operator's OWN world-owned rows also go to its personal group (see "Running
  the backfill"). `verify` REPORTS (not a failure) rows still owned by a linked
  author's own personal group.
* **World-owned claims once armed.** Nobody holds a writer row in the world
  group, so once armed a NEW claim owned by it (a supersede's successor
  inherits the world owner) is written only by a privileged session or a
  platform-custodian principal; everyone else, a human included, is refused
  `OPL02`. Under `--legacy-owner platform` the retired-linked and unlinked
  authors' rows STAY world-owned (the platform corpus), to be revised only by
  an elevated act. A privileged (maintenance) session's supersede of such a
  claim is credited to its writer, whatever the predecessor author's binding
  (the successor restates the one retired claim, in the world group, and
  maintenance verbs and the backfill classify it by that claim's author); a
  custodian PRINCIPAL supersedes a retired-linked author's claim but not
  an unlinked author's (`OPL01`: a principal stamp is a value an application
  session sets, so it is not relieved of the binding). With the valve closed,
  a fresh claim naming such an author is refused (`OPL01`) on every session,
  maintenance included. The valve relieves that `OPL01` wherever it is set: a
  privileged session or a custodian principal with the valve open can
  mint a fresh world-owned claim under a legacy identity, and only `OPL02`
  (the cross-human scope) still holds for everyone else. So keep the valve
  out of maintenance units, and keep valve windows short. The custodial
  supersede is `epigraph-operator custodial-supersede` (migration 123; "The
  custodian role" below), and a hand-written retire plus INSERT is not one.
  The act also writes the `supersedes` edge from the successor to its
  predecessor, records a `supersede` cascade deferral naming the custodian
  (the edge migration, in which strengthening edges follow the successor and
  weakening ones stay, and the belief cascade run from it in the next
  `replay_deferred_cascades` run), records a `platform.custodial_act` naming
  the custodian's assignment, all in one transaction, and leaves the
  successor's embedding to the embedding backfill. The "human supersedes its own
  legacy author's claim" admission applies to rows in the human's own group.
  Revising the corpus IN PLACE (an UPDATE of content, truth value, labels, or
  retiring a claim) is not governed by the binding trigger ("Scope" above;
  re-opening a retired claim is, as an insert): with
  this series' policies only a session that writes the world group can do it,
  but a database that still carries the orphan permissive `*_privacy`
  policies admits it from any application session, so arming does not protect
  the corpus from in-place rewrites until those policies are removed.
* `epigraph-operator reown-linked --operator <human> --legacy-owner operator|platform --manifest-out <new path>
  [--apply]` moves those claims into the operator's group through
  `reown-claims`' guarded batches (`--derived follow-claim`; derived rows follow
  through 070's arm (d); `reown-reverse` undoes a manifest). Resumable: a re-run
  selects what is left. Run one instance at a time. Both `reown-linked` and
  `reown-reverse` switch the session to the application role for their
  readability probe (`SET SESSION AUTHORIZATION`), which only a SUPERUSER may
  do: run them on the admin (superuser) DSN, not on a plain maintenance login,
  which they refuse before writing anything.
* What a linked author's OWN personal group still holds afterwards (the
  claims `reown-linked` HOLDS, and anything else `verify` REPORTS) is frozen
  against that author once armed. A supersede of such a claim inherits the
  personal group (since P3 it is credited to its writer, but the owner is
  still the predecessor's), and the writer's human holds no writer row there,
  so the act is refused `OPL02`, like a fresh claim into that group. The
  operator verbs (`reown-linked`, `reown-seed`, `hide`, the edge-writer
  rules) select a claim by its chain's ORIGIN author, walking `supersedes`
  back through supersede-act successors, never by a successor's credit: a
  world successor credited to an operator's agent stays out of that
  operator's reown and hide. Revise those claims
  on a maintenance DSN, or move them before arming.

## The custodian role (migration 123)

**Instance administration is a role, not a flag on an agent.**
`role:platform-custodian` is held by a REGISTERED HUMAN operator through a
timestamped assignment (`role_assignments`: holder, `valid_from`,
`valid_to`, the granting custodian, the database login that wrote it, a
reason, and an end stamp). It replaces `instance_admins` as the source of
admin authority: `epigraph_is_instance_admin` keeps its name, signature and
subject binding and answers "holds role:platform-custodian now", so every
policy that asked it (privatization, the security-event read arm) switched at
once. It no longer relieves `OPL02`: 122's `epigraph_operator_scope_exempt()`
is re-bodied to the privileged session alone (operator ruling OQ-1 (b)), so
the role confers no write authority on an application session. `role:auditor`
reads the platform audit trail and confers nothing else.

* **Agents never hold a role** (`CUS01`): the holder must be a registered human
  (`epigraph_is_human_operator`) that is not itself linked to a human as an
  agent (live or retired), re-checked at read time, so revoking the human's
  registration or suspending its recorded OAuth client ends its authority at
  once. A HOLDER is never linked as an agent: a new `operator_links` row for a
  principal with a live or not-yet-begun assignment is refused `CUS01`, so its
  holding ends through `end-role-assignment` (audited) before the link. A
  grant and a link of one principal running at once see each other: both
  guards take the link writes' advisory lock before they read, so the second
  is refused once the first commits. That holds under READ COMMITTED (the
  default) and SERIALIZABLE (a serialization failure); REPEATABLE READ is
  refused on both sides (`CUS06`), because its snapshot predates the wait.
* **Append-only** (`CUS02`): an assignment is never edited or deleted; its only
  change is its end (`revoked_at` stamped now, by the revoking login, with
  why), and an ended assignment is final. Nothing is back-dated, and the
  provenance columns (`granted_via`, `created_at`) are the database's, never
  the writer's.
* **The grantor rule** (`CUS03`): once any live custodian exists, every grant
  names a live custodian as its grantor, and a holder never extends its own
  assignment while another holder exists. The first grant (no live custodian)
  is the only one without a grantor.
* **Written only on a maintenance DSN**: `epigraph-operator grant-role`,
  `end-role-assignment`, `list-role-assignments`. The application role reads
  only its own assignments. `epigraph-instance-admin grant|revoke` refuse and
  name these.
* **Audited**: every grant and end and every custodial act is one
  `security_events` row whose type starts with `platform.` (any case) and
  whose details name the assignment. No application session writes a
  `platform.` row, and no row is ever edited, deleted or back-dated. The
  trail is NOT proof against a holder of the maintenance DSN: `granted_by`
  and an act's actor are UUIDs that login supplies, checked for a live
  custodian. Since migration 130, once the acting custodian holds a live
  passkey the write must name a PASSKEY-CONFIRMED admin act whose canonical
  arguments are exactly the write's (`ELV10` otherwise; see "Elevation"
  below); before any passkey exists the write is a bootstrap act, audited
  `confirmation = 'none'`.
  A holder of `role:auditor` (or the custodian role) reads the trail through
  `epigraph_platform_audit(since, limit)`.
* **Custodial acts**: privatization plan writes (create, approve, abort,
  apply, revert) and `epigraph-operator custodial-supersede` each record a
  `platform.custodial_act` against the actor's LIVE assignment in the act's
  own transaction (`CUS04`, and nothing written, otherwise).
* **OCCUPIES is a projection**: each assignment also appears in the graph as
  an `OCCUPIES` edge from the holder to the role's node, with the
  assignment's window in the edge's `valid_from` / `valid_to`. It is never
  read for authority (a ratchet test fails if a policy, function or Rust
  source reads it), and, like the governance graph's other OCCUPIES edges,
  it is world-readable: who holds the custodian role is public. An edge of
  the same shape can be written by any writer of the world group, so a
  governance reader joins it to `role_assignments` on
  `properties->>'assignment_id'` before treating it as a holder.
* **`instance_admins` is frozen**: no new row and no edit on any role, except
  a `revoked_at` stamp on the row of a principal holding no live custodian
  assignment (an old `revoke` of a live custodian fails `CUS05`), which ending
  a holder's last custodian assignment, or revoking the human, writes into
  the holder's legacy row (so a rollback that
  restores 083's body resurrects nobody). Migration 123 carried each LIVE row
  of a registered human into an assignment from its `granted_at`, and skipped
  every other live row loudly, naming why (an agent, a human linked as an
  agent, a human whose client is not active).

The role confers no WRITE authority on an application session: every custodial
write is a maintenance act. Its standing READ authority (083's
`security_events_read` arm, the privatization plan, item and audit reads, and
the privatization routes' gate, all keyed on the session's stamped principal,
which any holder of the application DSN sets) follows the admin-scope switch
since migration 129: UNARMED it is as described here; ARMED it needs a live
elevation. Activating the role per session, per-act confirmation and audited
reads are the next section.

## Elevation: time-boxed, passkey-confirmed READ for custodians (migrations 124-132)

**What it is.** A holder of an elevating role (today `role:platform-custodian`)
may, for at most 15 minutes, READ rows of groups it is not a member of. It is
"sudo READ": nothing is written through an elevation except the audit trail
and an admin-act proposal. Every elevated access is recorded where the people
whose rows were read can see it. Migration 132 opens it (125's recorder gate);
before 132 no session is ever live.

**Who may elevate** (operator ruling D2). Only a REGISTERED HUMAN, not linked
as any human's agent, holding a LIVE assignment of an elevating role, with a
live passkey (WebAuthn with user verification, ruling D5), on a live refresh
family of its own human OAuth client. Agents never elevate (they hold no
role, `CUS01`); `instance_admins` and standing flags never qualify. All of
this is re-checked by the database on EVERY statement, so revoking the
assignment, the registration, the client, the family or the confirming
passkey ends the elevation at once.

**How.**

* Passkeys are enrolled on a maintenance-DSN ticket
  (`epigraph-operator passkey-enroll`), completed by the person at
  `/elevate/enroll/<id>` on their own device. A later passkey of a holder
  needs a confirmed `passkey.register` act. The relying party requires a
  verified attestation on a configured allowlist; the test and development
  flag that accepts software (`none` / self) attestation,
  `EPIGRAPH_WEBAUTHN_ALLOW_SOFTWARE_ATTESTATION`, is REFUSED by the API on a
  database armed for operator binding, at boot and while running.
* The CLI / console path (the one served by default): `POST
  /api/v1/elevation/tickets {reason}` with the person's own token opens a
  ticket; the person confirms it with their passkey at `/elevate/<ticket>`
  (only their own passkeys are offered; another person's passkey on the
  ticket is REFUSED and audited); the client then redeems the ticket at
  `/oauth/token` (`urn:epigraph:grant:elevate`) for ONE token: at most the
  session's lifetime, no refresh token, the client's scopes minus every
  admin-only one plus `platform:admin`, naming the session (`elv`).
* MCP `sudo` / `unsudo` (connector mode) exist but `sudo` is served only with
  `EPIGRAPH_MCP_CONNECTOR_ELEVATION` on, which is OFF by default (see the
  limits). `unsudo`, `POST /api/v1/elevation/end` and `epigraph-operator
  end-elevation` end a session early.

**What an elevated request may do.** Read: 126's per-table read arms admit
every row to a live elevated session on the application role; the request's
own query fragment is always-true for an elevated viewer, so the database
decides. Write: nothing. The API refuses every non-GET request from a token
carrying an elevation claim (a named allowlist of read-only POSTs aside, and
the one act-proposal route); the MCP transport refuses every non-read tool
and every federated tool to an elevated request; the database's RESTRICTIVE
policies refuse INSERT, UPDATE and DELETE on every armed table; a pool
connection is scrubbed of the elevation on release; a task detached from an
elevated request runs as the person's ordinary viewer.

**Who sees that it happened.** Every elevated request (REST response or MCP
tool result) is recorded in `elevated_access` BEFORE the response leaves; if
the record cannot be written the response is withheld. A row names the
session, the person, the reason, the surface, the ids and filters (never
content), the row count, and the GROUPS whose non-public rows the response
named; an admin member of such a group reads the row through its row policy,
and a holder of `role:auditor` or an elevated custodian reads all rows through
a definer reader. Attribution is by the ids the response contains, so it errs
toward the subject: a group id merely mentioned (a public row's owner, a
not-found error naming an id) attributes that group, and an aggregate with no
row ids is recorded with no group. No API route or MCP tool shows a subject
their rows yet: they are readable on the database through the policy.

**Operator-hidden (pinned) evidence** is readable to an elevated session that
reads the claims it is for or against, and every such read is recorded for
the evidence row's owning group. This is an INTERIM operator ruling ("for
now"); a later one may restore hiding.

**Admin acts** (migrations 130 and 131). An elevated person PROPOSES an act
(`POST /api/v1/admin/acts`, or MCP `propose_admin_act` listed only to an
elevated request): `role.grant`, `role.end`, `claim.custodial_supersede`, or
`passkey.register`, with its arguments stored in a canonical form and digested.
The same person CONFIRMS that act with their passkey at `/elevate/act/<id>`;
the WebAuthn challenge commits to the act's id, its stored digest and a stored
nonce, so a page cannot show one act while another is confirmed. The
maintenance CLI then EXECUTES it (`epigraph-operator grant-role |
end-role-assignment | custodial-supersede | passkey-enroll ... --act <id>`),
recomputing the digest from its own flags and consuming the act in the same
transaction; the audit row carries `confirmation = passkey`, the act id and
the elevation id. The database's guards enforce this for direct maintenance
statements too (`ELV10`): once the acting custodian holds a passkey, a
custodial write without a confirmed act is refused. `revoke-passkey` is the
break-glass back to the bootstrap path.

**Admin-only scopes** (`claims:admin`, `clients:admin`, `groups:admin`, ...)
pass through one mint chokepoint and one check chokepoint behind a switch that
ships UNARMED. Armed, no grant mints them, a standing one counts for nothing
on an unelevated request, and an elevated request holds the admin READ
scopes; arming is an operator step (`docs/deploy.md`).

**The honest limits, stated rather than left to be found.**

* **Tokens are HS256 until the EdDSA token work.** A holder of the token
  secret can forge an elevation claim and a family; the database still
  requires a live session bound to that principal and family, but the forger
  can ride a LIVE elevation of the person's family while it lasts.
* **Forged confirmations are DETECTABLE, not preventable.** The database
  cannot verify a WebAuthn signature, so a holder of the application DSN can
  record a confirmation through the confirm definers, and a holder of the
  maintenance DSN can write the rows directly. `epigraph-operator
  verify-confirmations` re-verifies every stored confirmation offline (the
  signature against the stored public key, the act binding, a replayed
  evidence object, a session no confirmed ticket opened) and records each
  finding. It does not detect: an assertion phished from the person's real
  passkey over a challenge the forger chose; a maintenance holder editing or
  deleting the ceremony rows or the trail (the append-only guards bind every
  login a superuser has not disabled); a signature counter going back across
  confirmations.
* **Connector-mode family scope is unmeasured.** An MCP `sudo` elevates the
  calling token's refresh family; whether a connector shares one family
  across chats is not measured, so connector mode stays OFF and the CLI path
  is the served one.
* **MCP reads are widened, the federated tools are refused.** The MCP read
  tools read on a connection stamped from the request's viewer
  (`EpiGraphMcpFull::read_as`), so an elevated MCP read is widened by 126's
  arms exactly as a REST read is, and recorded like one (attributed when the
  answer names a row). A federated tool is never served to an elevated
  request: `call_tool` refuses it at dispatch with `ELEVATED READ-ONLY`
  (`refuse_elevated_federated`), so no extension receives an elevated call
  and none has an elevated read to record. Pinned on the application role by
  `epigraph-api`'s
  `elevation_acceptance::p_after_sudo_reads_bs_canaries_and_b_reads_every_access`.
* **Lockdown, group-held assignments, a two-person rule and signed audit
  events are out of scope** for this stack.

## Keyless team groups (migration 164)

A team group is a visibility boundary, not an encryption one: it carries no
key, no key epoch and no wrapped shares. The operator creates one, and changes
its roster, on the maintenance DSN only:

```bash
epigraph-operator create-group --kind team --name "<name>" --admin <person agent id> \
    --reason "<why>" [--apply]
epigraph-operator group-member add --group <id> --agent <agent id> \
    --role reader|writer|admin --reason "<why>" [--apply]
epigraph-operator group-member set-role --group <id> --agent <agent id> \
    --role reader|writer|admin --reason "<why>" [--apply]
epigraph-operator group-member remove --group <id> --agent <agent id> \
    --reason "<why>" [--apply]
```

Every command is a dry run without `--apply` (the definer runs and its
transaction, audit row included, is rolled back). The rules live in the
database functions these commands call:

* the creator and every `admin` is a registered human operator;
* a member belongs to a live human: the human itself, or an agent with a LIVE
  operator link (or a client allowance) to one; unbound and retired-linked
  agents are refused;
* an operated agent is a member, at any role, only of a group its operator
  writes, and an operator cannot be removed or demoted to `reader` while one
  of its agents is a live member (remove the agents first);
* the last live admin cannot be removed or demoted;
* a removal sets `revoked_at` and keeps the row; adding the agent back writes
  a new row;
* every applied act writes one `group.*` `security_events` row.

* a group the commands created (its `did_key` is `did:epigraph:group:<id>`)
  has ONE writer, these commands: no application session, whatever principal
  it is stamped as (the group's admin, its creator, demoted or not), can
  insert or change one of its membership rows or change its group row, and no
  application session can create a keyless team group or one in that
  namespace (42501, from the triggers migration 164 adds). The REST routes
  therefore cannot change such a roster either: add needs a key epoch, and
  remove is refused like any other application write;
* a member's access LAPSES with the binding that admitted it: a verb-made
  group's live row counts in a viewer's group set only while the member still
  belongs to a registered human operator, so revoking a client allowance or a
  human's registration (or suspending its human client) ends the member's
  claim reads and writes (everything decided from its resolved viewer) at its
  next resolve. The row itself stays until `group-member remove` revokes it.
  The REST group-admin check, group info (its membership gate, member list and
  `member_count`), the group-scoped claim gates and the profile detail check
  decide from the live set too, so a lapsed member is refused or left out
  there at once (member lists through migration 273's
  `epigraph_group_live_roster`, answered only to a session whose stamp holds
  the group; the profile detail check through the disclosure core, migration
  343), and the last-admin guard of the REST removal and of
  `--revoke-foreign-writes` counts live admins only; a few readers still count
  the raw row until it is revoked: the database-side admin checks, and the
  admin counts of instance administration and privatization approval. The
  roster itself stays closed to the REST routes;
* the last-admin rule counts only admins that are still registered humans;
* each audit row also carries `actor`: the CLI's tool, command, version and
  process identity (real and login uid), since `session_user` is a shared
  login.

**One personal-group arm (migration 235, SR-3 GAP-4).** `group-member add`
also adds ONE kind of member to a PERSONAL group, and `remove` revokes it:

```bash
epigraph-operator group-member add --group <owner's personal group> \
    --agent <allowlisted agent> --role writer --reason "<why>" [--apply]
```

All of these must hold, otherwise the command is refused `GRP05` as before:
the group is an active personal group carrying its owner's identity
(`did:epigraph:personal:<owner>`); the agent's author binding is
`client_allowlist` (a live `allow-author-binding-client` row, migration 149);
the allowance names the group's OWNER; the role is `writer` (never `admin` or
`reader`); and the caller is the maintenance DSN. A live-linked agent's row in
its operator's group stays the link's (107), so it is refused here even when
its operator revoked it. `remove` reaches only a row of an agent allowlisted
for the owner (live or revoked); `set-role` still refuses every personal
group. The row LAPSES with the allowance: once `revoke-author-binding-client`
ends it, the agent's resolved viewer no longer carries the group (reads and
writes), and the row stays until `group-member remove` revokes it. This is
how a host service client (and a run-token delegator) gets the writer row the
host needs in its operator's personal group.

Two limits remain. Row security reads the SESSION's group set, so a session
stamped before a removal (a cached viewer, a long-lived connection) still
reads the group until it re-resolves; a removal takes effect at the next
resolve. And the application DSN is not the boundary for anything an
application session may do, for the reason "Arming, and the valve" gives: a
holder of it can stamp any principal. That is why a verb-made group's roster
is closed to every application session rather than to some principals.


## Group membership that follows a role (migration 165)

A group's membership can follow a platform role instead of a hand-kept list.
The operator binds a NON-ELEVATING role to the group, then grants the role to
humans for a window, on the maintenance DSN:

```bash
epigraph-operator define-group-role --key role:<key> --description "<what it is>" \
    --group <group id> --member-role writer --include-agents --reason "<why>" [--apply]
epigraph-operator grant-role --role role:<key> --holder <person agent id> \
    (--valid-to <RFC3339> | --open-ended) --reason "<why>" [--apply]
epigraph-operator group-roster --group <group id> [--at <RFC3339>]
epigraph-operator end-group-role-binding --binding <binding id> --reason "<why>" [--apply]
```

While the binding is live, a registered human holding a live assignment of the
role reads (and, at `writer`, writes) the group; with `--include-agents`, so
does every agent registered to such a human: an agent with an ACTING live
operator link, or a service client allowed for that human
(`allow-author-binding-client`). A retired link, an agent whose acting row was
revoked, and anyone whose human was revoked or whose human client was
suspended never derive. A binding never confers `admin`, and a role that
elevates or reads the audit trail cannot be bound. Once the operator binding
is armed, the database's claim-write check (OPL02) asks the same question,
keyed on the WRITING principal itself: an agent that does not derive the group
is refused a claim write into it even with a forged stamp, and even with its
session's link valve open.

Nothing is written to the group's roster for these members. Membership is
computed each time a viewer is resolved, so it LAPSES at the assignment's
`valid_to` (or its `end-role-assignment`, or the binding's end) with no job:
reads at the next request, tool call or worker job; claim writes, once the
operator binding is armed, at the first statement after `valid_to`, even
inside a transaction opened before it, whatever the session's stamp says
(OPL02). A request already in flight reads on its old stamp.

Two consequences to know:

* the CALLER's own membership checks (the REST group-admin check and group
  info's gate, the group-scoped claim reads, the encrypted-claim submit, the
  consolidate act's membership test) decide from the live set, so a derived
  member is a member there (never an admin: a binding grants `reader` or
  `writer` only; a reader's sealed submit is refused 403). Readers that list
  OTHER members (group info's member list and `member_count`) read migration
  273's live EXPLICIT roster; a profile's detail check, agent search cards and
  the ORCID/ROR matcher decide through the disclosure core (migrations 309 and
  343), whose details rule counts the same live explicit rows. So a derived
  member is not listed and is not a groupmate there. Use `group-roster` to
  see who holds a group through its
  bindings (`MEMBER` lines) next to its explicit rows (`DIRECT` lines);
* an explicit membership is never granted on the strength of a derived one:
  `group-member add` of a teammate's agent still requires the teammate's own
  explicit writer row (GRP03), so no explicit row outlives a window.

### Only the role's ATTACHED agents (migration 179)

`--include-agents` admits every agent registered to the holder, which is
every container or job that human ever linked. To keep a group private to the
holder and the few agents that work FOR the role, bind it with `--agent-mode
attached_agents` instead (`holder_only` and `registered_agents` are the other
two modes; `--include-agents` is `registered_agents`). An agent is then a
member while:

* it has a live attachment to the BOUND role (migration 166's `role_agents`:
  not detached, inside its window; an attachment to another role, or one
  whose window has not opened, admits nothing);
* its OWN human (its acting live operator link, or its client allowance)
  holds a live assignment of the role: an agent attached while another human
  holds it is not a member, the same rule 166's `ROL01` applies to its
  writes; and
* the attachment COUNTS: one the operator made for this agent counts as it
  is; a SUCCESSION COPY (166 attaches every registered successor of an
  attached identity, at registration and at attach time) counts only when the
  agent runs in one group folder, and that folder is one the identity the
  operator attached runs in. A same-folder successor (a prompt or model
  change of the same job) keeps the group. A successor that also runs in
  another folder (a shared identity, which 166 flags), a successor registered
  in a different folder, and later copies of those do not: they stay attached
  for 166's refusals only.

A detach DOES revoke the lineage's grant: a succession copy counts only while
every row it was copied through, the operator's own attachment included, is
un-detached and inside its window. So detaching the identity you attached
(`epigraph-operator role-detach`, over `epigraph_detach_agent_from_role`)
takes the group from every successor
copied from it at once, and detaching a middle identity takes it from the
copies below that one. That holds however the copies were made: when you
attach an identity, its registered successors are attached with it, and
since migration 195 each successor's copy names the copy of the identity
it succeeded (not your attachment directly), the same chain the
registration writes for a successor that appears later. The copies
themselves stay attached, for 166's write refusal.

A detach is also STICKY PER IDENTITY (migration 195). An identity that holds
any detached attachment to the role is admitted again only by an attachment
you make for it BY NAME: no succession copy admits it, whatever wrote the
copy, and nothing copied through a copy it holds admits anyone.

And a detach CUTS OFF THE LINEAGE below the detached identity (migration
195), as far as `agent_succession` records it. The registration records
the parents the host names: for a new identity, the identity the host ran
before it (a host that keys the parent per model names that model's last
identity, see "What the cut-off cannot see" below) and, for a revert the
host registers (the earlier identity's key again, naming the identity the
job reverts FROM as its parent), that later identity too. A revert the
host does not register records nothing (same section). No succession copy
admits an identity that descends from a detached identity through identities holding no live
attachment you made by name, however many registrations lie in between. The first identity on
the way up that you attached by name stops the walk. So none of these
regains the group:

* a revert to a detached identity (the job goes back to an earlier prompt
  or model), however many identities back it goes and whichever identity
  is named as the parent: the identity holds a detached row, so no copy
  admits it, registered again or not;
* a registered revert FROM a detached identity to an earlier one that still
  holds the copy it inherited before the detach, and never was detached
  itself: detaching the identity a job runs cuts the job off, also when it
  then reverts, moves on and reverts again, or reverted before the detach,
  when each revert and edit is registered with the identity that ran as
  its parent, and up to an identity holding a live attachment made by name
  (below);
* a detached identity that 166's attach-time follow attaches again when you
  attach one of its recorded predecessors by name;
* a later identity of the job registered after the detach or the revert (a
  prompt edit), whether it inherited a copy or nothing;
* a later identity of a detached identity that was already registered when
  you attach one of its predecessors by name: it is attached with the rest
  of the lineage, and admitted nowhere;
* a successor registered from two parents, one of them detached: it is out
  whichever parent its copy chains through and whichever order the
  registrations, attaches and detaches came in, unless the detached parent
  holds a live attachment made by name again (the documented restore): then
  its copy chain decides (below).

Each of those copies is still written, and still RESTRICTS: a revert is held
by the role exactly as its parent is (166's refusal and may-run). An identity
you never detached, and that does not descend from one you detached, keeps
the group through its copies as before.

An attachment made BY NAME always counts, even for an identity that also
holds a detached row or descends from one. So detaching the identity a job
runs does NOT cut off an identity you attached by name: if the job reverts
to an identity you attached by name, it keeps the group through that
attachment, its revert registered or not and whatever the host records,
and so do the identities registered from it afterwards. So a job keeps the
group while ANY identity it can run holds a live attachment made by name
(after a documented restore there can be several), and an attachment made
by name dated to open later admits it then: to take the group from it,
detach every such attachment, as "Cutting a job off" below says. That is
permanent, not a gap a host can close.

A row made by name also ENDS THE WALK up the lineage, so below it the
answer is no longer a function of the succession edges, detached rows and
rows made by name alone: an identity there is judged by its own copy chain.
The documented restore makes such a row (a detached identity attached by
name again). A successor registered from it BEFORE the detach holds a copy
of its old copy, now detached, and stays out; a successor registered AFTER
the restore holds a copy of the row made by name and is in; so is one whose
copy chains through a clean second parent. The same holds below any
identity attached by name whose older copy runs through a detached
identity. So which successors a restore gives back depends on when they
were registered: attach by name any successor you want back.

The cut-off follows the recorded successions, not only the identity that
runs now. Detaching ANY identity, an old one included, takes the group
from every identity registered below it through identities with no live
attachment made by name, and a registered revert records an edge too. For
example: you attach Q by name; the job runs P, then A, reverts to P (the host
registers the revert, so A is recorded as P's parent), and goes on to B and
C; detaching the old A months later takes the group from P, B and C, the
identity that runs now included. Before any detach, list the identities
reachable DOWN `agent_succession` from the one you detach (registered
reverts only), up to the first one holding a live attachment made by name:
the detach takes AT LEAST these, plus any identity below a row made by name
whose copy chains through the detached identity's old copy (the documented
restore, above). Read each candidate's copy chain before relying on the
list. The identity that runs now is among them only if every revert on the
way was registered and every edit was registered with the identity that ran
before it as its parent (see "What the cut-off cannot see" below). Since
migration 249 the walk reads when each record was made: asked about a past
instant T, it counts only the attachments written, the detaches made and the
successions attested by T, so a later revert or detach does not change the
answer for T (the roster's `--at` reads that answer). From the moment a
detach is made it is sticky, as above. An instant at or after the asking
transaction's start is the present: every record the transaction can see
counts, so a live check never misses a detach already committed. Four
inputs are still read as they stand now, not at T, so they can still change
a past answer: the folder test (every snapshot, at any time), the operator
link, the client allowance, and the group's status (suspending or
deprovisioning a group later empties the answer, and the roster's `--at`,
for every earlier instant).

To give the group back after a detach, attach the identity that runs NOW,
by name. Re-attaching the old root alone does not bring back a successor
whose old copy still covers the window (166's lineage follow copies only
into gaps, and that copy chains to the root's detached row). Since
migration 264 one audited verb does the whole restore:

    epigraph-operator restore-role-successor --role role:K --root <root> \
        --successor <running identity> --reason TEXT [--apply]

(`epigraph_restore_role_successor` on a maintenance session). It attaches
the root by name (or keeps its live row made by name), detaches the
successor's covering copies and attaches the successor by name, in one
transaction, with one `platform.role_successor_restored` audit row; without
`--apply` it rolls back and prints what it would do. It refuses (`ROL04`,
nothing written) a `--root` that never held a row made by name for the role
(a middle identity that only held copies: re-attaching it would undo its
own detach, or step around the detach of the root above it), and refuses
unless a copy written fresh from the root's row would admit the successor:
it must run in exactly one group folder, one the root runs in; it must hold
no detached row of its own; every copy below the root's row on its chain
must be live; and no other identity it descends from (195's walk) may hold
a detached row. A successor whose copies already chain through live rows,
and that the walk finds admitted, is left as it is (`successor_unchanged`;
when the verb attached the root, the audit row records that outcome). A registered descendant still out after
the restore is reported, not changed: restore it with the restored identity
as `--root`. The restored successor holds a row made BY NAME, so, like any
such row, a later detach of the root alone no longer cuts it off: detach the
successor too. Two more consequences of that row: with a finite
`--valid-to` the successor's row ends with the root's, and past it the
successor is unattached exactly as the root is (its old copy, detached
whole, would have kept it under the role's restriction); and 179's folder
rule is judged once, at the restore, so a successor later reused in another
group folder keeps the grant a copy would lose (detach it if it is reused).
The manual pair (detach the running identity's old copy, then
attach it by name) still works and has the same effect, without those checks.
The copies its later identities inherit from that attachment count again.
With the operator verbs, dry run each step of the manual pair first and
check its `MEMBERSHIP` lines, then repeat it with `--apply`:

```bash
epigraph-operator role-detach --role <role> --agent <running identity> --reason "<why>"
epigraph-operator role-attach --role <role> --agent <running identity> --reason "<why>"
```

The attach's dry run runs against the database as it is, so it previews the
attach only after the detach has been applied.

The lineage walk reads only recorded successions. A copy written by hand
for an identity with no recorded parent is judged by its copy chain alone
(a copy held by a detached identity on that chain is still a dead hop).
Copies written before migration 195 keep the chain they were written with;
a detach reaches them through the lineage walk whatever chain they name, up
to the first identity holding a live attachment made by name (below it, the
chain they name decides, as above).

WHAT THE CUT-OFF CANNOT SEE. The database learns of a revert only from the
registration. A host that, on a revert, reuses an identity it registered
earlier without calling the registration again records no succession: the
identity the job goes back to keeps the parents it was registered from
before, and, when they are clean, keeps the group through its old copy,
read and write, even though the identity the job reverted FROM is
detached. Nor is the identity that runs then recorded as the parent of the
job's next one. So for the cut-off to reach a revert, the host must
register it (the earlier identity's key again, naming the identity it
reverts from as its parent; a repeat is a no-op). The same holds for the
parent the host names on an edit or a revert: a host that picks it per
model names that model's own last identity, so the job's edit or revert
carried to another model is not below the identity you detached. A detach
reaches the job's later edits and reverts only from a host that keys
succession on the group's LANE: the lane's newest identity, whatever model,
is the parent of every edit or revert, and a plain model switch with
unchanged prompt bytes registers nothing. Even then it never reaches an
identity that holds a live attachment made by name (below).

CUTTING A JOB OFF. What the database enforces: a succession copy counts
only through a live attachment made by name at the root of its chain, and
an attachment made by name always counts, is never judged, and ends the
walk up the lineage. So, whatever the host records, a job keeps the group
by going back to ANY identity it can run that holds a live attachment made
by name, and the job's next edit from there copies that attachment. The
host can run any identity whose prompt bytes the job can put back, not only
recent ones. After a documented restore the running identity A holds its
own attachment made by name, and detaching it leaves an earlier identity Q
attached by name in the group, read and write, when the job goes back to
Q, its revert registered below A or not; an earlier identity P whose copy
roots at Q's attachment stays in too when the job goes back to it
unregistered. To cut a job off, whatever the host records, do this for
EVERY role the group is bound to in `attached_agents` mode. List every
identity the host may run for the group (any model, any kind of run; every
identity with a prompt snapshot in the group's folder is one) and the
identity at the root of every un-detached copy they hold (a copy counts
only when its root's agent runs in the copy holder's folder, so these are
in the same set; read each chain to check). Run
`epigraph-operator role-detach --role <role> --agent <id> --reason "<why>"`
on each of them that holds an UN-DETACHED attachment made by name, in ANY
window: one dated to open later is not live yet, but it opens with no act of
yours. The verb (over `epigraph_detach_agent_from_role`) detaches every
un-detached row the identity holds for the role. Without `--apply` it is a
dry run: it prints each row it would end (`WOULD BE DETACHED`) and the
role-derived memberships of the identity, its registered successors and its
copies' holders before vs after (`MEMBERSHIP ... LOST`), and rolls back;
re-run it with `--apply`. Make the list on a maintenance session:
`role_agents` is FORCE RLS, so an app or read-only session reads no row of
it, and an empty answer anywhere else means nothing. Then
no copy any of them holds has a live root, and nothing registered from
them later inherits one: the job stays out until you attach one of its
identities by name again. A binding in `registered_agents` mode is out of
reach of all this: it admits the job through its operator's role
assignment, which no detach touches.

What a host that keys succession on the group's lane adds: a detach of an
identity the job ran also takes every identity the host registers below it
afterwards, edits and reverts at any model, that holds no live attachment
made by name. It never takes one that does, so the attachments made by name
above still have to be detached. Which identity to detach so that the job's
later identities are all below it depends on how the host records a plain
model switch: an identity with the same prompt bytes at another model that
the job ran before the one you detach is above it, not below. Never pick
for this an identity the host also runs for another kind of run or another
group: the detach takes it out there too. Limits: an
attachment made by name is not tied to a folder, so an identity attached by
name in another group's folder whose model and prompt files are identical
to ones this job can put back keeps the group when the job runs it, and is
not found from this folder until it registers here (pinned by
`group_role_membership.rs::an_identity_attached_by_name_elsewhere_is_found_from_the_folder_only_once_it_registers_there`;
the "root of every copy" half of the list adds no identity whose copies
count, since a copy counts only when its root runs in the holder's folder:
`a_copy_counts_only_when_its_root_runs_in_the_holders_folder`); a copy
written by hand stays the limit stated above.

#### Recipe: a role-private group for a scheduled job

A role that ELEVATES or reads the audit trail (`role:platform-custodian`,
`role:auditor`) is refused in every mode (GRB01), so the group is bound to a
new, non-elevating role that the same human holds, here
`role:platform-operations`. Everything runs on the maintenance DSN; every
`epigraph-operator` command is a dry run until `--apply`.

1. Create the group (it carries no key):

   ```bash
   epigraph-operator create-group --kind team --name "<name>" \
       --admin <person agent id> --reason "<why>" --apply
   ```

2. Define the role and bind it in the attached mode. `define-group-role`
   always writes a NON-elevating catalog row (`elevates = false`,
   `reads_audit = false`):

   ```bash
   epigraph-operator define-group-role --key role:platform-operations \
       --description "<what the role does>" --group <group id> \
       --member-role writer --agent-mode attached_agents --reason "<why>" --apply
   ```

   `--agent-mode attached_agents` needs migration 179; the other modes work on
   165.

3. Grant the role to the human who runs the job:

   ```bash
   epigraph-operator grant-role --role role:platform-operations \
       --holder <person agent id> (--valid-to <RFC3339> | --open-ended) \
       --reason "<why>" --apply
   ```

   Add `--granted-by` (and `--act`) as "The custodian role" above requires
   once a live custodian exists.

4. Register the job's identity, through the host's identity attestor, in the
   group folder the job runs in, and link it to that human. Do this BEFORE
   step 5: an identity that already has an attachment when the host first
   registers it is refused (`AID09`), so since migration 248 step 5 refuses
   (`ROL03`) an identity the host has not registered yet. `role-attach` also
   prints `UNREGISTERED` for an identity the host has never registered that
   248 still lets through (one that already authored a claim); do not apply
   it then.

5. Attach the identity to the role (166). A dry run first:

   ```bash
   epigraph-operator role-attach --role role:platform-operations \
       --agent <identity agent id> --reason "<why>"
   ```

   It runs `epigraph_attach_agent_to_role` and rolls back, printing the
   attachment, a `COPY` line for every registered successor the attach
   follows onto (the whole chain), and the role-derived memberships it
   changes (`MEMBERSHIP GAINED ... group=<group id> role=writer` for the
   identity). Check them, then repeat with `--apply`. `--valid-from` /
   `--valid-to` (RFC 3339) set a window; the default is from now, open-ended.

6. Check: `epigraph-operator group-roster --group <group id>` lists the holder
   and the identity at `writer`, and no other agent of that human.

What to know before relying on it:

* 166's rule applies as well: an attached identity WRITES nothing anywhere
  while the role has no holder, and it does not run (host skip, MCP boot
  refusal). Attach the identity to `role:platform-operations` only. If it is
  ALSO attached to another role (the custodian role, say), its human must
  hold every role it is attached to before it may write at all.
* The attachment does not follow the role to its next holder: an attached
  identity counts only while its OWN human holds the role. If the identity
  publishes workflow lineages, follow `docs/deploy.md`, "Handing a curated
  role over", when the role changes hands.
* The job's later identities (a prompt or model change in the same folder)
  inherit the attachment and keep the group with no operator act. Moving the
  job to another folder, or running the same identity in a second folder,
  drops the group for the copies; attach the new identity explicitly if that
  is intended.
* Membership is computed at each resolve, like 165's: it lapses at the
  assignment's end, the attachment's end or detach (of the identity itself
  or of any identity its attachment was copied from), and the binding's
  end, with no job. A copy never re-admits an identity that was detached
  (above): only an attachment by name does.
* "Private" means non-public to every API and MCP principal outside the
  group. A process holding the application database DSN is not bound by it
  (see "Arming, and the valve").

## The `ownership` table — RETIRED (PR-22, migration 084)

`ownership` was the pre-tenancy ACL table: one row per node, naming an agent and
a coarse partition (`public` / `community` / `private`). It no longer exists.

The retirement ran in three steps and each is still visible in the tree:

* **Migration 071** demoted it to a write-through shim — writing an `ownership`
  row *reclassified* the node's tenancy columns and cascaded, and left a row in
  `tenancy_transcription_log`.
* **PR-14** deleted its API surface entirely: `POST /api/v1/ownership`,
  `PUT /api/v1/ownership/:node_id`, `GET /api/v1/ownership/:node_id`,
  `GET /api/v1/agents/:id/owned-nodes`, and the MCP tools `assign_ownership`,
  `update_partition` and `get_ownership`.
* **PR-22 / migration 084** dropped the table, the
  `ownership_key_id_quarantine` view, the `ownership_transcribe` trigger and
  `public.epigraph_ownership_transcribe()`, and deleted `OwnershipRepository`.
  Two pre-flights gate the drop and both `RAISE EXCEPTION`: the quarantine view
  must be empty, and every non-public row must already appear in
  `tenancy_transcription_log`.

**The tenancy columns on the row are the sole source of truth, and now they are
the only one that exists.** `tenancy_transcription_log` survives 084 and is the
only surviving record of what the dropped rows declared —
`node_type`, `from_partition`, `to_visibility`, `to_group_id` and
`transcribed_at` per node. `ownership.created_at`, `updated_at`, `community_id`
and `encryption_key_id` are gone. `docs/runbooks/084-undo.sql` recreates the
empty shape and says so plainly; it does not bring the rows back.

The structural-features endpoint the next three paragraphs describe has since
been deleted (backlog a9ef44ac); they stand as the record of what 084 changed.

**What the endpoint census lost.** `GET /api/v1/structural-features/:owner_id`
broke its node counts down by `ownership.node_type` across six tables. After 084
only two tables name an owning agent — `claims.agent_id` and
`perspectives.owner_agent_id` — so `evidence`, `community`, `context` and
`frame` no longer appear in any count. That is the same fail-closed rule the
endpoint already applied to `agent` rows: a node whose owner cannot be
determined is not counted.

**…and what it gained, which is the larger movement.** The census above is the
narrowing; the *dominant* direction is a **widening**. Nothing ever
auto-populated `ownership` — no migration inserts into it, and its only writers
died with PR-14 — so the old owned set was "nodes with an explicit `ownership`
row", in practice near-empty, and the new one is the agent's **entire authored
corpus**. The `claims` arm also carries no `is_current` filter, so node identity
moves from per-lineage to per-**version**. The direction is certain; the
magnitude is exactly the unmeasured **M1**. Do not assume zero: an operator's
numbers can move from near-zero to full-corpus in one release.

**The new key is an author field, not a credential.** `claims.agent_id` is set
from the request body at write time. This endpoint is now a consumer of it, so a
caller with `claims:write` can inflate another agent's public counts. That is
attribution injection into a caller-facing read, **not** a confidentiality leak
— every statement still `AND`s the viewer predicate — and it is tracked against
`D-PR16-claim-authorship-is-not-a-credential`, owned by the write-gate PR. The
statements lived in `repos/structural.rs`, deleted with the endpoint.

**Nothing replaces the deleted write surface, and that is a capability removal,
not a relocation.** There is still no API and no MCP tool that reclassifies an
existing node. Tenancy is stamped at INSERT by migration 070's triggers and by
074's per-table `_require_tenancy` guards; the write-side predicate is owned by
the write-gate PR and is not shipped.

## Row-level security, and who may declassify (PR-17)

Migrations 077/078/079 install the RLS policy set, the canary table, and
`FORCE ROW LEVEL SECURITY`.

**Enforcement begins at 077, not at 079.** In PostgreSQL a policy filters every
role except the table's *owner* and holders of `BYPASSRLS`; `FORCE` only
*additionally* subjects the owner. Every protected table is owned by the
superuser `epigraph`, and `epigraph_app`, `epigraph_admin` and
`epigraph_maintenance` are all non-owners without `BYPASSRLS`. So from 077
onward the policies already filter every role the application and the job fleet
connect as. 079 closes the remaining owner hole and is the terminal, gated step.

The corollary is what makes the migrations safe to land ahead of the credential
split: while `DATABASE_URL` still names the owning superuser, **all three
migrations are observably inert**. The risk lives in deploy step 11d, not in
the schema change.

**End state (ruling 98b19197, 2026-11-24; backlog 99242548).** Read
visibility is enforced twice, and BOTH layers are permanent defence in
depth. Neither is deleted once the conversion tail drains:

* the Rust `Viewer::splice` predicates stay the application's enforcement
  boundary;
* row-level security on a GUC-stamped connection guards every other role
  (a `pg_dump` as a non-member, a maintenance session, a second
  application).

Step 11d (pointing the application at a role without `BYPASSRLS`) stays
gated on BOTH ratchets reaching zero: `HIGH_WATER` in
`crates/epigraph-db/tests/no_unscoped_pool.rs` (API routes) and `HIGH_WATER`
in `crates/epigraph-mcp/tests/raw_pool_register.rs` (MCP). A cutover ahead
of that broke `submit_claim` and `memorize` writes
(`docs/tenancy/progress.json`). The conversion tail is tracked by backlog
30c84267 (API routes) and 4cbd4192 (MCP and engine residuals); the ratchet
constants are the measurement, so no count is restated here.

### Same query, different principal

A REST read and a REST edge write act as the principal of the token that calls
them, and see that principal's visible set, nothing more.
`GET /api/v1/claims/by-labels` reads on a connection stamped with the caller's
viewer (`crates/epigraph-api/src/routes/claims.rs::list_by_labels`), and
`POST /api/v1/edges` runs its existence checks and its insert in one
transaction stamped the same way
(`crates/epigraph-api/src/routes/edges.rs::create_edge`). The MCP
`query_claims_by_label` tool is stamped with its own caller in the same way.

So one query can return different rows to two callers, and the difference is
the principal, not the endpoint. A client-credentials service token is a
principal of its own. It reads a person's personal group only if the operator
gave it a `writer` row there (migration 235's personal-group arm, under "Keyless
team groups (migration 164)" above; a writer row also reads), and it is not a
member otherwise: then a claim private to that group is absent from the
token's by-labels result, and an edge from or to that claim is answered 404,
while the person's own MCP session sees the claim. That is the
existence-hiding rule, not a filter bug. No "rows hidden by scope" indicator
is returned instead, because telling a caller that a claim it cannot read
exists would disclose that claim across groups, which row security is there
to prevent.

It follows that a check and the write it guards must run as the same
principal. A dedup gate (look a claim up by label, file only when nothing
matches) that reads over REST with a service token, for a write made under
another principal, misses every claim the token cannot read and files
duplicates of them. Run the lookup and the write under one principal that
reads the same groups as the caller whose claims it guards: that caller's own
MCP session, for example, or, for a host service client that writes into its
operator's personal group, the same token once the operator has given it the
235 writer row there (`epigraph-operator group-member add --group <owner's
personal group> --agent <allowlisted agent> --role writer`). Backlog
`f0a817fb`.

### DELETE and UPDATE of a row you do not own (115, 117)

077's policies are FOR ALL with the READ predicate as their USING, so for DELETE
and UPDATE they admitted what a session could read. Two later migrations narrow
that for a non-privileged session:

* **DELETE is owner-scoped (115, 120)** on every tier-A table: the row's owner
  (on `edges`, the owner or co-owner) must be in the session's writable set.
  115 also admitted, for an edge nobody owned, the writer of its SOURCE node;
  120 removed that arm (operator decision D8), so a non-privileged DELETE is
  strictly owner or co-owner scoped.
* **UPDATE of an edge or of an instance-wide registry row is owner-scoped
  (117).** `edges` (owner or co-owner) and `frames`, `contexts`, `perspectives`,
  `communities` (owner): both the row as it was and the row as it will be,
  after `edges_tenancy` has restamped a re-pointed edge. A row nobody owns (a
  world-owned edge, a shared frame) is therefore not updatable by any
  application session; its retraction, relabelling or re-pointing is a
  privileged act. The other tier-A tables already refuse a non-owner's UPDATE
  through their writable-set WITH CHECK and 115's owner-immutability guard.
  A re-point by a non-privileged session (the owner, or a co-owner moving the
  edge off the owner's endpoint) clears the edge's `signature`, `signer_id` and
  `content_hash`: the signed content named the old endpoints.

### Who owns an edge between public nodes (120, 413, 482)

**Claim to claim: the group that owns the SOURCE claim (482, decision
88a74b48).** A link stated from a claim is part of what that claim's owner says,
so any writer of the owning group (a team's writers, or one person for a claim of
their own) creates, patches and retires it, whoever of them wrote it. A session
that does not write for that group is refused with a coded 42501, `LNK01` (HTTP
403, MCP `INVALID_REQUEST`), and nothing is written; it can still link FROM a
claim of its own TO anyone's public claim. An agent whose human operator writes
the team links from the team's claims through migration 392's arm, as it does
from the team's private ones; patching or retiring the link then takes a writer
of the team. The author stays recorded
(`writer_group_id`, the signer). A pair is never re-ordered: for a two-way
relation the stored source decides. A source claim owned by the world has no
team, so there the writer's group owns the link, as below. Edges written before
482 keep the owner they have, and so does a link whose source claim later moves
to another owner. Batch writers report the refusal instead of failing: a document
ingest writes everything else and lists the link under `refused_source_links`,
and a promoted match candidate that is refused stays `pending`.

A workflow edit (`add_step`, a new generation) links the plan's own claims to
each other, and who may edit a plan is the workflow gate's to say (435: a writer
of the plan's owner group, or the audited `claims:admin` arm). Where that caller
does not write for the source claim, the link goes through 482's
`epigraph_add_plan_claim_link`, as the `executes` edge goes through 414's
definer: it re-checks the live authority, takes only two claims in force in that
plan whose source is the plan's own (owned by the plan's group, or a step, phase
or thesis no other workflow executes and somebody besides the caller put in the
plan), writes only a chain, hierarchy or claim-to-claim relationship from its
list (505 adds `alternative_of` and `shifted_to`), stamps the source claim's group and records the act in `security_events`
(`workflows.plan_claim_link_write`). A public link already stored between the
two claims is answered as it is, in any relationship, whoever may write a new
one, and with nothing written (505), so a new generation may repeat every link
its reused steps have. Stored means committed: a link waiting for review, or
rejected in one, is not there yet, and the new link is judged and written beside
it (523). A stored
`alternative_of` answers either direction, because a pair of claims holds one;
the reverse of a stored `shifted_to` contradicts it and is refused (HTTP 409, MCP
`INVALID_REQUEST`). What the
definers do not write is the caller's input error, `WFO08` (HTTP 400, MCP
`INVALID_PARAMS`); for a relationship not on the list the message names it and
the accepted ones.

A step inserted between two others also takes out the `step_follows` link it
replaces. Where the caller does not write for that link's group, 482's
`epigraph_remove_plan_step_link` removes it on the same authority and the same
source rule: only `step_follows`, only between two claims that plan has executed
of which one is in force, only while no other workflow (an older generation
included) executes both, and only a link its source claim's group owns. It
withdraws the belief rows keyed on the link and records
`workflows.plan_step_link_remove`. A link another group owns, such as one written
before 482 or before its source claim moved, is left: the insert is refused with
nothing written, and the message says who can remove it. Appending the step still
works. No link tool or route calls either function; retiring such a link any
other way stays its owner's act, and `link_alternative` or `link_epistemic` out of
another group's public claim stay `LNK01`.

The authority over the generation the edit names covers that plan's structure:
thesis over phase and phase over step (`decomposes_to`), phase after phase
(`phase_follows`) and step after step (`step_follows`), without properties. Both
claims are judged by their level and kind and by their level in this plan, not
by the relationship's name. Every other new link out of a claim, a step's link
to an operation and an extraction's cross-reference included, says something
about that claim. Its caller is a live writer of the group that owns the claim,
or acts by the audited `claims:admin` arm (523). An ingest asks that arm for the
link itself, by the workflow gate's own checks (the token's `claims:admin` under
the admin-scope switch, and its client record's live grant), whichever arm
admitted the caller over the workflow; writing for the group that owns the
generation does not stand in for it, and a link it opens is audited as `admin`.
With the switch armed no write transaction is elevated, so the arm is closed
there as it is for every admin write. The same is asked for a structural link
between two claims that a protected generation executes, unless that generation
already has it. Protected are the live generations of the source claim's group,
and every other group's live generation under the name of the plan being
written. An ordering link is one it has where its own chain leads from the first
to the second, next to each other or further apart; two steps of different
phases have no such order. A nesting is one it has where the link is stored, so a
new generation that moves such a step to another phase is refused too. The
search for an order is bounded, and a plan too large for it is refused with a
text that says so. So two teams with live plans of one name do not order or nest
a claim neither writes for in different ways: a writer of the claim's own team,
or an admin, does. A step's removal still succeeds there: it leaves out the link
that would close its gap and lists the pair in `gap_left_open`. Putting the step
back (`add_step`) keeps its phase and, at its old place, its `plan_index`, and
leaves such an ordering link out where the plan reads in the order asked for
without it; where it does not, the call is refused with nothing written. Anyone else is
refused `LNK01` with nothing written, a whole new generation included. A
generation that another group owns therefore goes on adding, inserting and
removing its own steps and phases around the ones it reuses. Whichever kind it
is, the link belongs to the source claim's group.

A withdrawn `step_follows` (`valid_to` passed), or one that is not committed,
orders nothing: every plan-order
reader, `add_step` and the skeleton behind the outcome reports' step indexes walk
the links in force. Withdrawing a wrong one (`delete_edge`, by whoever may retire
that link) gives the plan its order back.

**An edge with a workflow end: its source end's group (413).**

**An edge with an `evidence` end, or a `synthesis` source: its writer's group
(120, operator decision D8).** So evidence and challenges on somebody else's
public claim are open to everyone, and stay their writer's.
`edges.writer_group_id` records the writing session's
group (`epigraph_writer_group()`: the acting operator's personal group, else the
principal's own) on every INSERT, whatever the caller bound; it is never
recomputed and a non-privileged session cannot change it. Where the
writer's group owns the edge it stays public, and its writer patches, retracts
and deletes it, and nobody else does. This applies to a
privileged session that carries a principal too; a session with no principal
(a maintenance login, a backfill) writes a world edge. Every other public-meet
edge stays `('public', world)`. A re-point keeps a public edge's owner (the
administrative cascade re-points other writers' edges, and they stay theirs);
mixed and private endpoints keep the meet; an explicit `('group', G)`
declaration between public endpoints is still kept. A public-to-public owner
change of an endpoint (the operator re-own) no longer rewrites any edge; a
narrowing takes the meet, and the privatization revert restores the owner this
section gives: the source claim's group, or the writer from `writer_group_id`.

Edges written before 120 carry no attributable author (`signer_id`, where set,
is a bulk attestation key), so they stay world-owned: administrative. A write
refused on an edge the caller can read answers `not_owner` naming the rule
(another writer's, or administrative), never "not found". When an edge's owner
retracts or deletes it, its own edge-keyed BBAs are deleted in the act and every
other writer's are removed by the maintenance replay (cause `edge_retract`); the
replay also re-derives the belief of the claims the owner's own BBAs lived on,
since the owner cannot write another owner's cache. The deferral definer derives
those claims itself, from the session's own BBA rows keyed on the edge, before
the act deletes them; a caller names none. So the replay re-derives only claims
that carried a BBA keyed on the edge. A re-derivation recomputes a claim's
belief from the rows it has, and clears a cache that no surviving row backs.
Two acts on one edge before one replay are both re-derived: the replay reads the
claims of every open deferral of the edge, not only the oldest one's. A
deferral names only an edge out of force (an act that deletes the row closes
its window first). The owner-only rule is row security: it is enforced for
sessions on the application role, and a privileged session bypasses it.

**Decomposition existence for writable parents (same class as ac646225,
ruling 3586c394); for world-owned parents an RLS-run decomposition may
duplicate atoms (accepted, backlog d3c48874).** `decompose_claims --as-agent`
runs on the application login, so its "already decomposed" probe and its
edge dedup see only the `decomposes_to` edges row security shows the acting
agent. For a parent the agent WRITES (its owning group is in the session's
writable set), migration 379's definer `epigraph_decomposition_exists(parent,
child)` tells it whether an in-force `decomposes_to` edge from that parent
(to that child) exists, whatever the edge's visibility: one bit, never an id,
a count or an owner (backlog 7200fafd). So the run skips such a parent
(`skipped_decomposed_unseen`) and writes no second edge beside a hidden one.
A parent that ANOTHER group owns is not decomposed at all: the agent
cannot write a link from it (482), so selection skips it before any model call
(`skipped_parent_not_written`) and the maintenance path decomposes it. For a
world-owned public parent the definer answers NULL and nothing changes: one whose
only decomposition is private to a group the agent is not in still reads as
undecomposed, and the run writes a second set of public atoms for it, or a
second public edge onto a public atom the model names again. That is
accepted. The maintenance path sees every edge and has neither gap. A
retracted hidden edge, and a hidden edge INTO the parent, are not counted by
the definer either.

**The retraction cascade is an administrative act (117).** A supersede, a dedup
or a consolidation is the caller's act, written with the caller's authority on
its own stamped transaction. Since batch OA1 the two claim acts need only
`claims:write` plus write authority over the claim: `admin`/`writer`
membership in its owning group (authorship alone admits nothing; for a dedup
the canonical is judged the same way), or `claims:admin`
(`epigraph_auth::claim_act`, shared by HTTP and MCP). The one exception to
"the caller's own stamp" is a `claims:admin` caller over MCP on a claim it does
not write, which acts with the MCP server agent's stamp, as before OA1. A claim the caller cannot
read is answered like a missing one; a readable one it may not retire is
refused as `not_owner` / `not_claim_writer`. What follows it --
re-pointing and retracting other writers' edges, moving and invalidating their
edge-keyed BBAs, re-deriving belief -- runs on the server's maintenance
connection (`epigraph_engine::admin_cascade`). Each repair commits in ONE
transaction with its `security_events` row (`cascade.admin_applied`) naming the
caller, the cause and what it touched; a failed repair rolls back and is
recorded as `cascade.admin_failed`; the belief re-derivation that follows writes
`cascade.belief_rederived`. When that step reports an error after a
supersession, the edges stay moved and a `cascade.admin_failed` row with
`reason_code` `belief_step_failed` keeps the cascade pending for the replay. **Under operator decision D9 (batch W12a) no
request-serving process holds that connection**: the API `server` and
`epigraph-mcp-full` (every transport) refuse to start when
`MAINTENANCE_DATABASE_URL` is set, and attach no maintenance pool. So on a
request path the act commits and the cascade is ALWAYS reported
(`"cascade": {"status": "deferred"}`) and recorded (`cascade.deferred`) in the
act's own transaction; the replay timer (`epigraph-cascade-replay.timer`,
below) applies it, normally within about two minutes. The in-process applied
arm (`apply_after_*` on a maintenance connection the request path holds)
remains only in test harnesses; the replay runs the same functions.

A match-candidate retirement has no caller's act: its flip to `stale` is
administrative too (migration 118's `match_candidates_stale_guard` refuses it on
a non-privileged session). The flip, the matcher-edge retraction and the
derived-row deletes run together, in one transaction, on the maintenance
connection, with one `cascade.admin_applied` row naming the caller. Without the
connection nothing about the candidate changes: the whole retirement is recorded
as a deferred request, with the candidate's status at that moment, and the
replay carries it out only while the candidate still has that status. A
candidate decided again in between can never be retired by that request, so
the request is closed as obsolete on first sight: one agent-less
`cascade.retired` row with `details.outcome = 'obsolete'` naming the candidate,
counted under `obsolete` in the replay report (not a failure of the run), and
never retried. The same refusal on a request path that holds the connection is
closed the same way.

What the caller is told is filtered to what it may read: `cascade.touched` is
counts only, and the belief report keeps only claims the caller's viewer can
read. The ids live in the audit rows.

Two rules keep the administrative repair from carrying a decision the caller
could not make: a dedup onto a non-public canonical requires write authority
over the canonical (the repair would move the duplicate's derived rows into the
canonical's group), and a duplicate bound FALSE on `binary_truth` does not hand
that binding to a canonical the caller cannot write.

Every repair re-verifies the committed act and is idempotent, so the
`replay_deferred_cascades` CLI, run on the maintenance DSN (it refuses the
fallback to `DATABASE_URL`), replays every deferred or failed cascade with no
later `cascade.admin_applied` (or `cascade.retired`) row, naming the original
caller and the deferral. The window takes cascades with fewer failed attempts
first; one that has failed `--max-failures` times (default 5; the timer passes
20, about 30 minutes at its 90-second period) is held out and reported as stuck
(the CLI exits 2) until an operator retires it with
`--retire <event id> --reason <text>`. Under D9 it runs on
`epigraph-cascade-replay.timer` as a non-superuser maintenance login, takes its
own advisory lock (a concurrent run does nothing), and
`--report-only` prints
`{"pending","stuck","oldest_age_s","unwalked","oldest_unwalked_age_s","waiting","oldest_waiting_age_s"}`
read-only for the staleness alert. `unwalked` counts the publicize and share
acts, the batches of a privatization plan's revert
(`cascade.plan_reverted`), and those of `restrict-claims`, `regroup-claims` and
their reversal that change what a belief may count (`cascade.operator_moved`), that the replay
has not finished following up
(`share-with-team.md`, section 4.6); they are not among `pending`. The replay repairs up to 2,000 claims of an
act per run. An act that reaches more goes on in the next run from where the
last one stopped (a `cascade.widening_continued` row, `continued` in the run's
report), which is no failure.

A client transaction can hold a belief it derived from a value read before the
act, and commit it after the replay. The replay therefore repairs what it sees
at once, and answers the act only after a further walk that began once every
such transaction had ended and changed nothing. Until then the act waits: it is
counted in `waiting` (and still in `unwalked`), the run's report names the
server processes it waits for, and it takes no slot of the run. Only
transactions that can have written a belief count, and only those open when the
value changed. A transaction that holds a claim, an edge or a BBA the replay has
to lock is waited for in the same way. After an hour the CLI exits 2 with the act and the process ids,
until that transaction ends; nothing has to be retired.

**Maintenance work lives in timers and operator CLIs (D9).** Besides the
replay: the job queue is drained by `drain_jobs` (`epigraph-jobs-drain.timer`);
the corpus-wide sweep, belief recompute and embedding backfill are the
`sweep_semantic_duplicates`, `recompute_claim_belief` and `embed_backfill`
CLIs (their MCP tools answer MOVED, JSON-RPC `-32600`); the embedding worklist
route and the whole privatization lifecycle answer HTTP `501` MOVED. The
sweep CLI collapses each pair through the act and `apply_after_dedup`, so
every collapse has a `cascade.admin_applied` row naming `--acting-agent`
(cause `dedup`). Migration 119 lets no application session enqueue a job and
grants the maintenance role the job handlers' DELETEs; `maintenance_timer_only.rs`
pins both, and `maintenance_surface_register.rs` pins that the request crates
acquire no maintenance authority outside the drain. The retention timer
`prune_recall_events` likewise runs on the maintenance login (an application
DELETE on the FORCE-RLS `recall_events` matches nothing); migration 186 grants
it DELETE on `recall_events` and `events`, and
`epigraph-cli/tests/prune_recall_events_maintenance.rs` pins the pass on a
maintenance login and the application role's refusal.

The replay acts on `security_events` rows, so 117 makes those rows the
server's: a non-privileged session cannot write any `cascade.*` row itself (a
RESTRICTIVE INSERT policy), and a request path records its deferral through the
definer `epigraph_record_cascade_deferral`, which attributes the row to the
session principal (or, on a recorded `claims:admin` borrow, to its recorded
caller: migration 439) and admits it only for an act that session made (write
authority over the retired claim and its successor for a supersede; over the
duplicate, onto a canonical that is public or written by the session, for a
dedup; over every source for a consolidation; an existing candidate for a
match-candidate retirement request, whose table has no tenancy -- the request
paths gate it on `claims:admin`, and the definer records the candidate's status
as the replay's precondition). A non-privileged
UPDATE may point `claims.supersedes` only at a claim that is public or written
by the session.

### The kill switch

`ALTER TABLE … NO FORCE ROW LEVEL SECURITY`, scripted at
`docs/runbooks/079-undo.sql`. Instant, no rewrite, no data change; paired with
reverting `DATABASE_URL` to the owner role it is a sub-minute rollback. The
undo script loops the *same array* as `079_rls_force.sql`, because
`AppState::assert_rls_posture` refuses to boot on a **partially** FORCEd set —
a half-applied undo would leave the cluster un-bootable.

**From PR-18a the undo script is LONGER than 079's array, and a stale copy is
unsafe.** 079 could not name the four privatization tables — they did not exist
— so 080/082/083 FORCE their own. The boot assertion counts the **catalog**, not
079, so it now expects **39** protected relations while a pre-18a copy of
`079-undo.sql` un-FORCEs only 35. That leaves `0 < forced < protected`, which is
exactly the partial state `rls_verdict` refuses on: the sub-minute rollback
becomes an outage. Run the copy of the script that ships in the tree you are
rolling back, and use the VERIFY query at the foot of it — it is total over the
protected set and reports a partial flip.

### `epigraph.allow_declassify` — what actually controls it

Migration 074's `epigraph_claims_block_widening` refuses an UPDATE that widens a
claim from `group` to `public` unless the session GUC
`epigraph.allow_declassify` is set. PR-17 owns writing down who may set it, and
the honest answer is **nobody is stopped by the database**:

* `REVOKE SET ON PARAMETER "epigraph.allow_declassify" FROM PUBLIC` returns
  `REVOKE` and **records no `pg_parameter_acl` row** — a silent no-op. Measured
  on PostgreSQL 16.13.
* Even with an explicit `pg_parameter_acl` row granting `SET` to one role, a
  session that has `SET ROLE`d to another still sets it successfully.
  Customized (placeholder) GUCs are `PGC_USERSET`, and parameter ACLs do not
  gate them.
* The `REVOKE EXECUTE` in `074_tenancy_required.sql` applies to the **trigger
  function**, not to the GUC. It is frequently miscredited with restricting the
  GUC; it does not.

So the control on declassification is **not** a `GRANT`. It is:

1. **The trigger itself**, which is unconditional for a *sealed* claim — arm (a)
   refuses `sealed ⇒ public` and the GUC deliberately does not reach it.
2. **Reaching the statement at all.** Under 077 an UPDATE of a claim the session
   cannot see matches zero rows, so declassifying somebody else's private claim
   is not available regardless of the GUC.
3. **`security_events`**, which is append-only by default-deny.

**Treat `epigraph.allow_declassify` as a safety interlock against an accidental
widening, not as an authorization boundary.** A code path that sets it is
asserting "this widening is intended", and the authorization for that decision
has to be made in the repo/route layer above it. PR-18's privatization surface
is where a real approval boundary appears.

#### The same reasoning applies to the three TENANCY GUCs, and that is the more important half

`epigraph.allow_declassify` is the GUC PR-17 was asked to write down, but nothing
above is specific to it. `epigraph.group_ids`, `epigraph.writable_group_ids` and
`epigraph.principal_id` are customized GUCs too, therefore `PGC_USERSET` too,
therefore settable by any session — measured: as `epigraph_app` a session can
`SET epigraph.principal_id` to an arbitrary uuid and `epigraph_principal_id()`
returns it. Since the entire policy set in 077 keys on those three functions,
**the confidentiality of the corpus rests on GUCs that the database does not
protect.**

The control is therefore not a `GRANT` here either. It is that **no code path
interpolates untrusted input into a `SET`**: `apply_session_gucs` is private,
takes the `&Viewer` itself, is reached only through `ScopedPool` and
`stamp_transaction_as` (the operator CLI's privileged ingest), each of which
stamps the viewer it was handed, and binds from `Viewer::resolve`'s output rather
than from a request. That is a
structural convention, not a boundary, and it should be read as one.

This is latent rather than live today — nothing in the tree sets those GUCs from
user input, and `acquire_as` has no request-path callers at all — but the natural
reading of the `allow_declassify` conclusion above is that the tenancy GUCs are
different in kind. They are not. Recorded as
`D-PR17-tenancy-gucs-are-pgc-userset`.

## What rotation and member removal actually revoke (PR-20)

Two operations in this system are commonly read as "revoke access", and they do
two different things. Neither does what the phrase implies.

**Removing a member** (`DELETE /api/v1/groups/:id/members/:agent_id`) sets
`group_memberships.revoked_at`. From the removed agent's *next request* onward
they resolve to a `Viewer` without that group, so RLS and the in-query predicate
both stop returning the group's rows to them. Membership is deliberately not in
the JWT, so this is immediate rather than "when the token expires". That half is
strong.

**Rotating the key** (`POST /api/v1/groups/:id/rotate`) retires epoch N, creates
epoch N+1 and re-wraps the new key for every live member, in one transaction. It
does **not** re-encrypt anything. Every `claim_encryption` row stays bound to the
epoch it was sealed under, through `claim_encryption_epoch_fkey`. Retired epochs
are kept, and the revoked member's `group_memberships` row is kept too, with its
`wrapped_key_share` intact.

So, stated plainly, and this is the sentence to quote when someone asks:

> A member removed at epoch N who kept their share can decrypt every claim sealed before the rotation, forever. Rotation gates only future ciphertext.

The same sentence is returned in the body of every successful rotation, and in
the `side_effects.revocation` field of a privatization plan preview. It is one
constant in the source (`epigraph_api::tenancy_disclosure`) with a test asserting
all three copies agree, because a disclosure that drifts is a disclosure that
stops being read.

### What follows from that

A removal therefore leaves a **debt**, and the system records it rather than
pretending otherwise:

- `groups.reseal_required_at` is set on the first unrotated removal. It is not
  reset by later removals — the debt dates from when it was incurred — and it is
  surfaced on `GET /api/v1/groups/:id`. Both removal paths record it:
  `DELETE /api/v1/groups/:id/members/:agent_id` and
  `DELETE /api/v1/communities/:id/members/:perspective_id`, the second of which
  revokes a projected group membership and so leaves exactly the same debt.
- The group's current key epoch moves to `status = 'rotating'`. This is a mark,
  not a shutdown: the group keeps accepting members and sealing new claims under
  that epoch until an admin rotates. That has a forward cost, and it is the
  deliberate trade for not turning every removal into a write outage: content
  written while the mark is outstanding is sealed under the same epoch key the
  removed member may still hold, and a member added during the window is pinned
  to that epoch too. The exposure extends forward in time, not only backward
  over what was already sealed, which is why the window is meant to be short.
- `epigraph_groups_reseal_required` counts groups whose debt is more than seven
  days old, over every group of the instance (migration 504's
  `epigraph_groups_reseal_overdue()`, which returns that one number). Zero is the
  healthy value; `-1` means not measured: the sampler has not run yet, or its
  last sample took no count. One failed read shows `-1` until the next good
  sample, so an alert on `< 0` should require several sample intervals.
  Rotation does not clear `reseal_required_at`. `PrivatizationResealHandler`
  does, in the `drain_jobs` run after a seal or unseal commit, once no ciphertext
  row of the group is bound to an older epoch. The routes that enqueue that check
  answer 501 on a server without a maintenance surface, which is every
  `bin/server.rs`, so there the mark stays set and the series falls only when a
  mark is cleared by hand. Read it as "groups with an unrotated removal older
  than seven days that no re-seal check has cleared"; an alert on it does not
  clear when an admin rotates.

Nothing re-seals automatically, and that is deliberate. Re-sealing needs the
group key, which the server does not have and by design will never have. The
server can mark the obligation, measure it, and (in a later release) prepare the
manifest; only a key-holding admin can complete it. A job that could only ever
fail would turn a stated, visible gap into a red queue nobody trusts.

### A rotation names the epoch it retires

The body of `POST /api/v1/groups/:id/rotate` carries `expected_epoch` beside
`shares`: the group's `current_epoch` at the moment the new key was minted, the
number given to `epigraph-group rotate --current-epoch`. It is required; a body
without it is refused with `422`.

```json
{ "expected_epoch": 3, "shares": [ { "agent_id": "…", "wrapped_key_share": "…" } ] }
```

A wrapped share is bound to the epoch it was wrapped for, and the server cannot
read that epoch out of it. When `expected_epoch` is not the current epoch the
rotation answers `409` and changes nothing, so of two rotations prepared against
the same epoch one succeeds. After that `409`, read the group again, mint a new
key against its current epoch and wrap it for every live member; sending the
same shares with another number would store shares nobody can unwrap. A retry
after a lost answer gets the same `409` if the first attempt was applied.

### A new member's share names its epoch too

The body of `POST /api/v1/groups/:id/members` carries `expected_epoch`, the epoch
the share was wrapped for: the group's `current_epoch`, the number given to
`epigraph-group wrap --epoch`. It is required, and `epigraph-group wrap` and
`rewrap` print it in `add_member_request`.

```json
{ "agent_id": "…", "wrapped_key_share": "…", "expected_epoch": 3, "role": "writer" }
```

It is compared with the current epoch under the locks a rotation takes, so a
rotation and an addition on one group queue. When the epochs differ the answer is
`409`, which names both, and no row is written: read the group again and wrap the
current epoch's key for the member. When the addition comes first, a rotation
prepared without that member is refused for its roster.

These two routes are the only ones that store a share a caller wrapped, so they
are the only ones that take an epoch. The team-group verbs, invitations, operator
links and personal groups write an empty share, and so does a community for a new
member. A community that takes a former member back restores that member's earlier
row if it is at epoch 0, with the share it had, which is empty unless the row was
written by one of the two routes. A former member whose row a rotation had moved
to a later epoch gets a new row with an empty share. Either way the row is at
epoch 0, and the next rotation stores a current share in it.

### Two changes of one roster at a time

An addition, a removal and a rotation wait for each other. An admin who is removed
while their own addition or rotation waits is answered `403`, and nothing is
written. When the database stops one of them to resolve a deadlock, for example
because a member was added while a removal waited, the answer is `409` with
`details.code` = `lock_conflict` and `details.retryable` = `true`: nothing was
changed, and the same request can be sent again.

### Rotation is refused when the outgoing key is unrecoverable

`POST /api/v1/groups/:id/rotate` answers `409` unless the epoch it is about to
retire is recoverable — either that epoch row already carries a `wrapped_key`, or
the group carries a `properties->>'kms_key_ref'` naming an external escrow.
Retiring an epoch whose key nobody can produce does not hide the content sealed
under it; it destroys it, silently, in an operation that reads like routine
hygiene.

**The request carries no key material of its own, and that is a deliberate
limit.** The server cannot check that a blob offered as "the outgoing group key"
is one, so accepting one would make the gate satisfiable by any value at all —
and the gate is the only thing standing between a routine operation and content
nobody can ever read again. `kms_key_ref` is the production satisfier: under
both custody models in §5.4 of the plan, `group_key_epochs.wrapped_key` stays
`NULL` by design.

The rotation also refuses (`400`) a submission that does not carry a re-wrapped
share for exactly the live roster, and one that names any member twice. A member
skipped by a rotation would hold a share for a retired epoch and be unable to
read anything written afterwards — an accidental removal dressed as a key
change; two shares for one member are two answers to one question, which the
server declines to resolve by picking the last.

## `restrict` and `seal`: two privatization modes, one of them irreversible (PR-21)

A D4 privatization plan runs in one of two modes, and the difference is not a
setting — it is a different set of guarantees, a different cost, and a different
answer to "can we undo this".

### `restrict` is the default, and it is fully reversible

`restrict` sets `visibility='group'` and `owner_group_id=<target>` and touches
nothing else. `content` keeps its plaintext, `content_tsv` is untouched, and
**the embedding is retained on purpose**.

That last one looks like an oversight and is not. `content`, `content_tsv` and
`embedding` are three columns of the **same row**, and row-level security is
row-level: the predicate that hides one hides all three, atomically. Retaining
the embedding therefore leaks nothing beyond what retaining `content` already
leaks — and `restrict` retains `content` by definition. Dropping it would cost
the owning group its own semantic recall and buy exactly zero confidentiality.

Because nothing was destroyed, **`POST …/revert` puts everything back.** It
walks the plan's items in the mirror order, restores each row's captured
`before_visibility` / `before_owner_group_id`, and re-runs the boundary-edge
meet. There is no re-derivation, no re-embedding, and no new code path — which
is the single strongest argument for `restrict` being the default, and the
reason it is said out loud here rather than left in a design document.

The numbers go back with the claim. A cached belief nobody changed while the plan
held the claim stays as it is, with what the claim gives to other claims. One
that was changed is computed again, or judged, for the readers the claim has
again, as publicize and share do. In both cases the revert copies the cached
belief into `truth_value`, so a `truth_value` that somebody set by hand beside a
cached belief is replaced by that belief, also when nothing was added while the
plan held the claim. (A claim with no cached belief, and one at the deprecation
marker, keep theirs.) The value a claim was created with is in its
`claim.created` event.

`restrict` is right for roughly 95% of privatizations. The threat it does not
cover — `pg_dump`, physical and logical replicas, filesystem backups, anyone
with the database role — is a **hosting** problem, and hosting has answers for
it that apply uniformly and cost less than per-row application cryptography.

#### What an apply does with a row that is not where the preview froze it

An apply moves the rows that still stand where the preview froze them, so the
captured pre-image is the state a revert restores. The rest stay as they are:

- **Changed since the preview** (visibility or owner): left alone, item state
  `skipped`, whatever the plan's `on_conflict`. A revert does not touch it.
- **Privately owned by another group when the preview was taken.** This is a
  conflict, and the plan's `on_conflict` decides. The preview lists the ones the
  caller can read and counts the rest.
  - `abort` (the default): the apply is refused with `409` and moves nothing.
  - `skip`: those rows stay with their group; everything else moves.
  - `reassign`: those rows move too, if the agent applying the plan administers
    every group that owns one; otherwise `403`. Each move writes an
    `item.reassign` audit row and a security event.

  The job judges the same condition again before its first batch.
- **Public, and owned by another group.** Not a conflict: every `on_conflict`
  moves these rows, and the group that owned them no longer does. The preview
  counts and lists them under `public_owned_by_other_groups`, apart from
  `conflicts`, and warns when there are any.

**The agent who dispatched the run must keep the authority it was dispatched
with.** Before its first batch and again before each later one, an apply and a
revert check that the agent is still a platform custodian and still a live admin
of the target group. If not, the plan ends `failed` and what earlier batches did
stands; another admin can revert it. A job cannot check the `instance:admin`
scope, which belongs to the request's token. Under `reassign`, each batch also
checks the admin role in every group it takes a row from, and leaves the rows of
a group where it has ended.

`GET /plans/:id` counts the skipped rows by reason (`skipped_by_reason`) and says
how many of them are public claims now (`skipped_still_public`). Read it before
relying on `applied`: that state means every item was decided, not that every
claim is private. The job's output has the same reasons.

#### What moves with a claim, and what a revert gives back

Rows that inherit a claim's tenancy (its evidence, its edges' meet) follow it in
both directions.

**A plan's `workflows` row** moves only when it is public and every claim it
executes at levels 0 to 2 now stands in the target group. A `workflows` row that
is already private stays with the group that owns it, also under `reassign`: its
claims can then belong to the target group while the row belongs to the other
one. Move the row separately if the two should stay together.

**A revert after `reassign` returns each row to the group it came from**, with
everything that follows it. It needs the revert's own authority (a platform
custodian who is an admin of the target group) and asks nothing of the group the
rows go back to: the agent who reverts need not belong to it. Tell that group
before you revert.

**A revert restores a row only while the plan's own move is the newest decision
about it.** The rest stay as they are, item state `skipped`:

- `decided_later`: a later plan moved the row, or a later plan that still stands
  found it already in the target group (`already_in_target` on that plan), or
  somebody published, shared or narrowed it after this plan did.
- `left_target`: the row is no longer in the target group.

**Where two plans cover one claim, revert the newer plan first, then the older
one.** A plan gives back only what it moved: reverting a plan that found the
claim already in the group leaves the claim there, and reverting the plan that
moved it then puts it back. If the older plan was reverted first, it is done and
has left the claim private in the target group; no revert brings it back. The
older plan's audit row for the move says how it stood before
(`before_visibility`), and that decides what to do:

- `public`: publish it with the publish act (`publicize_claims`).
- `group`: it was private to another group, so do not publish it. No route names
  that group; an operator reads `before_owner_group_id` on the older plan's item.
  Preview a plan over the claim with that group as the target and `on_conflict`
  `reassign`, and apply it. You must be an admin of both groups.

A plan covers a claim it moved or found already in its target group. A claim it
skipped for any other reason, for example because the claim stood in another
group by then, or that it never reached, is not covered by it: a revert of the
plan that moved the claim puts the claim back.

**A `workflows` row** stays private while any claim it executes at levels 0 to 2 is
private at the end of the revert, whoever keeps it private, also a claim that is
in no plan. Only a claim that the plan which moved the row recorded as private at
its preview does not count. An `item.skip` audit row under the plan records that
the row stayed. It goes back to where it was when a later revert into the same
group puts one of its claims back and no other claim holds it. Publishing the
claims one by one does not move the row: to bring it back once no claim holds it,
preview a plan over one of its claims in the same group, apply it and revert it.
If a workflow executes a claim that was private before and is to stay so, name
that claim in the plan as well; otherwise it holds the row until it is published.

Before you revert a plan over claims that an operator re-owned in bulk since the
apply, compare where those claims stand now with the plan's items, and settle
any difference first.

**A job belongs to one dispatch.** When a plan was aborted and dispatched again,
a job of the earlier dispatch is refused, or stops at its next batch, and the
plan's state stays with the newer one.

**A sealed claim that carries evidence which is not sealed is not moved.** The
database refuses that move (migration 477), so the preview and the apply of a
`reassign` plan that would make one answer `409`
(`privatization_sealed_claim_with_plaintext_evidence`) with how many such claims
there are and no ids. A revert, by route or by the operator verb, is refused the
same way. Unseal each claim, move it, and seal it again. If the evidence arrives while
the job runs, the batch that meets it rolls back, the job fails naming the rule
(`EVS01` or `EVS02`), and the plan ends `failed`; what the earlier batches moved stays
moved and can be reverted.

After an apply, a rescan looks for claims that restate the applied rows and are
not in the plan. If it finds some, the plan lands in `applied_with_drift` and a
follow-up plan is previewed. If the rescan **cannot complete**, the plan is still
`applied`, but `drift_unknown` is `true` on `GET /plans/:id` and a
`plan.drift_unknown` audit row says so: run the selection again by hand.

**The restatement log.** Since migration 486 a `decomposes_to` or `derived_from`
link written between two claims of which exactly one is public also leaves a row
in `public_restatement_log`: ids, owners, which end is the group's, and who wrote
it (`writer_agent`, `db_role` and `application_name`, a free text the client
sets). It refuses nothing, and no route or tool reads it. It exists to measure which
writers make such links. Read it on the maintenance DSN:

```sql
SELECT l.relationship, l.private_end, l.operation, l.db_role, l.writer_agent,
       count(*) AS links,
       count(*) FILTER (WHERE s.visibility = 'public' AND t.visibility = 'group'
                           OR s.visibility = 'group' AND t.visibility = 'public')
           AS still_so
  FROM public_restatement_log l
  LEFT JOIN claims s ON s.id = l.source_claim
  LEFT JOIN claims t ON t.id = l.target_claim
 WHERE l.recorded_at > now() - interval '30 days'
 GROUP BY 1, 2, 3, 4, 5
 ORDER BY links DESC;
```

A `derived_from` whose `private_end` is `source` is a group's claim that cites a
public one as its origin. `recorded_at` is the start of the writing transaction,
so `GROUP BY recorded_at, writer_agent` shows how many rows one transaction
recorded; each took a subtransaction (migration 507's header). A record that
fails leaves a server-log WARNING, `public_restatement_log: one row was not
recorded`, and no row. Nothing prunes the table: a maintenance login may read
and add rows, and only the table's owner may delete them.

A `seal` plan that costs an author access to their own claims needs
`acknowledge_author_loss: true` in the apply request. It is recorded on the plan
with the dispatch.

### `seal` is for data whose confidentiality must survive the operator

`seal` is `restrict` **plus** client-side encryption: regulatory holds, NDA
corpora, cross-tenant SaaS. The server never holds the key, so it can neither
seal nor unseal; a key-holding admin drives the ceremony with
`epigraph-privatize`, and the server stores ciphertext and enforces who may
fetch the row that holds it.

**The whole point of `seal` is that nothing derived from the plaintext is left
behind.** That is a set, not a column, and the set is written out below so that
a future change to any of these tables can be checked against it.

#### The SEAL trusted computing base

| Column | On seal | Restored by unseal |
|---|---|---|
| `claims.content` | → `'[sealed:x<id-without-hyphens>]'`; ciphertext to `claim_encryption.encrypted_content` | yes, from client plaintext |
| `claims.content_hash` | → BLAKE3 over the **ciphertext** | yes, verified against the client plaintext |
| `claims.content_tsv` | follows `content` — `GENERATED ALWAYS`, no code | yes, the same way |
| `claims.embedding` | → `NULL` | via an enqueued `embedding_generation` job, which a registered handler drains — but only on an instance whose embedding provider owns this column; see the gaps below |
| `claims.embedding_3072` | → `NULL` | **not restored** — see the gap below |
| `claim_embeddings` (per-space vectors, migration 420) | rows **DELETED** | **no**; the next `embed_backfill --space` run fills a local space again |
| `claims.labels` | → `ARRAY[]::text[]`; ciphertext to `claim_encryption.encrypted_labels` | yes |
| `claims.properties` | → `'{}'::jsonb`; ciphertext to `claim_encryption.encrypted_properties` | yes |
| `claim_versions.content` | → sentinel; ciphertext to `claim_version_encryption` | yes |
| `evidence.raw_content` | → `'[sealed]'`; ciphertext to `evidence_encryption` | yes |
| `evidence.embedding` | → `NULL` | for a figure, via an enqueued `evidence_embedding_generation` job per row, under the same condition as `claims.embedding`; a submission embeds no other kind |
| `evidence.embedding_3072` | → `NULL` | **not restored** — see the gap below |
| `evidence_embeddings` (per-space vectors, migration 449) | rows **DELETED** | **no** |
| `evidence.properties` | → `'{}'`; ciphertext to `evidence_encryption.encrypted_properties` | yes |
| `provenance_log.patch_payload`, `.content_hash` of the rows about the claim and its sealed evidence that the claim's owner group holds | → a placeholder derived from the row's id; ciphertext inside `claim_encryption.encrypted_properties` | yes, and only with the server's signature over the values the seal took (`repos::seal_ledger`); who acted, when and the kind of act never change. Each change into or out of the placeholder is a `security_events` row, `provenance_log.sealed_form` (migration 519) |
| `triples`, `entity_mentions`, `experiment_entity_mentions`, `reasoning_traces`, `challenges`, `experiment_triples` | rows **DELETED** | **no** — re-extraction is a separate, explicit operation |
| `harvester_fragments.content_text`, `.context_window` (before migration 354 only) | blanked, including a fragment cited by claims outside the plan | **no, and not recoverable** — the fragment text *is* the source. Since 354 the table is dropped and the seal has no such step. |

Deleting the derived extractions rather than encrypting them is deliberate: they
are re-derivable from the plaintext, and encrypting each one would multiply the
key ceremony by a table shape apiece for no confidentiality gain. The preview's
`side_effects` block names every one of them before an admin clicks.

A commit that covers only part of that set is **refused, not partially
applied**. A partial seal is worse than none: it reports success while the
plaintext is one `pg_dump` away.

#### What `seal` costs

- **No semantic recall inside the group.** The vector is gone and the server
  cannot recompute it. This is a real product cost, taken deliberately.
- **The extractions are gone**, and (before migration 354, which dropped the
  table) `harvester_fragments` source text was gone for good. A fragment is one row and can be cited by several claims, so a
  fragment shared with a claim OUTSIDE the plan is blanked for that claim too.
  The alternative — skipping shared fragments — would leave the sealed claim's
  own source text readable, which is the direction a seal exists to prevent. The
  preview's `unrecoverable` line stated the over-reach before the admin clicked;
  since 354 the preview carries neither that line nor its shared-fragment count.
- **It is not server-reversible.** Only a key holder can unseal, and a `seal`
  plan cannot be reverted to `public` until every one of its items has been
  unsealed. A sealed claim can never be declassified: the database refuses it
  with `42501` and there is no override.
- **A plaintext supersession is refused.** `supersede_claim` (HTTP and MCP), the
  operator's `custodial-supersede`, `evolve_step` with `supersedes`, and
  `consolidate_claims` with `mode=merge` refuse a sealed claim with `SEAL01`
  (HTTP 409) and write nothing: a sealed claim is superseded only by an
  encrypted successor, and those paths store plaintext. Unseal the claim first.
  `evolve_step` with `revises` and `consolidate_claims` with `mode=abstract`
  retire nothing, but the claim they write is made from the sealed one and
  stored in plaintext: they refuse a sealed claim with `claim_sealed`.
- **A sealed claim is challenged by someone who can open it.** `challenge_claim`,
  `POST /api/v1/claims/:id/challenge` and a conflict resolved against a sealed
  claim ask for a live membership row of the caller's own in the group that
  holds the ciphertext, with a key share on it, or for the group's creator, who
  made the key. Anyone else is refused with `claim_sealed`; write authority
  through an operator or a role binding brings no key. The server cannot check
  that a share opens the claim.
- **A retraction on a sealed claim keeps no words of the caller's own.**
  `retract_bba`, `unretract_bba` and their HTTP routes take one reason there,
  `withheld`, and refuse any other with `claim_sealed`: the reason is kept on the
  BBA and in its audit record.
- **A sealed claim is not edited in place.** A write of its labels or
  properties is refused with `claim_sealed` (HTTP 409, `details.code`; MCP
  `INVALID_REQUEST`, `data.code`) and writes nothing, on every route and tool,
  the audited `claims:admin` path included. The claim row decides it under its
  own lock, so an edit that waited for a seal is refused by it. Unseal the claim
  first. A document ingest that resolves to a sealed claim adds no label to it
  and goes on. Its truth value, its trace link and its belief are not sealed:
  they stay readable and writable, because a sealed claim's truth value is meant
  to follow changes in its evidence.
- **Evidence on a sealed claim is given without text.** MCP
  `update_with_evidence` with `evidence_type`, `supports`, `strength` and a
  `submission_id` moves the claim's truth value and belief as on an open claim,
  for the same callers and under the same armed agent scopes (`evidence_write`
  and `edge_write`). It writes a BBA and no evidence row. The `submission_id` is
  a UUID the caller chooses; the same one from the same agent on the same claim
  is refused as already recorded, so a retry counts once, and only a hash of it
  is stored. With `evidence_data`,
  `source_url` or `labels` it is refused (`EVS01`) and writes nothing.
- **A belief input on a sealed claim carries no words of the caller's own.** MCP
  `submit_ds_evidence`, `POST /api/v1/frames/:id/evidence` and
  `POST /api/v1/claims/:id/assess` take, on a sealed claim, only an
  `evidence_type` the calibration lists (or an alias of one, or `supports`,
  `corroborates`, `refutes`, `supersedes`, `derived_support`, `derived_refute`,
  `derived_supersession`) and, where the call has one, a `locality_tag` of the
  fixed vocabulary (`cross`, `intra`, `intra_methodological_overlap`,
  `intra_self_cite`, `unknown`). Any other value is refused
  with `claim_sealed` and writes nothing. An open claim keeps any key.
- **The audit record of an earlier admin edit is not scrubbed.** An edit on the
  audited `claims:admin` path writes a `claims.admin_write` row to
  `security_events` with the claim's labels and properties before and after it. A
  later seal leaves that row as it is, readable to the admin who made the edit
  and to instance admins (where admin scopes are armed, only while elevated). The
  seal preview says so in `side_effects.stays_plaintext`.
- **The cross-source matcher's words go from its candidates and from its links.**
  A seal clears the verifier's rationale, and what its notes hold that is made
  from the text, from every `match_candidates` row of the claims it seals, and
  migration 542's trigger stores none while a claim of the pair is sealed. That
  the verifier declined or failed on the pair stays noted, and a promotion is
  refused for it as before. A sealed claim is not offered to the matcher or to a
  rerank run. An unseal does not bring the words back.
  The seal takes the same words off the links the matcher wrote about the claims it
  seals (those with `source: "cross_source_matcher"`): links with the claim at an
  end, and links written for one of its candidates that a supersession or a merge
  has moved to another claim, retracted ones too. Their ids, scores, verdict and
  `decided_by` stay. A link that loses words loses its signature and digest, which
  were made over them, and reads as unsigned. Migration 565 did the same for claims
  sealed before it; after a seal by an older binary, run it again. A link
  that somebody else wrote before the seal keeps its properties.
- **Belief inputs and edge properties are not sealed.** The numbers, evidence type
  and locality tag of a sealed claim's BBAs, the reason a BBA was retracted for,
  and the properties its edges had before the seal, but for the matcher's words
  (above), stay readable. The seal preview
  says so in `side_effects.stays_plaintext`.
- **A link a caller writes to a sealed claim keeps no words of its properties.**
  `link_epistemic`, `batch_link_epistemic`, `stage_candidate_edge`,
  `link_hierarchical`, `link_alternative`, `patch_edge` and the HTTP edge routes
  store the link, and of its properties the keys in `SEALED_LINK_PROPERTIES` that
  hold a number, a boolean or an id. When something was dropped the link carries
  `properties_withheld: "claim_sealed"` and the answer says so. A patch leaves
  what the link already had, except that a `null` for a key the link has is stored,
  so its writer can still blank old words. A link that races the seal is stored as
  one written before it.
- **Ciphertext length is padded, not hidden.** `pad_to` buckets the stored
  length so a one-byte and a two-hundred-byte plaintext are indistinguishable at
  `pad_to=256`; a nine-kilobyte one is still distinguishable from both.

#### Rotation does not re-seal, and re-sealing is a ceremony

As the previous section says, rotating a group key does not re-encrypt anything.
Every `claim_encryption` row stays bound to the epoch it was sealed under, and
`groups.reseal_required_at` is set on member removal to say so. Clearing it
requires a key holder to run `epigraph-privatize reseal`, which unseals under the
retired epochs' keys and re-seals under the active one. That command uses the seal
and unseal routes, which answer 501 on a server without a maintenance surface
(every `bin/server.rs`). The server marks and
measures; it cannot complete the ceremony, and a job that could only ever fail
is deliberately not built.

The re-seal works through a plan a page of 50 claims at a time. Between a page's
unseal and its seal those claims are in plaintext on the server, readable by the
group; no more than one page is ever in that state.

- **Nothing is opened that could not be sealed again.** Every unseal-manifest
  page carries `active_epoch` and `seal_refusal`, and the client stops on a
  refusal before it opens the page. It also decrypts the whole page before it
  posts anything, so a wrong or missing old key opens nothing.
- **Size counts.** A claim's seal is one request, so it has to fit in
  `EPIGRAPH_MAX_REQUEST_BYTES` (10 MiB by default), encrypted, padded and in
  base64. Both manifests name that limit (`max_request_bytes`). The client splits a
  page into as many requests as it needs and makes a claim's new ciphertext before
  it opens the claim; the server measures the claim again with the rows recorded
  about it since, keeps a sixteenth of the limit in hand, and refuses the unseal
  with `409`, `SLP04`. A claim that does not fit stays sealed under its older epoch
  and the run ends with an error that names it, after it has moved the others:
  raise the limit and run it again. A first `seal` passes such a claim over the
  same way and leaves it in plaintext, named.
- **A ciphertext is labelled with the epoch of the key that made it.** Every key is
  given with its epoch, and the client stops when the group's active epoch is another
  one: a rotation in the middle of a run ends it. The server refuses a seal-commit
  that states any epoch but the active one (`409`). Run the re-seal again with the
  newest key as the new one and the others as old ones.
- **A mistyped new key seals nothing.** The unseal manifest carries `key_check`, one
  ciphertext the group holds at the active epoch, and `seal` and `reseal` decrypt it
  before they seal. At the first seal of an epoch there is none, and the client
  wants `--first-use` with the key's fingerprint, which `epigraph-group` prints when
  it makes or unwraps a key. The client does not print the fingerprint of the key it
  was given, so the two are compared and not copied from one to the other.
- **An unseal restores only over the ciphertext it was made from.** Each manifest item
  has a `ciphertext_digest`; the commit echoes it with the item's epoch, and the
  server compares both, and that every version and evidence row is covered, under the
  claim's lock. A claim sealed again since is a `409` and keeps its newer text. This
  holds for a plain `unseal` too.
- **An opened page is not embedded.** The unseal half of a re-seal queues no
  embedding job, for a claim or its evidence, and a job an earlier unseal queued skips
  a claim that a re-seal has open. The drain's jobs check that after they read a text
  and before they send it (`PrivatizationRepository::seal_holds_text_conn`), and skip a
  claim that an applied seal plan may still seal for the first time as well. A claim
  left open that way has no vector until it is sealed and then unsealed for good, or a
  backfill reaches it. `embed_backfill`, `epigraph-cli reembed` and the MCP tool
  `backfill_embeddings` hold the same claims (`due_to_be_sealed_sql`). For evidence,
  `reembed` asks about the claim it belongs to, by the jobs' own rule
  (`seal_holds_text_sql`): an evidence row left open under a sealed claim is held as
  well, counted in the report, and not sent whatever is named. They read each text, or each batch,
  just before they send it, report the claims they held and when each hold ends, and
  send one only if the operator names it (`--send-held`, `send_held`).
- **A claim that changed hands is not opened.** The refusal covers a page with a
  claim the plan's target group no longer owns, or whose ciphertext is under
  another group's key, and names those claims. The unseal-commit says whether it is
  half of a re-seal (`reseal`, required); if it is, the server checks the same
  things again under the claim locks and refuses the whole request (`409`). A plain
  `unseal` sends `reseal: false` and may open a claim that changed owner: it is the
  way back.
- **A claim under another group's key refuses the request.** A seal-commit and an
  unseal-commit that name one are a `409` that lists such claims and writes nothing.
  `already_done` therefore counts, for an unseal, only claims with no ciphertext, and
  for a seal, only claims the target group had sealed, at any epoch. The plan's
  manifests keep serving such a claim and the client commits whole pages, so the plan
  cannot be finished while it is there. Preview and apply a new seal plan for the same
  group whose selection leaves the claim out, and run `seal` or `unseal` with that
  plan: it takes over the claims of the old one. If the preview still lists the claim,
  it was reached from another seed: a lower `closure.max_depth` drops one reached over
  an edge, but a claim of the same revision lineage is always included. The other way out
  is the group whose key holds the claim: a plain `unseal` with its own plan opens it, and
  this plan can then seal it if its preview is less than four hours old. After that,
  preview and apply a new seal plan with the claim in it.
- **A claim left open is reported.** The client exits non-zero and lists the claims,
  the unseal manifest names them in `left_open` until they are sealed, the plan is
  reverted or the claim changes owner, and the re-seal check does not clear
  `groups.reseal_required_at` meanwhile. Their audit action is `item.reseal_open`,
  where a plain unseal writes `item.unseal`. To keep one open on purpose, seal it and
  then unseal it.
- **A claim left open that changes owner is its new group's.** It stops counting for
  the old group, and the next unseal manifest that group reads (every `reseal` starts
  with one) queues the check that clears the flag. The new group is not flagged: to it
  the claim is an ordinary private one, which it seals with a plan of its own. If the
  claim comes back unsealed it counts for the old group again.
- **A run that stopped is finished by the next one.** It first seals what a re-seal
  of this plan opened and nothing sealed since
  (`seal-manifest?reseal_opened_only=true`), and passes over claims already bound to
  the active epoch. A claim an admin unsealed for good is not among them and stays
  open; `epigraph-privatize seal` is how to seal it again.
- **The plan's age does not matter for claims it sealed before.** A preview
  expires after four hours, and a rotation usually comes later than that. For a
  claim with an `item.seal` audit row under a plan of the same target group, both
  seal routes keep answering; an expired plan none of whose claims was sealed is
  still a `410`.
- **The keys** come from `--old-base-key-file`, once for each retired epoch the plan's
  claims are sealed under, and `--new-base-key-file`, each `EPOCH=PATH`, with
  `EPOCH=-` for one key from standard input, or from the variables of the `-hex`
  flags. Those flags still work on the command line and print a deprecation warning.
  A key file that its group or every local user may read is used, with a warning.

#### What a seal-commit is checked against

The client states the epoch it encrypted under and echoes the manifest's digest.
The server reads everything it compares inside the seal's own transaction, after
locking the claims, the epoch row and the version and evidence rows:

- the stated epoch must be the group's active one, and stays so until the
  ciphertext is stored (`409` otherwise);
- the digest covers every value the seal blanks (content, labels, properties,
  version text, evidence body and properties), so a value edited since the
  manifest was served is a `409` and is kept;
- an evidence row another session is adding is waited for and then counted.

The digest is returned to the caller and stored nowhere: a digest of plaintext
lets its holder test a guess. The audit rows record a digest of the row ids.

After the seal, migration 477 refuses (`EVS01`) a plaintext evidence row that a
statement would leave in the claim's own group: one inserted, re-pointed or
re-owned, un-hiding included. Unseal, add the evidence, and seal again, or give it
without text (`update_with_evidence`, above). Evidence
another group holds on the claim is not sealed, and is still admitted. A sealed
claim still changes group, and its encrypted evidence with it, except to a group that
holds a plaintext row on it: that move is refused (`EVS02`). Unseal the claim, move it,
and seal it again.

#### Known gaps in what unseal restores, stated rather than left to be found

A plain unseal enqueues one `embedding_generation` job per restored claim and one
`evidence_embedding_generation` job per restored figure. The evidence job embeds what a
packet submission embeds, by the same rule (`epigraph_db::evidence_embedding_text`): a
figure's caption, or a constant for a figure without one, and no other kind of evidence.
The claim job's rule holds for the figure's claim too: current, not telemetry, not
sealed or due to be, not in a workflow plan that opted out. The job stores the vector
only while the row's kind, caption, claim, owner and visibility are what it read. What
the two do not amount to:

- **Other kinds of evidence are not embedded.** A testimony, an observation or a
  document that had a vector from an operator's re-embedding run
  (`epigraph-cli reembed`) gets it back from the next such run, unless a seal
  holds its claim's text.

- **The handlers are registered CONDITIONALLY.**
  `crates/epigraph-api/src/jobs_drain.rs::build_job_runner` does register a
  handler for each job type, so the enqueued job is a restoration rather than
  a marker — but only in the `drain_jobs` timer binary (since D9 the server
  runs no job runner, so an instance without the drain timer drains nothing),
  and only where the configured embedding provider is the one that owns
  `claims.embedding`. Writing another provider's
  vectors into that column would put two incompatible vector spaces in one ANN
  column and degrade recall with no error, so an instance configured for any
  other provider — including the development fallback — registers nothing and
  its queue does not drain. `epigraph-cli reembed` remains the recovery path
  there, and it never selects a sealed row.

  This is also why the CLAUDE.md audit clause that hides an unseal-in-flight
  from `live_missing` is still bounded to 24 hours: without the bound an
  unsealed claim on such an instance would be hidden from the audit forever. A
  non-zero count of `embedding_generation` jobs older than the bound now means
  the instance's embedding provider is not the one that owns the column, that
  the provider has been unavailable for that long (`drain_jobs` exits 1 and
  reports `paused_provider_unavailable`), or that its `drain_jobs` timer is not
  running, which is a deployment signal rather than a
  missing-code one.
- **No backfill fills `evidence.embedding`.** A figure unsealed before this job
  existed, or whose job was cancelled, skipped or gave up, keeps a NULL vector until a
  job is queued for it. The `drain_jobs` run in which a job gives up exits 1 and lists
  it in `failures` with `terminal: true`; the row stays `failed`. A job that skipped
  its figure ends as `completed`. To list the figures that had a job, have no vector
  and may be sent now, on the maintenance login:

  ```sql
  SELECT e.id
    FROM evidence e
    JOIN claims c ON c.id = e.claim_id
   WHERE e.evidence_type = 'figure' AND e.embedding IS NULL
     AND COALESCE(e.properties->>'caption', 'none') ~ '\S'
     -- its jobs have ended
     AND e.id::text IN (
           SELECT j.payload #>> '{EvidenceEmbeddingGeneration,evidence_id}' FROM jobs j
            WHERE j.job_type = 'evidence_embedding_generation'
            GROUP BY 1
           HAVING bool_and(j.state IN ('completed', 'failed', 'cancelled')))
     -- the claim is one whose text is embedded
     AND COALESCE(c.is_current, true)
     AND NOT ('telemetry' = ANY(c.labels)) AND c.properties->>'event' IS NULL
     AND NOT EXISTS (
           SELECT 1 FROM claims m
             JOIN edges x ON x.target_id = m.id AND x.target_type = 'claim'
                         AND x.source_type = 'workflow' AND x.relationship = 'executes'
             JOIN workflows w ON w.id = x.source_id AND w.embed_opt_out
            WHERE m.id = c.id OR m.step_lineage_id = c.step_lineage_id)
     -- it is not sealed
     AND NOT EXISTS (SELECT 1 FROM claim_encryption s WHERE s.claim_id = c.id)
     AND NOT EXISTS (SELECT 1 FROM evidence_encryption s WHERE s.evidence_id = e.id)
     -- a re-seal does not have it open
     AND COALESCE((
           SELECT a.action <> 'item.reseal_open' OR p.state = 'reverted'
             FROM privatization_audit a
             JOIN privatization_plans p ON p.id = a.plan_id
            WHERE a.entity_id = c.id AND p.target_group_id = c.owner_group_id
              AND a.action IN ('item.seal', 'item.unseal', 'item.reseal_open')
            ORDER BY a.id DESC LIMIT 1), true)
     -- no applied seal plan may still seal it for the first time
     AND NOT EXISTS (
           SELECT 1 FROM privatization_plans p
             JOIN privatization_plan_items i
               ON i.plan_id = p.id AND i.kind = 'claim' AND i.entity_id = c.id
            WHERE p.mode = 'seal' AND p.state IN ('applied', 'applied_with_drift')
              AND p.created_at > now() - interval '4 hours'
              AND p.target_group_id = c.owner_group_id
              AND NOT EXISTS (
                    SELECT 1 FROM privatization_audit a
                      JOIN privatization_plans q ON q.id = a.plan_id
                     WHERE a.entity_id = c.id AND q.target_group_id = p.target_group_id
                       AND a.action IN ('item.seal', 'item.unseal', 'item.reseal_open')
                       AND a.created_at >= p.created_at))
   ORDER BY e.id;
  ```

  The conditions are the job's own (`privatization_seal.rs` runs this query and the job
  over the same figures). A figure left out because its claim is sealed or due to be is
  listed once that is over. A figure that never had a job is not listed.

  Then queue each again, without `--unique`, which would stop at the first:
  `enqueue_job --job '{"EvidenceEmbeddingGeneration":{"evidence_id":"<id>"}}'`.
- **They do not restore `embedding_3072` on either table.** That column is
  written by `epigraph-cli reembed`, which is a separate operation from the jobs.

These are functional gaps and none is a confidentiality one — the seal nulled
the vectors, which is the safe direction. An operator who wants full recall back
after an unseal also runs `epigraph-cli reembed`.

### A plan stranded in `applying` or `reverting`

The apply and revert jobs are one-attempt jobs. When the drain's reaper finds one
still `running` after `MAX_CRASH_REDELIVERIES` (3) crash re-deliveries, it fails
the job with `REAPED_REDELIVERIES_SPENT_MESSAGE`; a handler that fails on a
database fault (a deadlock or a lock timeout, say) also ends its job `failed`.
Neither writes the plan: it stays in `applying` or `reverting`, with whatever
prefix of its batches committed. A refusal is different, the handler's own or a guard
trigger's with a guard code (`EVS02`, for one): the handler sets the plan `failed`
itself.

**How it is detected.** At the end of every run `drain_jobs` lists each plan in
`applying` or `reverting` that no `pending` or `running` apply or revert job
names, under `stranded_privatization_plans` in its JSON report (plan id, state,
and the last job's id, state and error), logs it at ERROR, and exits **5**
while one exists (a job failure still exits 1). It does so on every run until
the plan is recovered, so the timer's failure alert keeps firing. The dispatch
writes the state flip and the job in one transaction, so a dispatch in
progress is never reported.

**How to recover.** The applied prefix stays applied until reverted, and the
order of the two steps is the one §6.5.5 gives for any stop. On the stock
deployment, whose server attaches no maintenance pool (see "Maintenance work
lives in timers and operator CLIs" above), the lifecycle routes answer 501,
so the recovery is the operator verb on the maintenance DSN
(`EPIGRAPH_OPERATOR_MAINTENANCE_DSN`; backlog bb682f72). It makes the routes'
writes through the routes' own write code; its authority check is its own,
and the two steps differ (below). Each step is a dry run without `--apply`:

1. `epigraph-operator privatization abort --plan <id> --actor <custodian>
   --assignment <their live role:platform-custodian assignment> --reason TEXT
   --apply`: sets the plan `failed`, writes a `plan.abort` audit row and a
   `platform.custodial_act` row (refused, CUS04, unless the assignment is the
   actor's live one). The next drain run no longer reports it. A plan already
   `failed` is reported and nothing is written. Abort needs only the live
   custodian assignment: it changes no tenancy, and it alone clears exit 5,
   so a plan whose target group has since lost its co-admins can still be
   stopped.
2. `epigraph-operator privatization revert --plan <id> --actor ... --assignment
   ... --reason TEXT`, which prints the plan's digest, then the same with
   `--apply --plan-digest b3:<hex>`: dispatches a revert job (the
   `privatization_dispatch` event, the flip to `reverting`, the audit row,
   the job and the custodial act, in one transaction). The next drain run
   executes it, re-validating the plan as for a route dispatch, and it
   un-applies exactly the items marked `applied`. A `seal` plan with a sealed
   item is refused until those items are unsealed. Revert applies the
   route's authority gate (`require_instance_admin_for_group`, conditions 2
   to 4): the actor must also be a live `admin` of the plan's target group,
   which must be at least 24 h old and have at least two other live admins.
   A custodian outside the group is refused, because a revert moves the
   group's claims back to their pre-plan tenancy.

A deployment that does attach a maintenance pool to the API can use the
routes instead: `POST /api/v1/admin/privatization/plans/:id/abort`, then
`POST …/revert`. Before deploying a `drain_jobs` with this check, list the
plans it will report (`SELECT id, state FROM privatization_plans WHERE state
IN ('applying', 'reverting')` on the maintenance login, then look for a live
job naming each one): every one of them makes every run exit 5 until it is
recovered.

## Known property: a bug report's reporter sees its triage labels

A bug report is owned by the instance's intake group, but `list_my_bug_reports`
shows its reporter, who need not be a member, every label triage writes while
the report is in that group, and that a report moved elsewhere still exists.
Both are accepted (operator ruling 9ce55230, backlog e690866c); triage must
never write an internal id or a note as a label on such a report. See
[`conventions/bug-report-intake.md`](conventions/bug-report-intake.md).

## Known property: model-host egress

Tenancy decides which **principals** read a row. It does not decide which **model hosts** see the
row's text, and no group can restrict that today. This section states, from the code, where group
content leaves the deployment (backlog 51280ea2).

**Claim text goes to the embedding provider.**

- The API server and the `drain_jobs` timer pick one provider at start
  (`crates/epigraph-api/src/embedding_restore.rs::embedding_service_from_env`): OpenAI when
  `OPENAI_API_KEY` is set, else Jina when `JINA_API_KEY` is set, else a development mock.
- Only OpenAI may write the stored vectors
  (`EmbeddingProviderKind::may_restore_claim_embeddings`, pinned by its test
  `only_openai_may_write_the_claim_embedding_column`). A process on any other provider stores no
  claim or evidence vectors. So on a deployment configured with OpenAI, every claim the API,
  the job drain or the MCP server embeds has its text sent to OpenAI, whatever its `visibility`
  and owner group. The operator CLIs that embed (`embed_backfill`, `reembed`) call OpenAI too
  when it is configured.
- The MCP server's embedder (`crates/epigraph-service/src/embed.rs`) is OpenAI only, with no mock
  fallback. It embeds the claims its write tools create, in every group.
- An unseal for good queues the restored figures too: the job drain sends each one's caption, never
  its image, under the claim's rule (`EvidenceRepository::evidence_for_embedding`). No other kind of
  evidence is sent, by the drain or by a packet submission.
- Once sealed, a claim's text is no longer sent: its `content` is a stub, and the embedding job
  refuses to hand a sealed claim's text to the provider
  (`ClaimRepository::claim_text_for_embedding`). Text embedded before the seal was sent then.

**Query text goes to the same provider.** Semantic search, RAG context and MCP `recall` embed the
caller's query text before they search. The API sends it to the provider picked above (OpenAI on
a configured deployment, Jina when only Jina is configured), and MCP `recall` sends it to OpenAI.
A query can be private content in its own right: a member searching a private group sends the
words it searched for to the provider, whatever the group's visibility.

**An agent's model is self-declared.** An agent's hosted model is recorded as
`agents.properties ->> 'llm_model'`. `AgentRepository::set_llm_properties` writes it from the
model name its caller supplies: the agent's own process when it creates its identity, and
`epigraph-operator link --agent-model` when an operator links an LLM agent
(`crates/epigraph-cli/src/operator/bind.rs`). The application role may rewrite it on the agent's
own row. No read path checks it: a row is served on membership and visibility alone, so
any agent that holds a membership reading a group receives that group's content, whatever model
drives it, and that content then reaches the agent's model host. Run-token minting is the one
check that names a model, and it matches the model the identity was ATTESTED under
(`agent_prompt_snapshots`, migration 161), never `llm_model`
(`crates/epigraph-api/src/oauth/run_token.rs`). It decides which identities a run token may be
minted for, not who reads a group.

**There is no per-group model-egress policy.** No group setting restricts the embedding provider
or the model hosts that read its content. Until a local embedder (backlog a5589fe9) and a per-group
policy (backlog 3980fd41) land, a group whose content must not reach a hosted model has to be kept
out of this deployment.
