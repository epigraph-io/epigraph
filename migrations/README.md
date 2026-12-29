# EpiGraph Database Migrations

PostgreSQL schema migrations for the EpiGraph epistemic knowledge graph system.

## Migrations are append-only

Once a migration has been applied (in any environment), its file is **frozen**:
the SHA-384 checksum is recorded in `_sqlx_migrations.checksum` and verified on
every API startup. Editing an applied migration file — even whitespace, comments,
or a typo fix — will cause the next deploy to fail with a checksum mismatch and
refuse to start.

Add a NEW migration (`NNN+1_fix_typo.sql`) instead of editing an existing one.

## Deployment status is not recorded here

This file says what each migration does and how to apply and undo it. It does
not say which databases have it: a database's own `_sqlx_migrations` ledger is
the record of that. To find a database's head:

```sql
SELECT max(version) FROM _sqlx_migrations WHERE success;
```

"Validated on a throwaway database when written" in an entry describes the
change that added the file, not any deployment since. End a new entry with that
sentence, not with a claim about a deployed database.

Where an entry names something to measure first (090's duplicate census, 084's
pre-flight blocks), measure it on the database you are about to upgrade if its
head is below that migration. `docs/deploy.md`, "Upgrade notes by migration",
has the order.

## Known schema drift: `uq_claims_content_hash_agent` (013)

`_sqlx_migrations` recording a version as applied does **not** prove the
objects it created still exist. On the long-lived `epigraph` database,
migration 013 is recorded `success = true` while its
`uq_claims_content_hash_agent UNIQUE (content_hash, agent_id)` constraint is
absent from `claims`.

Cause: integration-test fixtures in
`crates/epigraph-db/tests/claim_repo_helpers.rs` and
`crates/epigraph-mcp/tests/common/mod.rs` deliberately drop that constraint to
exercise the pre-107 code path. Run with `DATABASE_URL` pointing at a live
database, they dropped it there and left it dropped. Those fixtures now refuse
to run against non-disposable databases (see `db_is_disposable` /
`EPIGRAPH_TEST_DESTRUCTIVE_DB`), so the drift cannot recur — but the existing
drift, and the ~169k duplicate rows that accumulated while `claims` was
unconstrained, still need reconciling.

**Decided 2026-10-12 (backlog 00f1a517, drain U044, option C): the drift is
accepted, and CI now has it too.** Migration 150 drops the constraint
`IF EXISTS` (a no-op on the long-lived database), so no database carries it and
green CI no longer proves a dedup guarantee production lacks. The contract is
enforced in the application instead: `ClaimRepository::create_or_get_signed`
and POST /claims (`if_not_exists=false`) take a transaction-scoped advisory
lock on `(content_hash, agent_id)` (`ClaimRepository::lock_content_hash_agent`)
before their find, so concurrent first creates serialize rather than both
inserting. The other find-then-insert writers of the pair take the same lock
before their find: the legacy content-hash creates (`ClaimRepository::create`,
`create_conn`, `create_with_tx`) and `consolidate_act_conn`'s existing-merge
probe. So does every other Rust writer that INSERTs a claim (backlog 5ff7a0c9),
before its INSERT: the unconditional ones (`create_strict`, supersede,
`evolve_step`, `batch_create`), the deterministic-id ones
(`create_with_id_if_absent`, which the document and workflow ingests and
hypothesis creation use, and the ingest-executor's workflow `add_step`) and the
policy-challenge route. A find made under the lock therefore sees their rows,
also while they run. A public legacy create resolves to any agent's public row
of the text, so it takes the text's lock (the same lock with a nil id in the
agent's place) and a create by id does as it does; a writer of a row that may be
public takes the pair's and the text's. Those writers still have no find of the
pair themselves:
one that writes a pair which already has a row leaves a second row. From 527 the
bug-report intake's database function takes the pair's lock too, on the same
keys, and has no find either. Raw-SQL fixtures take none. A bulk writer with
more than 1,024 new pairs takes one lock on the agent with the most of them
instead of one per pair (`lock_content_hash_agent`, "Two levels"). A text's lock
has no such stand-in: a public ingest holds one per new claim. Every bulk writer
first takes its share of the lock table ("Bulk slots" there).

**Do not re-add the full constraint.** A bare `ADD CONSTRAINT` fails on the
duplicates (most are supersession history, which a full UNIQUE would force us
to delete), and per the append-only rule above a failed migration panics the
api binary on restart — turning silent drift into a deploy outage. The future
target is a partial unique index `(content_hash, agent_id) WHERE is_current`
(`CREATE UNIQUE INDEX CONCURRENTLY` in a `-- no-transaction` file), and only
after the live duplicate groups are reconciled with `mark_duplicate` (in bulk:
`epigraph-operator reconcile-hash-agent-duplicates`, dry run first; it holds
groups across owner groups or visibilities, which need a decision); the
repository's `DuplicateKey` catch arms stay for it. Audit first:

```bash
python3 scripts/audit_claims_content_hash_agent.py     # read-only
```

## Version range coordination with epigraph-internal

The private `epigraph-internal` repo also runs `sqlx::migrate!()` against the
same `_sqlx_migrations` table, so its versions and ours **did** share a number
space. As of 2026-09-02 that is no longer true in practice — see "The
epigraph-internal overlap" below — but the numbers it burned are still real and
still recorded here, because a database that ever ran internal carries them.

Current reservation:

- **001–034**: public
- **035–037**: `epigraph-internal` (`claim_supersession`, `challenges_and_events`,
  `analyses`) — applied to prod 2026-05-22. Public has since renumbered these
  same files in-tree to `036–038` (cross-source matching port).
- **038**: public `corroborates_factor_strength_from_score` (PR #173)
- **039–059**: public
- **060–090**: RESERVED — public multi-user tenancy series (epigraph-io/epigraph
  `feat/multi-user-tenancy`). `epigraph-internal` MUST NOT allocate in this range.

  | Version(s) | PR | What |
  |---|---|---|
  | **060** | PR-01 | group tenancy tables |
  | **061** | PR-02 | `agents.key_kind` |
  | **062** | PR-04 | tenancy columns, stage 1 — metadata-only, idempotent, transition DEFAULTs present |
  | **063–066** | PR-04 | tenancy indexes. `-- no-transaction`, **one `CREATE INDEX CONCURRENTLY` per file**. See the section below; this is not style. |
  | **067** | PR-04 | session / bypass functions (`epigraph_session_groups`, `epigraph_writable_groups`, `epigraph_principal_id`, `epigraph_bypass`, `epigraph_definer_bypass`) |
  | **068–084** | PR-05 … PR-22 | the remaining plan §3.1 migrations, shifted **+4** from the plan's printed numbering after 062 (plan 064 → 068, …, plan 080 → 084) |
  | **085** | PR-10 | `webhook_subscriptions` — **claimed 2026-09-03**, was headroom |
  | **086** | PR-24 | `epigraph_claim_tenancy_by_ids` `SECURITY DEFINER` read helper — **claimed 2026-09-06**, was headroom |
  | **087** | PR-18 (delivered as 18b) | SELECT + INSERT policies on `privatization_plans` and `privatization_plan_items` — **claimed 2026-09-08**, was headroom |
  | **088** | PR-18 (delivered as 18c) | UPDATE policies on `privatization_plans` and `privatization_plan_items` — **claimed 2026-09-08**, was headroom |
  | **089** | cleanup batch `tenancy/fix-harvester-fragment-stamp` (no plan section — all 22 are delivered) | `harvester_claim_provenance_fragment_inherit_tenancy` + `epigraph_inherit_fragment_tenancy_stmt`: an AFTER INSERT statement trigger that stamps a `harvester_fragments` row with its claim's tenancy when the provenance row linking them appears. Closes the one write moment migration 070 could not cover — `harvester_fragments` has no `claim_id`, so arm (c) cannot key on it, and arm (d) fires only when a claim's tenancy changes. Adds no table, so 070's `GRANT … ON ALL TABLES` note needs no re-issue. File: `089_harvester_fragment_provenance_stamp.sql`. **No undo runbook ships**, unlike 070/074/079/084: reversing this file is one `DROP TRIGGER IF EXISTS` plus one `DROP FUNCTION IF EXISTS` (both named in the file's own closing section), and the rows it stamped are deliberately NOT un-stamped — `docs/runbooks/070-undo.sql` takes the same stance, so an operator rolling back is left with a fail-closed residual rather than a hazard. Recorded here so the absence is a decision rather than an omission. **Claimed 2026-09-12**, was headroom. **Validated on a throwaway database when written.** |
  | **090** | FORCE-precondition batch `tenancy/fix-force-preconditions` (no plan section — all 22 are delivered) | `edges_symmetric_relationship_uniq`: a partial UNIQUE index over `(LEAST(source_id,target_id), GREATEST(source_id,target_id), relationship)` for the two symmetric claim-claim relationships `EdgeRepository::create_symmetric_if_absent` writes (`CORROBORATES`, `contradicts`), keyed on the same `(pair + properties->>'source' = 'cross_source_matcher')` identity `MatchCandidateRepo::retire` already uses and restricted to in-force claim-claim rows, so an operator-authored edge over the same pair is unaffected — a broader predicate was written first and rejected when two existing tests caught it changing what `POST /edges` may write. `alternative_of` is deliberately excluded — migration 042's `edges_alternative_of_symmetric_uniq`, narrowed by 091, already covers it. Backs a read guard that is not atomic and that cannot see an edge whose ownership no longer follows its endpoints' (072 arm (d)'s no-widening rule); `D-PR17-read-guards-widen-under-rls`. File: `090_edges_symmetric_relationship_uniq.sql`. **No undo runbook ships**: reversing this file is one `DROP INDEX IF EXISTS edges_symmetric_relationship_uniq`, named in the file itself, and it creates no rows to un-create. **The file carries a DEPLOY PRECONDITION** — `CREATE UNIQUE INDEX` fails on pre-existing in-force duplicates, and the census query is in its header; measured zero on the throwaway, unknown on production, which is at migration 59. **Claimed 2026-09-15**, was headroom — this exhausts the reserved 060–090 range. **Validated on a throwaway database when written.** |

  **060–090 is now fully allocated.** There is no headroom left inside this
  range. It is NOT the end of the tenancy series: the operator authorized a
  SECOND contiguous tenancy block, `092–099`, on 2026-09-15 — see its own entry
  below. Until that decision it was true, and is recorded here as history, that
  "a tenancy migration that needs a number after this one is a version-space
  decision for the operator, not a choice a PR may make". The decision was made;
  the rule that produced it stands for `100` and beyond.

  **The post-shift numbers, pinned.** THIS TABLE IS AUTHORITATIVE; plan §3.1's
  own columns are not, and neither is `docs/tenancy/FINAL-PLAN.md`. Derive
  nothing — a downstream comment that names a migration must name the number in
  this column. **PR-05 takes 068 and 069, not the plan's 065/066.**

  | Actual | PR | What |
  |---|---|---|
  | **068** | PR-05 | communities → groups; `encryption_key_id` de-overload |
  | **069** | PR-05 | `entity_types.tenancy_tier` + `tenancy_exempt` registry |
  | **070** | PR-12 | write-side stamping triggers (statement-level, transition form) — drafted PR-12; **validated on a throwaway database when written** |
  | **071** | PR-12 | `ownership` compat shim — drafted PR-12; **validated on a throwaway database when written** |
  | **072** | PR-13 | `edges.co_owner_group_id` — column + FK + shape CHECK (both `NOT VALID`) and the `CREATE OR REPLACE` of 070's `epigraph_edges_tenancy` / `epigraph_propagate_tenancy`. **Drafted PR-13; validated on a throwaway database when written.** File: `072_edge_co_ownership.sql` |
  | **073** | PR-13 | edge co-owner index (`-- no-transaction`, one `CREATE INDEX CONCURRENTLY`). File: `073_idx_edges_co_owner.sql`. NOT the `edges_tenancy` RLS policy — the plan's PR-13 *Files* line says "pre-staged for 073" and means **077**; the clause itself is written out in 072's header. **Drafted PR-13; validated on a throwaway database when written.** |
  | **074** | PR-16 | tenancy REQUIRED: `DROP DEFAULT`, require-tenancy trigger, no-widening trigger |
  | **075** | PR-16 | validate tenancy constraints — `claims` only |
  | **076** | PR-16 | validate tenancy constraints — remaining tier-A tables |
  | **077** | PR-17 | RLS policies (`ENABLE` only) + `epigraph_app` GRANTs + `security_invoker=true` on the two view exemptions. File: `077_rls_policies.sql`. **Validated on a throwaway database when written.** |
  | **078** | PR-17 | RLS canary table (`rls_canary`, FORCEd at creation and deliberately absent from 079's array). File: `078_rls_canary.sql`. **Validated on a throwaway database when written.** |
  | **079** | PR-17 | `FORCE ROW LEVEL SECURITY` over 062's `tier_a` ∪ the ten control tables. File: `079_rls_force.sql`; undo at `docs/runbooks/079-undo.sql`. **The plan's 079 array also names `privatization_plans`, `privatization_plan_items`, `privatization_audit` and `instance_admins`; they did not exist when 079 was written — they are PR-18a's 080–083 — and 079 RAISEs rather than silently skipping a missing table.** 079's header instructs PR-18 to add them to its own array; **that instruction cannot be followed and was not** — 079 is applied and frozen by the rule below, so 080/082/083 FORCE their own tables at creation instead, which is the instrument 078 established for `rls_canary`. **The undo script therefore loops a LONGER array than 079 does** (thirty-nine, not thirty-five), because the boot assertion counts the catalog and a partial un-FORCE is the state it refuses on. **Validated on a throwaway database when written.** |
  | **080** | PR-18a | `privatization_plans`, `privatization_plan_items`, `epigraph_content_lineage_hull`, `epigraph_privatization_closure`. Both tables ENABLE + FORCE with **no policy** — full default deny, registered pair-by-pair in `rls_enforcement.rs::DELIBERATELY_UNCOVERED`, because 18a ships no reader and no writer of either. File: `080_privatization_plans.sql`. **Validated on a throwaway database when written.** |
  | **081** | PR-18a | privatization guards: the plan guard (target-group maturity + admin plurality), the approver guard, and `claim_encryption_no_public_sealed`. No table, so nothing to FORCE. File: `081_privatization_guards.sql`. **Validated on a throwaway database when written.** |
  | **082** | PR-18a | `privatization_audit` (append-only) + the `security_events` hardening PR-17 deferred here: the shared `epigraph_audit_immutable` trigger on both tables and `REVOKE UPDATE, DELETE … FROM epigraph_app`. File: `082_privatization_audit.sql`. **Validated on a throwaway database when written.** |
  | **083** | PR-18a | `instance_admins` + `epigraph_is_instance_admin(uuid)`, plus the two policies 082 could not create before the function existed (`privatization_audit_read`, and `security_events_read`'s restored instance-admin disjunct). Seeds nothing. **Correction to the plan:** it prescribes no INSERT/UPDATE policy on `instance_admins`, which under `FORCE` denies the operator grant to every role; 083 ships a bypass-only INSERT and UPDATE pair instead, and stops short of `FOR ALL` so DELETE stays denied. File: `083_instance_admins.sql`. **Validated on a throwaway database when written.** |
  | **084** | PR-22 | retire `ownership`. `DROP TABLE public.ownership` plus, EXPLICITLY and in their own statements, the `ownership_key_id_quarantine` VIEW (068) and `public.epigraph_ownership_transcribe()` (071) — `DROP TABLE` removes the two triggers but not the SECURITY DEFINER body behind one of them, and a CASCADE would take the view pre-flight (1) inspects. Gated on **two `DO $$` blocks that RAISE EXCEPTION**: an empty quarantine, and zero non-public rows without a `tenancy_transcription_log` entry. Both are sliced out by their `-- >>> PRE-FLIGHT n` sentinels and executed against a manufactured failing state by `crates/epigraph-db/tests/retire_ownership_preflight.rs` — a `#[sqlx::test]` body cannot seed the table, because the migrator has already dropped it. **ONE-WAY DOOR**; undo at `docs/runbooks/084-undo.sql`, which recreates the empty shape and states which columns are recoverable from the surviving ledger and which are not. **Validated on a throwaway database when written.** |
  | **085** | PR-10 | `webhook_subscriptions` (durable webhook registrations, `agent_id` FK) |
  | **087** | PR-18 (18b) | SELECT + INSERT policies on `privatization_plans` and `privatization_plan_items`. **The plan specifies no policy for either table** — fourteen `CREATE POLICY` blocks in `docs/tenancy/FINAL-PLAN.md`, none naming them — so this file designs them from 082/083's two templates and says so in its own header. Read is instance-admin **AND** group-admin-of-target (§6.5.2 point 2); write is bypass-only, matching 083's `instance_admins` shape, because 080 already REVOKEs DML from `epigraph_app`. **Side effect on a table it does not touch:** 083's `privatization_audit_read` entity arm resolves its sub-select over `privatization_plans` and therefore activates. UPDATE and DELETE stay uncovered and stay registered in `rls_enforcement.rs::DELIBERATELY_UNCOVERED`. File: `087_privatization_plan_policies.sql`. **Validated on a throwaway database when written.** |
  | **088** | PR-18 (18c) | UPDATE policies on `privatization_plans` and `privatization_plan_items`, bypass-only on both `USING` and `WITH CHECK`. **The plan assigns this slice migrations "076/077/078/079", which are PR-16's and PR-17's under the +4 shift and are applied and frozen** — so the number comes from this table's headroom instead. Every state transition in the apply/approve/abort/revert surface is an UPDATE of one of these two tables, and under `FORCE` an uncovered command is denied to every role including a bypass connection, so the whole surface is blocked without this file. DELETE stays uncovered on both tables and stays registered in `rls_enforcement.rs::DELIBERATELY_UNCOVERED`; the two UPDATE rows are deleted from that register in the same commit, because it is exact in both directions. File: `088_privatization_plan_state_policies.sql`. **Validated on a throwaway database when written.** |

  **PR-10 takes 085, NOT the 081 `docs/tenancy/FINAL-PLAN.md` names.** The
  plan's PR-10 note says its migration "takes the next unused number in the
  reserved 060–085 range (081 if nothing else has claimed it)". 081 *is*
  claimed — PR-18's privatization guards, two rows up. The plan was written
  against the pre-shift numbering, before PR-04's index migration became four
  files; that is the same staleness this table's "Derive nothing" rule exists
  to absorb. PR-10 landed ahead of PR-12…PR-22 in wall-clock order, which is
  exactly the case the headroom row was reserved for.

  **Non-table objects the reserved range introduces.** A number in the table
  above names a migration, not everything it creates. These are the objects
  inside 060–090 that a later `DROP` has to know about by name, because they are
  not tables and so do not appear in the Tombstones section below:

  | Object | `relkind` | Created by | Dropped by |
  |---|---|---|---|
  | `public.ownership_key_id_quarantine` | VIEW (`v`) | 068 | **084 — DONE.** Dropped explicitly, in its own statement, AFTER the pre-flight that reads it (`SELECT count(*) FROM ownership_key_id_quarantine`); a non-empty result is an operator action item, and `DROP TABLE ownership CASCADE` would have destroyed the object the check inspects. `retire_ownership_preflight.rs::the_migration_declares_both_pre_flights` asserts that 084 contains no `CASCADE` and drops the view by name. |
  | `public.tenancy_exempt` | TABLE (`r`) | 069 | **never** — it is the §2.4 exemption registry and outlives the series. Listed here so it is not mistaken for scaffolding. |

  A VIEW was deliberate for the quarantine (ops F20): a `CREATE TABLE AS`
  snapshot taken at 068 time cannot see a row that becomes unparseable
  afterwards, so 084's pre-flight would have passed over exactly the value it
  existed to catch. It was created `WITH (security_invoker = true)` — a view
  without that option executes as its OWNER and bypasses the invoker's policies
  once migration 079 FORCEs RLS, which is the open finding migration 069 files
  against `alternative_set` and `alt_set_decisions`. **THE RULE STANDS: any VIEW
  added in this range must set it.** Its example does not. PR-22 dropped the
  view and with it
  `crates/epigraph-db/tests/tenancy_coverage.rs::ownership_key_id_quarantine_is_a_view`,
  which pinned both properties — a deliberate un-pinning, recorded here because
  README named that test as the pin. The rule is still ratcheted, on the two
  view exemptions in `tenancy_exempt`, by that file's
  `the_two_view_exemptions_are_security_invoker`.

  **The app-role grant rule, from 077 onward.** Migration 077 grants
  `epigraph_app` SELECT/INSERT/UPDATE/DELETE `ON ALL TABLES IN SCHEMA public`.
  That binds only the tables that exist at version 077, so on a FRESH migrate
  (CI, a new cluster, a restore) every table created by a LATER migration is
  missed — while on the already-deployed database the same statement catches
  them, because there the later tables already exist. That divergence was real:
  `webhook_subscriptions` (085) was measured as the one relation in `public` for
  which `has_table_privilege('epigraph_app', …, 'SELECT')` was false at head.
  077 therefore ALSO issues `ALTER DEFAULT PRIVILEGES FOR ROLE epigraph … GRANT
  … TO epigraph_app`, which covers tables created afterwards **by the migration
  runner**. A table created by any other role is not covered and needs its own
  explicit grant, the way 078 grants `rls_canary`. Pinned by
  `rls_enforcement.rs::the_app_role_can_reach_every_public_table_without_the_test_fixture`,
  which deliberately does NOT call `viewer_fixture::grant_app_privileges` — that
  fixture re-issues the schema-wide grant at test time and would mask exactly
  this gap.

  Two comments in migrations already applied to a database still carry
  pre-shift numbers and **cannot be corrected**: editing an applied file changes
  its checksum and `sqlx migrate run` then refuses to start. They are
  `060_group_tenancy_tables.sql:110` ("070's seed arm" — now **074**) and
  nothing else. Read them against this table.

  **Why 060–085 became 060–090.** PR-04's index migration could not be one file
  (see below), so it became four, consuming three extra numbers and pushing the
  chain's end from 081 to 084. Against the old reservation that left exactly one
  free number for PR-10's webhook-persistence migration and no slack at all. The
  version space is shared with `epigraph-internal` against the same
  `_sqlx_migrations` table, and `run_migrations` sets `set_ignore_missing(true)`
  (`crates/epigraph-api/src/migrate.rs::embedded_migrator`), so a collision is **not** caught by the
  missing-version check — it panics the api binary on restart.

  **Why the +1 shift:** the plan assigns no migration to PR-02, yet PR-02's
  `AgentRepository::ensure_for_client` writes `agents.key_kind = 'derived'` for
  the blake3 placeholder key it materialises for every keyless OAuth principal,
  and `routes/submit.rs` must filter `key_kind = 'ed25519'` on the signature
  path. `key_kind` was scheduled inside PR-04's tenancy-columns migration, which
  would have retroactively stamped every PR-02 placeholder agent as a real
  Ed25519 verifier. PR-02 therefore claims 061 and everything after it moves up
  one. **Do not "correct" this back to the plan's numbering** — 061 is applied.
  PR-04's tenancy-columns file keeps its own guarded `ADD COLUMN IF NOT EXISTS
  key_kind` statements; against a database that has 061 they no-op.
- **091**: public `alternative_of_uniq_ignores_retracted` (PR #411) — the first
  allocation outside the reserved range. It was written as `060` and merged to
  `main` before this table existed there; see "Why 091 and not 060" below.
- **092–099**: RESERVED — public multi-user tenancy series, CONTINUED.
  `epigraph-internal` MUST NOT allocate in this range. `091` is NOT in it (see
  the entry above and "Why 091 and not 060"), which is why the block starts at
  `092` and is not contiguous with `060–090`.

  Authorized by the operator on **2026-09-15**, when `060–090` was exhausted and
  `D-PR17-creator-arm-outlives-membership` still needed a migration. Recorded
  here on the same terms as `060–090`, in the same commit as the first file that
  claims from it. The working record is `~/tenancy-pending-decisions.md`, outside
  this repository.

  | Version(s) | PR | What |
  |---|---|---|
  | **092** | obligation batch `tenancy/fix-force-tail-and-registers` (no plan section — all 22 are delivered) | `epigraph_group_roster_admits_principal` + a narrowed `epigraph_is_group_creator` + an `ALTER POLICY` on `groups_tenancy`: bounds migration 077's group-creation bootstrap arm to the group's roster, so it ends where the creator's own membership ends instead of never. Closes `D-PR17-creator-arm-outlives-membership` (COMPLETION-PLAN §2.2.5). The arm is carried by THREE policies in TWO spellings — an inline column comparison on `groups`, the shared `epigraph_is_group_creator()` helper on `group_memberships` and `group_key_epochs` — and both are narrowed, because a single-site fix is incomplete by construction. `ALTER POLICY`, not DROP + CREATE, so `pg_policy.polcmd` keeps `*` and no command coverage can be lost; pinned by `locked_decisions.rs::d4_the_group_creation_bootstrap_arm_is_bounded_by_the_roster`. The new definer body's OWNER is a correctness control rather than hygiene — see the file's section 5 — and is pinned in CI by `schema_contract.rs::migration_092_roster_definer_is_revoked_from_public` and at deploy by `tenancy_backfill.rs::DEFERRED_DEFINER_FUNCTIONS` (plan §9.2 step 11c). File: `092_group_creator_arm_roster_bound.sql`. **No undo runbook ships**, on the same ground as 089 and 090: reversing it is one `CREATE OR REPLACE FUNCTION public.epigraph_is_group_creator(uuid)` back to 077's body, one `ALTER POLICY groups_tenancy ON public.groups USING (…)` back to 077's text and one `DROP FUNCTION IF EXISTS public.epigraph_group_roster_admits_principal(uuid)` — the roster predicate is NEW in 092 and has no 077 body to be replaced back to, so it is dropped rather than replaced — all three named in the file's own closing section, and it creates no rows to un-create. **No deploy precondition**: it adds no constraint and no index, so there is no pre-existing state it can fail on. **Claimed 2026-09-16.** **Validated on a throwaway database when written.** |
  | **093–099** | — | headroom |

- **100**: public `claims_belief_frame_id` (backlog 696d3a1c) — records WHICH frame
  the cached `claims.{belief, plausibility, mass_on_empty, pignistic_prob,
  mass_on_missing, open_world_mass}` scalars summarize. Nullable, additive, no
  backfill: NULL honestly means "written before this column existed".

  **Why 100 and not 093.** It was authored as `093` against `main`, whose README
  read "092+: public next" — the second reserved block `092–099` is recorded only
  on the tenancy line, so the public branch had no way to see it and CI could not
  catch it. The merge brought both files together cleanly and the contradiction
  surfaced only on reading. Renumbered here rather than on main because it had
  never been applied to a deployed database when it was renumbered.

- **101**: public `seed_method_entity_type` (backlog 895a74e5) — seeds the
  `method` row in the `entity_types` registry, without which every edge whose
  `source_type`/`target_type` is `'method'` is refused by the FK migration 055
  installed.

  **Why 101 and not 094.** It was authored as `094` against a `main` whose
  README read "095+: public next", so neither the author nor CI could see that
  `092–099` had been reserved as the SECOND tenancy block on 2026-09-15 — the
  same blind spot that put `claims_belief_frame_id` at `093`, recorded one entry
  up. The renumber also dissolves a second collision the original entry had to
  document and live with: `epigraph-internal` carries a DIFFERENT
  `094_stop_truth_value_overwrite.sql`, and the two repos share a
  `_sqlx_migrations` table, so version 94 was a checksum collision waiting for
  the first database that saw both. At `101` there is nothing to check for
  before deploying. Renumbered here rather than on `main` for the same reason
  `100` was: it had never been applied to a deployed database at that point.

- **102–104**: UNALLOCATED. Held on this line for the open branch
  `feat/operator-scoped-ownership` while it carried `102`–`104`; that branch
  renumbered them to `107`–`109` when `105`/`106` shipped (see "Why 107–109"
  below). Nothing may be allocated here: a throwaway that ran the branch's
  old files still carries these versions with different checksums.
- **105**: public `personal_group_no_revival` (batch F; backlog F2 `af7c58d9`,
  the root of F1 `da432f25`, #493 and #498's `system_agent_write_authority`
  finding). `CREATE OR REPLACE` of migration 077's
  `epigraph_ensure_personal_group(uuid) RETURNS uuid`, same signature: a LIVE
  personal membership is returned with its role kept and nothing written; only
  REVOKED rows (any epoch) RAISE SQLSTATE `RVK01`, which
  `epigraph-db/src/errors.rs` maps to `DbError::MembershipRevoked`; no row of
  any state provisions exactly as before. Before any of that, the group under
  the canonical did_key must be the agent's own (`kind = 'personal'` and
  `created_by_agent_id` = the agent), or it RAISEs SQLSTATE `RVK02`
  (`DbError::PersonalGroupNotOwned`): a group another agent created under that
  key is a squat, not a personal group. 077's body ended in `ON CONFLICT …
  DO UPDATE SET revoked_at = NULL, role = 'admin'`, so every call revived a
  revocation and promoted a demotion. Re-states 077's owner / `REVOKE … FROM
  PUBLIC` / `GRANT EXECUTE … TO epigraph_app` block (idempotent). Pinned by
  `epigraph-db/tests/personal_group_no_revival.rs` as `epigraph_app`. **No undo
  runbook ships**: reversing it is re-running 077's function body, which
  restores the defect; it creates and changes no rows. **No deploy
  precondition.** **Claimed 2026-09-24.** **Validated on a throwaway database
  when written.**
- **106**: public `community_membership_integrity` (batch F follow-on; F4a
  `afb1cfaf`, F4b `7cdea6f1`). Two `SECURITY DEFINER` functions,
  `epigraph_community_add_member(uuid, uuid, uuid)` and
  `epigraph_community_remove_member(uuid, uuid, uuid)`, each of which takes the
  community group's roster lock, then its `groups` row lock (which serialises
  first joiners over an empty roster), decides under both, and writes — one
  statement for `CommunityRepository`. Rules: add needs a LIVE member, except a
  group that has NEVER had a membership row of any state (a group emptied by
  removals does not re-open); a revoked row is restored at the requested
  `reader` role, never its old one. Only a LIVE admin may restore a revoked
  row (`'denied_readmit'` otherwise), so a live reader cannot undo an
  eviction. Remove needs the perspective's owner
  (leaving) or a LIVE admin (evicting), and never removes the last live admin
  (`'last_admin'`, nothing written). The actor is `epigraph_principal_id()`
  unless `epigraph_bypass()`; a mismatched `p_actor` is DENIED. The
  `community_members` DELETE runs in the caller's statement, because
  `epigraph_maintenance` holds no DELETE (070). Owner `epigraph_maintenance`,
  `REVOKE … FROM PUBLIC`, `GRANT EXECUTE … TO epigraph_app`. Also `REVOKE
  DELETE ON group_memberships FROM epigraph_app`: the membership table is an
  append-and-revoke ledger, 105's and 106's rules both rest on rows never
  disappearing, and the FOR ALL policy let a stamped agent delete its own and
  its groups' rows (measured: a revoked agent re-provisioned as live admin, a
  reader deleted its admin's row, an emptied group re-bootstrapped). Pinned by
  `epigraph-db/tests/community_membership_integrity.rs` as `epigraph_app`.
  **No undo runbook ships**: reversing it is two `DROP FUNCTION IF EXISTS`
  (named in the file), `GRANT DELETE ON group_memberships TO epigraph_app`
  (which restores the hole), and the pre-batch-F `community.rs`; it creates no
  rows. **No deploy precondition in this repository**; deploy note: a consumer
  OUTSIDE this repository that deletes `group_memberships` rows as
  `epigraph_app` will get 42501 after this file (none exists in-tree; not
  verified for out-of-repo consumers). **Claimed 2026-09-24.** **Validated on
  a throwaway database when written.**
- **Why 107–109 and not 102–104.** The operator-ownership branch was authored
  as `102`–`104` while `main` held those numbers for it. `main` then shipped
  `105` and `106` (batch F) and production applied them. sqlx applies every
  pending version in order, so on production a `102`–`104` would have run
  AFTER `105`/`106`, while a fresh install runs them BEFORE: two orders over
  the same `group_memberships` and personal-group definers, and no guarantee
  of one final state. Renumbered to `107`–`109`, which run after `106` on
  every database. `102`–`104` were only ever applied to throwaway databases,
  and are left unallocated (a gap sqlx accepts) rather than reused, so no
  throwaway that ran the old files can meet a different file under the same
  version. Checked before renaming: no `origin/*` ref and no open PR carries
  a `107`–`110`.

- **107**: public `operator_link` — operator-scoped ownership. One
  definer-only table and two `SECURITY DEFINER` functions.
  `operator_links(agent_id PK, operator_id, operator_group_id, retired)` is the link
  RECORD: ENABLE + FORCE row security, an INSERT policy admitting only
  `epigraph_definer_bypass()`, no UPDATE/DELETE policy, and INSERT/UPDATE/DELETE
  revoked from `epigraph_app`, so an app session cannot forge a link from an
  edge plus a membership (the review's finding). `epigraph_link_operator(agent,
  operator)` writes that row plus a `writer` membership for the agent in the
  operator's personal group and the `agent --OPERATED_BY--> operator` graph
  edge (EXECUTE: `epigraph_maintenance` only — revoked from `PUBLIC` and from
  `epigraph_app`). Two reads (EXECUTE: `epigraph_app`), so neither path
  depends on a stamped session, answer two different questions:
  `epigraph_operator_of_author(agent)` ("whose are this author's claims?" —
  the record alone, retired included) for the TARGET side of
  `require_owner_or_admin`, and `epigraph_operator_actor(agent)` ("may this
  agent act for an operator?" — not retired, live writer/admin membership,
  the operator's own personal group) for the CALLER side and for
  `default_decl_for_author`. `epigraph_link_retired_agent(agent, operator)` (EXECUTE:
  `epigraph_maintenance` only) writes a RETIRED row plus the edge and NO
  membership, so a retired identity whose key may be exposed gains zero write
  authority while the operator owns its claims; `epigraph_link_operator` never
  promotes a retired row. The link is recorded once: the membership is inserted only
  by the call that recorded the `operator_links` row (plus a no-history check
  and `ON CONFLICT DO NOTHING`), so a revoked link is never revived, not even
  after its revoked row is erased. The OPERATOR's personal group (and its first
  admin row) is resolved through 105's `epigraph_ensure_personal_group`, the one
  personal-group definer, so both link functions refuse with its `RVK01` (the
  operator's own row is only revoked) and `RVK02` (a squatted key) and write
  nothing; `personal_group_mint_ratchet.rs::GUARDED_DEFINERS` pins that call and
  that neither body revives. **Deploy precondition:** because that refusal also
  fires on every stdio self-link, the operator must hold a LIVE row in its own
  personal group (read-only check: `SELECT count(*) FROM group_memberships m JOIN
  groups g ON g.id = m.group_id WHERE g.did_key = 'did:epigraph:personal:' ||
  $operator AND m.agent_id = $operator AND m.revoked_at IS NULL` must be 1, or
  the operator must have no group yet). Both link
  functions refuse a SHARED HTTP SIGNER (an agent or operator whose outbound
  `OPERATED_BY` auth-lineage edges name more than one principal), and a third
  refusal-only read, `epigraph_operates_agents(agent)` (EXECUTE: `epigraph_app`),
  lets the HTTP listeners refuse to serve as a signer that is anyone's
  operator (107 section 9). The table
  is registered with the FORCE ratchets (`FORCE_PROTECTED_SET`,
  `rls_enforcement.rs::PROTECTED`, `locked_decisions.rs::OPERATOR_TABLES`,
  `docs/runbooks/079-undo.sql`). Pinned by
  `schema_contract.rs::migration_107_operator_definers_are_owned_and_granted` and
  `tenancy_backfill.rs::DEFERRED_DEFINER_FUNCTIONS`; behaviour in
  `epigraph-db/tests/operator_link.rs`. **Deploy order:** a binary carrying
  `default_decl_for_author`'s operator lookup fails closed on every claim write
  against a database without 107, so apply 107 first. `epigraph-migrate` runs
  only as the API's `ExecStartPre`, and the HTTP MCP listeners check the
  signer's operator records (107's reads) fail-closed on EVERY tool call, read
  tools included, and at startup: restart the API (or run `epigraph-migrate`)
  so 107–109 are applied BEFORE restarting `epigraph-mcp`, or every HTTP MCP
  call is refused until they are. Allocated here, not in
  `093–099`, because this is not one of the obligation batches that block is
  reserved for. Like `100` and `101` it sits inside internal's `060–112`; see
  "Version range coordination" above. **No undo runbook ships**: undo is the
  `DROP FUNCTION` / `DROP TABLE` statements named in the file, together with a
  binary that no longer calls them. **Validated on a throwaway database when
  written.**

- **108**: public `groups_identity_immutable` — one invoker trigger function
  (`epigraph_groups_identity_immutable`) and a `BEFORE UPDATE` trigger on
  `groups` that raises `42501` when `created_by_agent_id`, `did_key` or `kind`
  changes outside `epigraph_bypass()` / `epigraph_definer_bypass()`. Closes a
  pre-existing 077 hole that 107 made reachable: `groups_tenancy`'s WITH CHECK
  let any member rewrite a group's creator to itself, and 092's creator arm
  then made an operated `writer` admin-equivalent in its operator's group.
  A second invoker trigger, `groups_personal_identity_names_creator`
  (`BEFORE INSERT`), raises `42501` outside the same bypasses for any row in the
  personal did namespace or of `kind='personal'` unless it is
  `kind='personal'` with `did_key = 'did:epigraph:personal:' || created_by_agent_id`:
  review showed any principal could squat a not-yet-grouped operator's personal
  did (as `personal` or, through `create_with_admin`, as `team`) and block every
  link to that operator permanently. This overlaps 105's `RVK02`, and both are
  kept: 108 refuses a NEW squat at INSERT, and 105 refuses at use a squat that
  predates 108, which only an upgraded database can hold
  (`personal_group_no_revival.rs::a_squatted_personal_group_is_refused` pins
  both layers). Behaviour in
  `epigraph-db/tests/operator_link.rs::an_operated_writer_cannot_rewrite_its_operator_groups_identity`.
  Like 100, 101 and 107 it sits inside internal's `060–112`. **No undo runbook ships**:
  undo is the `DROP TRIGGER` / `DROP FUNCTION` pair named in the file. Checked
  before claiming: no remote branch carries a `108`. **Validated on a
  throwaway database when written.**

- **109**: public `group_memberships_guards` — two roster guards the tenancy
  policy cannot express, as invoker `BEFORE` triggers on `group_memberships`.
  `group_memberships_no_retired_writer` raises `42501` on an INSERT or UPDATE
  that leaves a live `writer`/`admin` row for an agent in the group its RETIRED
  operator link names (107 section 7): review showed the operator could
  otherwise enrol a retired identity, whose key may be public, as a writer by an
  ordinary roster write. `group_memberships_identity_immutable` raises `42501`
  on an UPDATE that changes a row's `group_id` or `agent_id` outside
  `epigraph_bypass()` / `epigraph_definer_bypass()`: moving a row is a DELETE of
  its (group, agent) by another statement, which 106's REVOKE DELETE does not
  cover (section 3; no application path changes either column). Hard deletes
  are NOT this file's: its first form
  carried a `group_memberships_no_hard_delete` trigger, and 106's `REVOKE
  DELETE ON group_memberships FROM epigraph_app` now closes the same hole on
  every database this file can run on, so the trigger was removed (the file's
  section 1 records the with/without measurement; the behaviour is identical).
  Behaviour in `epigraph-db/tests/operator_link.rs`. Like 100, 101, 107 and 108
  it sits inside internal's `060–112`. **No undo runbook ships**: undo is the
  `DROP TRIGGER` / `DROP FUNCTION` pair named in the file. Checked before
  claiming: no remote branch carries a `109`. **Validated on a throwaway
  database when written.**

- **110**: public `evidence_visibility_pins` — the kernel guard that keeps an
  operator-HIDDEN evidence row hidden (operator directive 2026-09-23,
  Amendment 2, B-H2; the operator approved this file). One definer-only side
  table, `evidence_visibility_pins(evidence_id PK -> evidence ON DELETE
  CASCADE, pinned_at, pinned_by, reason)`: ENABLE + FORCE row security, a
  SELECT policy admitting `epigraph_bypass()` or `epigraph_definer_bypass()`,
  INSERT and DELETE policies admitting `epigraph_bypass()` only, no UPDATE
  policy, `REVOKE ALL` from `epigraph_app` then `GRANT SELECT` back (a
  filtered read, as 107 does for `operator_links`), and `SELECT, INSERT,
  DELETE` to `epigraph_maintenance`. A side table rather than a column because
  `epigraph_app` holds a table-level UPDATE on `evidence` that a column REVOKE
  does not subtract from. Pin-aware bodies for `epigraph_propagate_tenancy`
  (072's arm d) and `epigraph_inherit_tenancy_stmt` (070's arm c), still
  SECURITY DEFINER and owned by `epigraph_maintenance`: a pinned row is never
  widened (it stays `group`) and its owner never changes on a claim
  owner/visibility change, because an owner that followed the claim changed
  who could READ the hidden row (stage-3 review measured the claim's new
  owner, and a retired author's personal group, reading it). Unpinned rows get 072/070's statements exactly (one extra
  `NOT EXISTS (pin)` conjunct on the `evidence` iteration only), and the
  `derived text[]` literal is byte-for-byte 072's, because
  `epigraph_cli::operator::tables::parse_derived_array` reads it. Registered
  with the FORCE ratchets (`FORCE_PROTECTED_SET`,
  `rls_enforcement.rs::PROTECTED` with an UPDATE row in
  `DELIBERATELY_UNCOVERED`, `locked_decisions.rs::OPERATOR_TABLES`,
  `docs/runbooks/079-undo.sql`). Behaviour in
  `epigraph-db/tests/evidence_visibility_pins.rs`; the write path is
  `epigraph-operator hide-evidence --apply`, reversed by `reown-reverse`. It is
  not a read control: production's orphan `evidence_privacy` policy still
  admits a hidden row to every app session until it is dropped, and the tool
  refuses without `--accept-unenforced-hide`. Like 100, 101 and 107–109 it
  sits inside internal's `060–112`. **No undo runbook ships**: undo is
  `reown-reverse` on every hide manifest, then the two function bodies back to
  072's and 070's, then `DROP TABLE public.evidence_visibility_pins` (in that
  order: the bodies name the table). Checked before claiming: no `origin/*`
  ref and no open PR carries a `110`. **Validated on a throwaway database when
  written.**

- **111**: public `admin_claim_write` — the audited admin path for a
  `claims:admin` write into a claim whose owning group the admin cannot write
  (batch H-b, D2; operator decision 2026-09-25). One SECURITY DEFINER,
  `epigraph_admin_patch_claim(client, jti, claim, action, add, remove, props,
  trace)`, owned by `epigraph_maintenance`, EXECUTE revoked from PUBLIC and
  granted to `epigraph_app` and `epigraph_maintenance`. In one statement
  sequence it re-checks the grant against the token's client record
  (`oauth_clients.id` = the token's `sub`: `status = 'active'`, `claims:admin`
  in `granted_scopes`, `agent_id` = the session principal; `ADM02`), takes the
  admin from `epigraph.principal_id` and refuses a NULL one (`ADM01`), applies
  the labels / properties / trace with `update_labels_conn` /
  `patch_claim_atomic_conn`'s semantics, and writes one `security_events` row
  (`claims.admin_write`: admin, client, jti, action, target, author, owning
  group, before/after). It writes `claims` under FORCE through
  `epigraph_definer_bypass()`, so dropping the orphan `*_privacy` policies
  (R3) does not affect it. Called from MCP `update_labels` / `patch_claim` /
  `resolve_backlog_item` (`tools::admin_write`) and HTTP
  `PATCH /api/v1/claims/:id/labels`, only when the ownership gate admitted the
  caller through `claims:admin` AND the caller's own writable set lacks the
  owning group. Registered in `schema_contract.rs::migration_111_admin_write_definer_is_owned_and_granted`
  and `tenancy_backfill.rs::DEFERRED_DEFINER_FUNCTIONS`; behaviour, as
  `epigraph_app`, in `epigraph-db/tests/admin_claim_write.rs`. Like 100, 101
  and 107–110 it sits inside internal's `060–112`. **No undo runbook ships**:
  undo is `DROP FUNCTION public.epigraph_admin_patch_claim(uuid, uuid, uuid,
  text, text[], text[], jsonb, uuid)` together with a binary that no longer
  calls it (such a binary refuses the admin path's writes with 42883 rather than
  writing unaudited). Checked before claiming: no `origin/*` ref carries a
  `111`. **Validated on a throwaway database when written.**

- **112**: public `admin_audit_write` — the audit row for an admin write that
  needs no definer of its own (batch H-b review; H3's workflow admin arm). One
  SECURITY DEFINER, `epigraph_admin_audit_write(client, jti, admin,
  event_type, details)`, owned by `epigraph_maintenance`, EXECUTE revoked from
  PUBLIC and granted to `epigraph_app` and `epigraph_maintenance`. It re-checks
  the grant with 111's predicate (`oauth_clients.id` = the token's `sub`,
  active, `claims:admin` granted, bound to `admin`; `ADM02`), accepts only
  `workflows.admin_write` (`ADM03`), and writes one `security_events` row
  attributed to the admin on the caller's transaction. It exists because that
  transaction is stamped from `workflow-ingest-system`, and
  `security_events_append` admits an attributed row only for the session
  principal: measured, a plain INSERT of the admin's row was refused there.
  Called from MCP `add_step` / `delete_step` / `ingest_workflow` /
  `improve_workflow_hierarchy` (`tools::workflow_authority`) and the HTTP
  step / ingest routes, only when the workflow gate admitted the caller through
  its admin arm. Registered in
  `schema_contract.rs::migration_112_admin_audit_definer_is_owned_and_granted`
  and `tenancy_backfill.rs::DEFERRED_DEFINER_FUNCTIONS`. Inside internal's
  `060–112`, like 111. **No undo runbook ships**: undo is `DROP FUNCTION
  public.epigraph_admin_audit_write(uuid, uuid, uuid, text, jsonb)` with a
  binary that no longer calls it (such a binary refuses the workflow admin arm
  with 42883 rather than writing unaudited). Checked before claiming: no
  `origin/*` ref carries a `112`. **Validated on a throwaway database when
  written.**

- **113**: HELD for batch R2 (`origin/fix/batch-r2-superuser-dsn-escape`,
  PR #511). Its entry lands with it; a database at a later head without it
  applies it later in version order.

- **114**: public `writer_owned_derived_rows` — a row an agent ATTACHES to a
  PUBLIC claim it cannot write is owned by the WRITER's group and stays public
  (operator decision 2026-09-26, batch W-own). `evidence`, `mass_functions` and
  `reasoning_traces` gain `writer_owned boolean NOT NULL DEFAULT false` and a
  BEFORE INSERT trigger `<table>_attach_writer` (SECURITY INVOKER; sorts before
  `<table>_require_tenancy`) that, for a non-privileged session with a principal
  that can READ a public claim whose owner it cannot WRITE, owns the row by
  `epigraph_writer_group()` (#503's rule: the acting operator's personal group,
  else the principal's own personal group, only when writable; never minted),
  with `writer_owned = true`, decided on the claim row locked `FOR NO KEY
  UPDATE` (`epigraph_lock_public_claim_for_attach`) so an attach and a
  privatization serialise. Every other case is left to 074 exactly as before.
  A BEFORE UPDATE guard `<table>_writer_owner_guard` refuses a change of
  `owner_group_id` / `writer_owned`, and of a writer-owned row's `claim_id` /
  `visibility`, from a non-maintenance session (077 alone admitted moving any
  public derived row into one's own group). Arm (c)
  (`epigraph_inherit_tenancy_stmt`) skips writer-owned rows as it skips pinned
  evidence; arm (d) (`epigraph_propagate_tenancy`) never moves their owner while
  the claim stays public, and hands them to the claim (owner, visibility, flag
  cleared) when it narrows; the `derived text[]` literal is 072's byte for
  byte. Per-claim aggregates
  (`claim_frames`, the `claims` DS cache columns) stay CLAIM-owned and a
  non-owner reaches them only through four audited definers
  (`epigraph_foreign_claim_frame`, `_belief_cache`, `_claim_classification`,
  `_belief_clear`; one `security_events` row per effective write,
  `event_type = 'claims.foreign_aggregate_write'`), which never write
  `truth_value`, `labels` or `content`, never RE-POINT the cache to another
  frame (a non-owner refreshes the combination on the frame the claim's cache
  carries, and seeds one only on `binary_truth` when every cache column is
  NULL, so an older frameless cache is never overwritten), never create a
  `binary_truth` assignment at an index other than 0, and require the writer to
  hold a writable group of its own; the repo layer
  (`repos/foreign_attach.rs`) routes to them with the same statement, so an
  owner / admin / maintenance write is unchanged. `epigraph_dedup_move_bbas`
  moves a dedup's edge-keyed BBAs for a non-privileged session (writer-owned on
  a public canonical it cannot write). `epigraph_reown_legacy_writer_bbas`
  (maintenance only, NOT run by the migration) re-owns BBAs stored before 114 by
  a privileged session to their source agent's group, so the agent can replace
  them once on the application role: **run it immediately before the agents
  move to the application role**. Replaces NO function 113
  replaces, so 113 and 114 apply in either order. Registered with
  `tenancy_backfill.rs::DEFERRED_DEFINER_FUNCTIONS`. Behaviour in
  `epigraph-db/tests/writer_owned_derived_rows.rs` (all arms as
  `epigraph_app`). **Deploy order: apply 114 BEFORE any binary built with it
  serves** -- the repo layer calls `epigraph_session_is_privileged_writer()` on
  every aggregate write, owners' included, and no server refuses to boot on a
  lower database head. **No undo runbook ships**: undo is in the file's header.
  **Validated on a throwaway database when written.**

- **115**: public `owner_scoped_delete` (batch W9) — DELETE is owner-scoped on
  every tier-A table. 077's FOR ALL policies used the READ predicate as DELETE's
  USING, so the rows a session could remove were the rows it could read. One
  RESTRICTIVE, FOR DELETE policy per table (`<table>_delete_owner`, 24 tables:
  every relation carrying both tenancy columns bar the principal-keyed
  `recall_events`) now also requires the row's owner in the session's writable
  set; on `edges` the owner or the co-owner, or, for an edge between two public
  endpoints (world-owned by 070's trigger), a writer of the edge's SOURCE node
  (`epigraph_session_writes_node`, a caller-bound boolean definer). Privileged
  sessions (`epigraph_bypass()`, `epigraph_definer_bypass()`) are unchanged.
  The three code paths that invalidate other writers' edge-keyed BBAs (the
  dedup's retracted collision edges, the retraction cascade's re-sourced edges,
  the match-candidate retirement, now reordered to retract first) call
  `epigraph_cascade_delete_edge_bbas(edge_ids, cause)` for a non-privileged
  session: it admits a readable row that is the session's own, that belongs to
  a retracted edge, or whose edge's source claim (or a retired duplicate of it
  authored by the row's source agent) the session writes; refuses the whole call
  (CD02, 42501) otherwise; and appends one `security_events` row
  (`derived.cascade_bba_delete`) per call that deleted anything. The dedup's
  canonical-side collision pre-delete stays a plain (now owner-scoped)
  statement; a residual collision is resolved inside `epigraph_dedup_move_bbas`
  (redefined, same signature) by dropping the duplicate's copy. The
  `claims` / `evidence` / `reasoning_traces` `_cascade_edges` triggers run
  `epigraph_cascade_delete_node_edges()`, 001's statement in a maintenance-owned
  definer, so deleting a node one may delete still removes every edge pointing
  at it. `epigraph_maintenance` gains DELETE on `mass_functions` and `edges`.
  The DELETE rule reads `owner_group_id`, so it depends on that column being
  immutable to a non-privileged UPDATE: a `<table>_owner_immutable` BEFORE
  UPDATE OF `owner_group_id` trigger (`epigraph_owner_immutable_guard`; on
  `edges` also `co_owner_group_id`) refuses (42501) a re-own on the 21 tables
  114's `<table>_writer_owner_guard` does not already cover. Outside tier A,
  the four group-keyed sealed-content tables and `group_key_epochs` get a
  RESTRICTIVE, FOR DELETE `<table>_delete_writer` policy (the row's `group_id`
  in the writable set; on `group_key_epochs` also the group's creator), so a
  read-only member cannot delete them. 089's fragment stamp
  (`epigraph_inherit_fragment_tenancy_stmt`, redefined with CREATE OR REPLACE,
  same signature) now runs only when `epigraph_bypass()` holds, so a
  provenance INSERT cannot hand a non-privileged session ownership of a
  sentinel-owned fragment it could then delete. Registered with `tenancy_backfill.rs::DEFERRED_DEFINER_FUNCTIONS`. Behaviour
  in `epigraph-db/tests/owner_scoped_delete.rs` (arms as `epigraph_app`).
  **Deploy order: apply 115 BEFORE any binary built with it serves.** Undo is in
  the file's header. **Validated on a throwaway database when written.**

- **116**: public `link_retired_shared_signer` — the ATTESTED retire of a
  FORMER shared HTTP signer (batch HTTP-id). One SECURITY DEFINER,
  `epigraph_link_retired_shared_signer(agent, operator, attested uuid[])`,
  owned by `epigraph_maintenance`, EXECUTE revoked from PUBLIC and
  `epigraph_app`, granted to `epigraph_maintenance`. It is 107's
  `epigraph_link_retired_agent` written out again with ONE change: instead of
  refusing an agent whose OPERATED_BY auth-lineage names more than one
  principal (107 section 9), it refuses only a lineage principal, other than
  the agent itself and the operator, that is not in `attested`, and records
  the attestation (always a `security_events` row
  `operator.shared_signer_retired`; also the OPERATED_BY edge's properties, but
  only when it records that edge itself, which it does not for a signer that
  already has the edge as lineage). A NULL element in `attested` refuses
  (22004). Every other refusal, the operator-side
  fingerprint included, is 107's; the link is retired with no membership. The
  lineage check is a sanity check (edges exist only since lineage recording
  shipped, and are forgeable only in the direction that refuses more); the
  maintenance caller's attestation is the authority. Called by
  `epigraph-operator link-retired --attest-shared-signer`. Registered in
  `schema_contract.rs::migration_116_shared_signer_retire_is_owned_and_not_app_executable`,
  `tenancy_backfill.rs::DEFERRED_DEFINER_FUNCTIONS` and
  `verify_operator_function_grants`, and
  `personal_group_mint_ratchet.rs::GUARDED_DEFINERS`. `113`–`115` are claimed
  by open PRs (R2, W-own, W9) and were listed on every open branch and on
  `origin/main` before claiming `116`. **No undo runbook ships**: undo is
  `DROP FUNCTION public.epigraph_link_retired_shared_signer(uuid, uuid, uuid[])`;
  a link it recorded is permanent like 107's. **Validated on a throwaway
  database when written.**

- **117**: public `admin_cascade_owner_scoped_update` (batch W10) — UPDATE of
  an edge, or of an instance-wide registry row, is owner-scoped, and the
  retraction cascade is an administrative act. One RESTRICTIVE, FOR UPDATE
  policy `<table>_update_owner` on `edges` (owner or co-owner in the writable
  set) and on `frames`, `contexts`, `perspectives`, `communities` (owner),
  USING and WITH CHECK both, plus the bypass arms: 077's world WITH CHECK arm no
  longer lets any session retract, relabel or re-point a row nobody owns, and
  070/072's endpoint restamp can no longer be driven by a non-owner. The set is
  the catalog's (world-admitting UPDATE WITH CHECK, or a BEFORE UPDATE owner
  restamp), pinned by `owner_scoped_update.rs`'s two ratchets.
  `epigraph_cascade_delete_edge_bbas` is redefined (CREATE OR REPLACE) to its
  owner arm only; 115's `retracted_edge` and `source_writer` arms are gone.
  `epigraph_dedup_move_bbas` is revoked from `epigraph_app`.
  `epigraph_maintenance` gains DELETE on `factors` and `bp_messages`. A
  BEFORE UPDATE trigger `edges_repoint_unsign` clears an edge's signature
  columns when a non-privileged session changes its endpoints. The
  application splits supersede, dedup and consolidation into the caller's act
  (its own stamped transaction) and a repair that runs on the maintenance
  connection (`epigraph_engine::admin_cascade`); a match-candidate retirement
  runs whole (the flip to `stale` included, which 118 reserves to a privileged
  session) on the maintenance connection, or is recorded as a deferred request
  with the candidate's status as the replay's precondition. Each repair is
  committed together with its `cascade.admin_applied` row, or recorded as
  `cascade.deferred` (in the act's transaction) when the process has no usable
  maintenance DSN; `replay_deferred_cascades` replays those (fewest failed
  attempts first; a cascade that keeps failing is held out as stuck until an
  operator retires it with a `cascade.retired` row). The rows the replay acts
  on are the server's: a RESTRICTIVE INSERT policy
  `security_events_cascade_privileged` refuses any `cascade.*` row from a
  non-privileged session, a deferral is written only by the definer
  `epigraph_record_cascade_deferral` (attributed to the session principal,
  and only for an act the session made), and trigger `claims_supersedes_guard`
  refuses a non-privileged UPDATE pointing `claims.supersedes` at a claim that
  is neither public nor written by the session. 115's source-writer
  DELETE arm on `edges` is unchanged and recorded in the header as a pending
  decision. Behaviour in
  `epigraph-db/tests/owner_scoped_update.rs`, `owner_scoped_delete.rs` and
  `epigraph-mcp/tests/writer_owned_attach_app_role.rs` (arms as `epigraph_app`).
  **Deploy order: apply 117 BEFORE any binary built with it serves, and set the
  maintenance DSN on each server process first.** Undo is in the file's header.
  **Validated on a throwaway database when written.**

- **118**: public `app_role_table_lockdown` (batch W11). The application role
  no longer holds UPDATE/DELETE on credential and ledger tables. REVOKEs
  INSERT/UPDATE/DELETE/TRUNCATE from `epigraph_app` on `_sqlx_migrations` and the
  four tenancy bookkeeping tables (and INSERT/UPDATE/DELETE on
  `_sqlx_migrations` from `epigraph_maintenance`); REVOKEs UPDATE/DELETE on
  `refresh_tokens`, `oauth_authorization_codes`, `oauth_authorize_sessions`,
  `oauth_clients` and `agent_keys`, after moving every request-path UPDATE/DELETE
  on them into a SECURITY DEFINER owned by `epigraph_maintenance` (refresh
  check / atomic rotate / revoke / revoke-by-hash / revoke-client, code consume,
  session to-consent / take, client lock-for-link / write-once link / audited
  approve, agent-key set-status with no un-revoke). `refresh_tokens` gains
  nullable `family_id` and `revoked_reason`; presenting a token spent by
  rotation more than 30 seconds earlier revokes its family and writes an
  `oauth.refresh_token_reuse` security event, while inside those 30 seconds (a
  concurrent refresh) it is refused and the family stays live. The rotation
  derives the successor's scopes from the client and caps its expiry at the
  client type's TTL, and the application role no longer reads `token_hash`.
  `agents`: table UPDATE/DELETE revoked, UPDATE granted back on the columns the
  live paths write, and `agents_competence_guard` refuses a change to
  `properties.competence_scopes` on a non-privileged session.
  `match_candidates`: DELETE revoked and the `match_candidates_stale_guard`
  trigger refuses the transition to `stale` on a non-privileged session, so
  retirement (HTTP and MCP) runs on the maintenance connection. Append-only
  tables (`provenance_log` among them) lose application UPDATE/DELETE, tables
  with no writer lose every application write, and a restrictive policy lets
  only the definers write `oauth.` security events.
  The remaining tables without row security that the application role may
  update or delete are an explicit, justified allowlist in
  `epigraph-db/tests/app_role_table_lockdown.rs`. **Ordering:** it uses no
  object 111–117 create, replaces no function they create, and none of them
  grants table privileges, so 118-then-111..117 (sqlx applies a lower pending
  version after a higher applied one) and 111..118 in order end in the same
  catalog (measured). After 118 is applied, a binary that does not embed it is
  refused by the head check unless `--allow-db-ahead`, so every open branch must
  merge `main` (with 118) before it deploys. **Undo:** the GRANTs are listed at
  the end of the file. **Validated on a throwaway database when written.**

- **119**: public `maintenance_timer_only` (batch W12a, operator decision D9) —
  the maintenance DSN lives only in timers and operator CLIs, never in a
  request-serving process. `epigraph_maintenance` gains DELETE on `jobs`,
  `graph_cluster_runs`, `graph_clusters`, `cluster_edges`,
  `claim_cluster_membership` and `claim_themes` (the tables a job handler
  deletes from; the drain timer runs them on a non-superuser maintenance
  login). The sealed-content tables are deliberately not granted. `jobs_app`'s
  WITH CHECK becomes the two session predicates only (`epigraph_bypass()` /
  `epigraph_definer_bypass()`): 077's denylist let any application session
  enqueue any non-privatization job, which after D9 a privileged timer runs.
  Carries `SET LOCAL lock_timeout = '3s'`. Behaviour in
  `epigraph-db/tests/maintenance_timer_only.rs` (arms as `epigraph_app` and
  `epigraph_maintenance`). Undo is in the file's header. **Validated on a
  throwaway database when written.**

- **120**: public `writer_owned_edges` (batch W12b, operator decision D8) — an
  edge between two public claims is owned by its WRITER's group and stays
  public. `edges.writer_group_id` (nullable, no default, no FK) records the
  writing session's group (`epigraph_writer_group()`) on every INSERT, whatever
  the caller bound; it is never recomputed, `edges_owner_immutable` now watches
  it, and only the privatization revert reads it.
  `epigraph_edge_writer_scope(src_type, tgt_type)` (IMMUTABLE) is D8's scope:
  both endpoints `claim` / `evidence`, or a `synthesis` source. In scope and
  both endpoints public, `epigraph_edges_tenancy()` owns the edge by the
  writer's group (world when the session has no principal or no writable
  group; this applies to privileged sessions that carry a principal too, a
  deliberate difference from 114 section 2(b)); a re-point of a public edge
  keeps its owner (arm (u)); every other public-meet edge (agent, paper,
  workflow, trace ... endpoints) stays `('public', world)`, administrative; 072's
  no-widening arm and four meet arms are unchanged.
  `epigraph_propagate_tenancy()` is 114's body plus one conjunct (`m.v =
  'group'`): a public-to-public owner change of an endpoint never rewrites a
  public edge. `edges_delete_owner` loses 115's source-writer arm (owner and
  co-owner only). `epigraph_record_cascade_deferral` accepts cause
  `edge_retract` (an edge owner's retract or delete of an edge now out of
  force; the replay removes other writers' edge-keyed BBAs and re-derives the
  belief of those claims and of the claims the owner's own deleted BBAs lived
  on, which the deferral carries as its sources). `epigraph_reown_legacy_edges_to_signer(p_limit,
  p_exclude_signers)` (maintenance only, NOT run by the migration; the
  exclusion list is mandatory) re-owns a legacy world edge to a signer that
  resolves to an operator or personal group. 077's `edges_tenancy` WITH CHECK
  world arm is kept (principal-less and out-of-scope inserts). Carries `SET
  LOCAL lock_timeout = '3s'` (the column add takes ACCESS EXCLUSIVE; apply in a
  maintenance window, re-run on a timeout). Behaviour in
  `epigraph-db/tests/writer_owned_edges.rs`. **Deploy order: apply 120 only
  once per-caller HTTP identity serves, and BEFORE any binary built with it
  serves.** Undo is in the file's header. **Validated on a throwaway database
  when written.**

- **121**: public `reasoning_type_observational` — widens the
  `reasoning_type_valid` CHECK on `reasoning_traces` to additionally allow
  `'observational'` (read back as `Methodology::Instrumental`). No backfill.
  First written as `102`, a hole below the deployed head; renumbered to the
  next free version so no database at head sees a version below its head
  arrive late. Checked before claiming: no open PR branch carries a `121`.
  Sets `lock_timeout = '3s'` like 111-120 (its CHECK rebuild validates every
  row under ACCESS EXCLUSIVE); added in place before 121 was applied to any
  deployed database.

- **122**: public `operator_binding` — every claim is authored by an agent
  BOUND to a human operator: (a) an agent with a live row in the
  maintenance-only, audited registry `human_operators` whose recorded `human`
  OAuth client is still active (the registry's checks and audit are table
  triggers, so a direct maintenance write meets them; revoke is final); or (b)
  the holder of a LIVE (`retired = false`)
  `operator_links` row whose operator is (a). A new `operator_links` row whose
  operator is not (a) is refused by `operator_links_operator_is_human`, armed
  or not (an exact re-link is skipped); every link row is audited
  (`operator_links_audit`). A BEFORE INSERT OR UPDATE OF `agent_id` trigger on `claims`
  (`claims_require_tenancy_then_operator_binding`, a maintenance-owned definer
  body, named to fire after the tenancy fill) raises `OPL01` naming the fix
  (`epigraph-operator link`) for any other author, for a session PRINCIPAL
  that is not bound when it writes a claim naming another author, and for an
  application session with NO principal, on every role; and `OPL02` when the
  writer's human does not write the claim's owner group, or the named author
  belongs to another human (or to any human while the writer belongs to none),
  or a non-exempt session changes an existing claim's `agent_id`; a retired
  author is admitted only as the author a supersede inherits (a new row
  carrying its predecessor's author); with the same rule on
  writer/admin rows for live-linked agents in `group_memberships`
  (`group_memberships_operator_scope`); a privileged session and an
  instance-admin principal are exempt from `OPL02` only. Applying the
  file enforces NOTHING: enforcement starts when a maintenance session calls
  `epigraph_arm_operator_binding()` (`epigraph-operator arm-operator-binding
  --apply`), which is audited and ONE-WAY (the arming table grants the
  maintenance role SELECT/INSERT only, the app role SELECT only). The per-process
  valve `EPIGRAPH_OPERATOR_LINK_ENFORCEMENT=off` travels as the session setting
  `epigraph.operator_link_enforcement` and relieves `OPL01` only. Also
  `epigraph_link_legacy_authors(operator, exclude[], quiet_since)`: one audited
  call records a RETIRED link to a HUMAN operator for every agent that authored
  a tier-A row and has no link, skipping (and reporting) humans, OAuth
  principals, holders of write authority in the operator's group or in a group
  it does not write, 107's shared-signer fingerprint, agents whose lineage names
  another registered human, excluded ids, and claim authors at or after the
  cutoff (`epigraph-operator link-legacy-authors`). Section 9 re-creates 107's
  two link definers and 116's attested retire byte for byte except that the
  operator-side shared-signer fingerprint (app-forgeable edges) is skipped for a
  registered human operator. Section 8 re-creates
  arm (d)'s `epigraph_propagate_tenancy` (OB6) with 120's body except the edges
  meet: the edges touching the batch are found by two equi-joins instead of one
  OR join (whose nested-loop plan tested every edge against every changed
  claim), and each endpoint's tenancy is read by LEFT JOINs with
  `epigraph_node_tenancy`'s exact fallback instead of two function calls per
  edge; pinned by `epigraph-cli/tests/backfill_equivalence.rs` and the arm (d)
  suites. Registered in
  `schema_contract.rs::migration_122_operator_binding_definers_are_owned_and_granted`,
  `tenancy_backfill.rs::DEFERRED_DEFINER_FUNCTIONS` and
  `verify_operator_function_grants`. Behaviour in
  `epigraph-db/tests/operator_binding.rs`. Checked before claiming: no open PR
  branch carries a `122`. **Deploy order:** apply before the binaries that
  read it; ARM only after the enforcing binaries serve (docs/deploy.md). Undo
  is in the file's header. **Validated on a throwaway database when written.**

- **123**: public `custodian_role` — instance administration becomes
  `role:platform-custodian`, held by a REGISTERED HUMAN through a timestamped,
  append-only `role_assignments` row (catalog `platform_roles`, with
  `role:auditor`). Table triggers: `CUS01` the holder is not a registered human
  (agents never hold a role; re-checked at read time), `CUS02` not append-only
  (no back-dating; the only change is one end stamped now; an ended row is
  final), `CUS03` the grantor rule; FORCE RLS on both tables, 083's pattern
  (self-or-definer reads, bypass-only writes, no DELETE policy). Subject-bound
  readers `epigraph_role_assignment_for` / `epigraph_holds_role`;
  `epigraph_is_instance_admin` RE-BODIED to "holds the custodian role now"
  (same signature, grants and subject binding). `security_events`'s
  `platform.` prefix reserved to definers (a RESTRICTIVE insert policy, 117/118's
  shape); every grant, end, custodial act (`epigraph_record_custodial_act`,
  `CUS04` unless the actor's assignment is live) writes one, naming the
  assignment; reader
  `epigraph_platform_audit`. Each assignment is projected as an `OCCUPIES` edge
  (never read for authority; ratchet-tested); the role nodes are refused as
  link or registry subjects, and a role holder is refused as a link's agent
  (`CUS01`: end the assignment first, so the end is audited). Live `instance_admins` rows of registered humans
  are carried over from their `granted_at`; others are skipped loudly; the table
  is then FROZEN for every role but a mirrored `revoked_at` stamp. 122's
  `epigraph_operator_scope_exempt` is re-bodied to `epigraph_bypass()` alone
  (operator ruling OQ-1 (b): no `OPL02` relief for a role holder on an
  application session; custodial writes go through `epigraph-operator
  custodial-supersede` on the maintenance DSN). 122's
  `epigraph_require_operator_scope` / `_writer_scope` / `_attributable` (still
  STABLE; corrected HINTs) and the claims trigger body are re-applied with the
  round-4 fixes: a claim never supersedes itself (refused first, on
  every session); a retired identity's claim is restated at most once on an
  application session; re-open and lineage relief is the privileged session's
  alone. Registered in
  `schema_contract.rs::migration_123_custodian_definers_are_owned_and_granted`,
  `tenancy_backfill.rs::DEFERRED_DEFINER_FUNCTIONS` (at 123) and the grant
  register, the FORCE registers (state.rs, locked_decisions, rls_enforcement,
  079-undo). Behaviour in `epigraph-db/tests/custodian_role.rs` and
  `operator_binding.rs`. Undo: `docs/runbooks/123-undo.sql` (roll back every
  binary that calls a 123 function first; docs/deploy.md). Checked before
  claiming: 113 is held by an open PR that renumbers when it lands; no open PR
  branch carries a `123`. **Validated on a throwaway database when written.**

- **124**: public `person_authenticators` — a registered human's WebAuthn
  passkeys (`person_authenticators`: credential id, the library's serialized
  credential, AAGUID and attestation format, user verification as a CHECK,
  backup eligibility, an explicit signature counter) and the maintenance
  enrollment tickets that admit them (`passkey_enrollments`: at most 15
  minutes, the ceremony's stored challenge, consumed once by the passkey it
  admitted). Table triggers: `ELV01` the subject is not a registered human or
  is linked as another human's agent (checked when the ticket opens AND when
  it completes), `ELV03` not the append-only shape (database-supplied
  provenance; no confirmed-act path yet; a ticket takes only a challenge
  while live and one consumption; a passkey takes only one revoke and its
  use, the counter never going back; a revoked passkey is final), `ELV04` the
  ticket is not live. FORCE RLS on both: the application role keeps SELECT
  but its policies show it no row, and it holds no DML; writes admit a
  privileged session or a maintenance-owned definer frame. Definers:
  `epigraph_create_passkey_enrollment` and `epigraph_revoke_passkey`
  (maintenance-only; `epigraph-operator passkey-enroll` / `revoke-passkey`),
  and the three the unauthenticated ceremony calls on the request DSN,
  `epigraph_enrollment_for_ceremony`,
  `epigraph_set_passkey_enrollment_challenge`,
  `epigraph_complete_passkey_enrollment`. Audited from the tables:
  `platform.passkey_enrollment_created`, `_registered`, `_revoked`. Registered
  in `schema_contract.rs::migration_124_passkey_definers_are_owned_and_granted`,
  `tenancy_backfill.rs::DEFERRED_DEFINER_FUNCTIONS` (at 124) and the grant
  register, the FORCE registers (state.rs, locked_decisions, rls_enforcement,
  079-undo). Behaviour in `epigraph-db/tests/person_authenticators.rs` and
  `epigraph-cli/tests/operator_passkey_cli.rs`. Undo:
  `docs/runbooks/124-undo.sql` (drops both tables and every 124 function;
  roll back every binary that calls one first). Checked before claiming: no
  open PR branch carries a `124`. **Validated on a throwaway database when
  written.**

- **125**: public `elevation` — elevation tickets and elevation sessions,
  and `epigraph_is_elevated()`. INERT: nothing stamps `epigraph.elevation_id`
  / `epigraph.family_id` yet and no row policy reads the function.
  `elevation_tickets`: one per request (the session principal, its human
  client and refresh family, `grant` or `connector` mode, a reason, the
  hashed grant-mode secret, the ceremony's stored challenge, ONE outcome:
  `confirmed` with its session or `refused` with why; 5 minutes).
  `elevation_sessions`: one per confirmed ticket (the person, the assignment
  of an `elevates` role it rests on, client, family, passkey; CHECK at most
  15 minutes; one end; a partial unique index allows one un-ended session per
  family). Table triggers: `ELV02` the subject may not elevate (operator
  ruling D2: a registered human that is no other human's agent, holding a
  LIVE assignment of an `elevates` role, with a live passkey, on a live
  family of its own human client; never `instance_admins`), `ELV03` not the
  append-only shape, `ELV06` the ticket is not live or the family is already
  elevated; the confirmation RETURNS its audited refusals (`ELV02`, `ELV05`
  for a regressed signature counter) instead of raising them. Five end
  triggers: `role_assignments` (the assignment revoked), `human_operators`
  (the registration revoked), `refresh_tokens` (the family revoked for any
  reason but a rotation: reuse, RFC 7009, a denied refresh, a client-wide
  revoke), `oauth_clients` (the session's client leaves `active` or stops
  being the person's human client) and `person_authenticators` (the passkey
  that confirmed it revoked); expiry is lazy. Liveness is one predicate, `epigraph_elevation_session_is_live`,
  shared by `epigraph_is_elevated`, `epigraph_elevation_live` and the
  grant-mode redemption, judged on the statement's clock and re-checking the
  assignment, the family and its client, and the passkey; never live on a
  privileged login (a superuser, a BYPASSRLS role or a maintenance member)
  nor on a connection switched to a superuser or BYPASSRLS role (the
  session's `role` setting; review cp3), and never before the recorder gate
  opens. `epigraph_is_elevated` and `epigraph_elevation_live` also require the
  connection to declare the per-access recorder (`epigraph.access_recorder` =
  `on`, stamped only by a build that records: the API server and the MCP
  HTTP transport, through `ScopedPool::connect_recording_elevated_access`), so a
  unit on a build without the recorder never elevates on a gate-opened
  database (review cp3). FORCE RLS on
  both: the application role keeps SELECT but its policies show it no row,
  and it holds no DML. App-callable definers: `epigraph_create_elevation_ticket`
  (principal-bound), `epigraph_ticket_for_ceremony`,
  `epigraph_set_elevation_ticket_challenge`, `epigraph_passkeys_for_ticket`,
  `epigraph_confirm_elevation`, `epigraph_redeem_elevation_ticket`,
  `epigraph_elevation_live` (principal-bound), `epigraph_end_elevation`,
  `epigraph_is_elevated`; NOT app-callable: `epigraph_live_elevating_assignment`,
  `epigraph_family_of_person_is_live`, `epigraph_elevation_session_is_live`,
  `epigraph_end_expired_elevations`, and the recorder gate
  `epigraph_elevated_access_ready` (ships `false`: no session is live until
  the migration that opens elevation replaces it, once the preconditions in
  125's header hold; review cp2, cp3. That migration is 132.)
  Audited from the tables: `platform.elevation_requested`, `_refused`,
  `platform.elevated`, `platform.elevation_ended` (carrying the operator's
  `--reason` as `operator_reason` when a privileged login ended it), and
  `platform.passkey_counter_regressed`. Registered in
  `schema_contract.rs::migration_125_elevation_definers_are_owned_and_granted`,
  `tenancy_backfill.rs::DEFERRED_DEFINER_FUNCTIONS` (at 125) and the grant
  register, the FORCE registers (state.rs, locked_decisions, rls_enforcement,
  079-undo). Behaviour in `epigraph-db/tests/elevation_sessions.rs`. Undo:
  `docs/runbooks/125-undo.sql` (refuses while a policy reads
  `epigraph_is_elevated()`; drops the end triggers, both tables and every 125
  function; run it BEFORE 124-undo). Checked before claiming: no open PR
  branch carries a `125`. **Validated on a throwaway database when written.**

- **126** `126_elevated_arms.sql` (elevation plan EL-7, `-- no-transaction`):
  the ELEVATED READ ARMS and the elevated WRITE REFUSAL. Per armed table, one
  PERMISSIVE `<t>_elevated_read FOR SELECT TO epigraph_app USING ((SELECT
  epigraph_is_elevated()))` and three RESTRICTIVE `<t>_elevated_no_insert` /
  `_update` / `_delete TO epigraph_app` with `NOT (SELECT
  epigraph_is_elevated())`; no existing policy body changes. `TO
  epigraph_app` so definers (which run as `epigraph_maintenance`) are not
  refused and `epigraph_is_elevated()` cannot recurse. The census (every
  row-security table in exactly one list): read + refusal for T-OWN,
  T-OWN-PRIV, T-DER, T-EDGE, T-AGENT, T-GROUP (25 tables); read only for the
  two T-AUDIT tables (`security_events`, `privatization_audit`); refusal
  only for the eight T-DROP tables; 13 excluded with a reason (the
  elevation and passkey tables, the governance tables `epigraph_is_elevated()`
  reads, `instance_admins`, `evidence_visibility_pins`, the privatization
  plans, and the two bypass-only tables). Pinned from the catalog by
  `epigraph-db/tests/elevation_arms_census.rs`; behaviour in
  `epigraph-db/tests/elevated_arms.rs`. Lock plan: one table per `DO` block,
  each followed by `COMMIT;` (see the `-- no-transaction` section below),
  with a transaction-local 3 s lock timeout and drop-before-create, so a
  lock timeout fails the file at one table with the earlier tables armed and
  no `_sqlx_migrations` row, and a rerun resumes. Undo:
  `docs/runbooks/126-undo.sql` (run it BEFORE 125-undo, which refuses while
  any policy reads `epigraph_is_elevated()`). Inert until a session is
  elevated: for every other session the arm is false and every refusal true.
  Checked before claiming: no open PR branch carries a `126`. **Validated on a
  throwaway database when written.**

- **127** `127_elevated_access.sql` (elevation plan EL-8): the ELEVATED-ACCESS
  LOG. `elevated_access` (FORCE RLS; append-only: a BEFORE INSERT guard
  binds each row to its session's person, assignment and reason, stamped now
  by the inserting login, and a BEFORE UPDATE OR DELETE guard refuses every
  login, `ELV03`). `epigraph_record_elevated_access(surface, args,
  row_count, candidate_ids)` is refused (`ELV07`) unless THIS connection is
  elevated (`epigraph_is_elevated()`); it takes the session, person,
  assignment and reason from the session row and decides the OWNER GROUPS
  itself: the private rows among the candidate ids that the elevator could
  not read unelevated, by each table's own tenancy rule (the 126 read-armed
  owner-group tables keyed by a uuid `id`, edges by owner AND co-owner,
  another agent's `recall_events` by owner group, groups and memberships).
  Read: `elevated_access_subject_read` admits a live ADMIN member of a named
  group (`epigraph_admin_group_ids()`, principal-bound, argument-free);
  `epigraph_elevated_access_audit(since, limit)` serves `reads_audit` holders,
  an elevated session and privileged sessions (123's audit-reader pattern).
  The recorder gate (`epigraph_elevated_access_ready()`, 125) is NOT opened:
  of the opening conditions in 125's header, pinned evidence is settled (the
  operator's interim ruling: an elevated session may read it, and the read is
  recorded for the row's owner) and `recall_events` is attributed here, but
  the API refusal of elevated non-GET requests is not built (EL-10 builds it
  later, in `epigraph-api`, and the gate still stays closed), so no session is
  live after 127 either. Registers: the census EXCLUDED list, the
  FORCE registers (state.rs, locked_decisions, rls_enforcement, 079-undo),
  rls_enforcement's session helpers. Behaviour in
  `epigraph-db/tests/elevated_access.rs`. Checked before claiming: no open PR
  branch carries a `127`. **Validated on a throwaway database when written.**

- **128** `128_admin_scope_enforcement.sql` (elevation plan EL-9): the
  ADMIN-SCOPE ARMING SWITCH, shipped UNARMED. `admin_scope_enforcement` (one
  row, seeded unarmed; no row security, 122's arming-record precedent: the
  application holds SELECT only, the maintenance role SELECT and UPDATE of
  `armed` and `reason`). A BEFORE guard (`ADS01`) refuses INSERT and DELETE for
  every login, refuses an UPDATE that does not change `armed` or carries no
  reason, and stamps `changed_at` / `changed_by`; an AFTER UPDATE trigger
  writes `platform.admin_scopes_armed` / `platform.admin_scopes_disarmed` for
  every change, a direct maintenance statement's too.
  `epigraph_admin_scopes_armed()` (app-callable) is read by the token
  endpoint's mint chokepoint, registration, client approval and the operator
  CLI. `epigraph_set_admin_scope_enforcement(armed, reason)` arms or disarms
  (maintenance only, `ADS02`). `epigraph_record_admin_scope_would_strip(client,
  grant, scopes)` (app-callable: `oauth.` is a privileged event prefix since
  118) records the ROL-11b measurement while unarmed: a fixed grant label,
  scopes the client holds, at most one event per client per hour (`ADS03`
  otherwise). Behaviour in `epigraph-db/tests/admin_scope_enforcement.rs`.
  Checked before claiming: no remote branch carries a `128`. **Validated on a
  throwaway database when written.**

- **129** `129_standing_admin_arms_follow_the_switch.sql` (elevation plan
  EL-10): the four STANDING instance-admin read arms (`security_events_read`,
  `privatization_audit_read`, `privatization_plans_read`,
  `privatization_plan_items_read`) follow 128's switch. Each policy is
  recreated with its `epigraph_is_instance_admin(principal)` conjunct replaced
  by `(SELECT CASE WHEN epigraph_admin_scopes_armed() THEN
  epigraph_is_elevated() ELSE epigraph_is_instance_admin(principal) END)`;
  every other conjunct is byte-identical (the plans' and audit's group-admin
  conjunct stays, so an elevated custodian reads only the plans of groups it
  administers). Unarmed, nothing changes; arming is one row change. One
  transaction, 3 s `lock_timeout` (083/087's form). Behaviour in
  `epigraph-db/tests/elevated_arms.rs`; undo
  (`docs/runbooks/129-undo.sql`, BEFORE 128-undo, whose `DROP FUNCTION`
  refuses while these policies call the switch) in
  `epigraph-db/tests/admin_scope_enforcement.rs`. The recorder gate stays
  CLOSED. Checked before claiming: no remote branch carries a `129`.
  **Validated on a throwaway database when written.**

- **130** `130_pending_admin_acts.sql` (elevation plan EL-12a): PENDING
  ADMIN ACTS. `pending_admin_acts` (FORCE RLS; the app reads no row): an act
  of a closed kind (`role.grant`, `role.end`, `claim.custodial_supersede`,
  `passkey.register`) is PROPOSED by an elevated session
  (`epigraph_propose_admin_act`, ELV07 otherwise; the insert guard binds the
  row to a live elevation of its proposer), its args stored in canonical form
  (`epigraph_admin_act_args`, `epigraph_canonical_json`: keys in byte order,
  no whitespace, no numbers) with their SHA-256 digest; CONFIRMED once by a
  live passkey of the proposer (`epigraph_confirm_admin_act`; refusals
  recorded, audited and returned, never raised); CONSUMED once from inside the
  maintenance write it authorizes (`epigraph_consume_admin_act`: ELV08 not
  live, ELV09 another kind, other args or another actor). The 123 guards are
  amended (`epigraph_role_assignments_guard_insert` / `_guard_update` /
  `_audit`): a `grant_act_id` must name a confirmed `role.grant` act whose
  args the guard recomputes from the row and whose proposer is `granted_by`
  (no longer CUS02 outright); the new `revoke_act_id` column does the same for
  `role.end`; `epigraph_record_custodial_act` gains `p_act_id` (the
  six-parameter form is a wrapper); 124's enrollment guard admits
  `confirmed_act` on a `passkey.register` act. ELV10 (EQ-2 (a)): a grantor
  holding a live passkey, an end while any live custodian holds one, a
  `claim.supersede` by a passkey holder, and a later passkey all need a
  confirmed act; bootstrap stays unconfirmed and every `platform.` row names
  its confirmation. New overloads `epigraph_grant_role(.., p_act)`,
  `epigraph_end_role_assignment(.., p_act)`,
  `epigraph_create_passkey_enrollment(.., p_act)`. Behaviour in
  `epigraph-db/tests/pending_admin_acts.rs`; undo
  (`docs/runbooks/130-undo.sql`, which archives the acts, restores 123's and
  124's bodies verbatim and keeps the column; BEFORE 129-undo and 123-undo).
  The recorder gate stays CLOSED here, so no act can be proposed on a
  deployed database until the gate opens (132). Checked before claiming: no
  remote branch carries a `130`. **Validated on a throwaway database when
  written.**

- **131** `131_admin_acts_of_principal.sql` (elevation plan EL-12b): a person
  reads their OWN admin acts. 130's act table admits no application-role read,
  so `GET /api/v1/admin/acts?mine` needs one principal-bound reader:
  `epigraph_admin_acts_of_principal(p_limit)` lists the acts whose proposer is
  the session principal, newest first, at most `p_limit` (clamped to 1..200;
  NULL reads 50); an unstamped connection lists nothing. It returns the act's
  kind, canonical args and digest, target, reason, elevation, times and each
  step's outcome, NEVER the ceremony state, the assertion evidence, the
  consuming login or the result. Owned by the maintenance role (under any
  other owner the table's definer-frame policy admits no row); the app may
  EXECUTE it. No table, policy or earlier body changes. Behaviour in
  `epigraph-db/tests/pending_admin_acts.rs`; undo
  (`docs/runbooks/131-undo.sql`, BEFORE 130-undo: a `LANGUAGE sql` body
  records no dependency on the table it reads). Checked before claiming: no
  remote branch carries a `131`. **Validated on a throwaway database when
  written.**

- **132** `132_open_elevation.sql` (elevation plan EL-14): OPENS ELEVATION.
  The one migration of the stack that replaces 125's recorder gate,
  `epigraph_elevated_access_ready()`: its body becomes a READINESS TEST (true
  while the per-access recorder is installed: the `elevated_access` table and
  `epigraph_record_elevated_access` both exist), so taking 127 back out
  closes the gate by itself. Every condition 125's header lists under
  "OPENING IT WAITS ON MORE THAN THE RECORDER" is met by an earlier migration
  or batch: pinned evidence (interim operator ruling, recorded for the row's
  owner, 127), the API's refusal of elevated non-GET requests and the MCP
  transport's refusal of elevated non-read and federated tools, and
  `recall_events` attributed by owner group (127). The second key (the
  connection declares the recorder; only a recording build does) is
  unchanged. No table, policy or grant changes; `CREATE OR REPLACE` keeps the
  owner and ACL (pinned by 125's register in `schema_contract.rs`). Behaviour
  in `epigraph-db/tests/elevated_access.rs` (closed through 131, open at 132,
  follows the recorder) and `elevation_sessions.rs`. Undo
  (`docs/runbooks/132-undo.sql`, restores 125's `SELECT false`; run it FIRST,
  before every other elevation undo). The operational preconditions for the
  first real elevation are in `docs/deploy.md`, "Opening elevation (migration
  132)". Checked before claiming: no remote branch carries a `132`.
  **Validated on a throwaway database when written.**

- **133+**: public (the elevation stack stays at or below 139; 140-159
  are reserved). The entries from here on are not in numeric order, and this
  line is not the next free number: see the allocation rule after `141`.

- **140**: public `refresh_rotate_keeps_token_scopes` (backlog drain U002;
  slot from the drain block 140-159, so 123-139 stay free for the in-flight
  custodian and elevation series). Redefines 118's
  `epigraph_refresh_token_rotate` (`CREATE OR REPLACE`, same signature, owner
  and ACL re-asserted): the successor keeps the presented token's scopes
  narrowed to the client's grant instead of taking the whole grant (RFC 6749
  section 6). Pinned by `app_role_table_lockdown.rs::rotation_successor_inherits_the_presented_tokens_scopes_not_the_clients_grant`
  and `schema_contract.rs::migration_140_rotate_definer_keeps_owner_grant_and_search_path`.
  Undo is in the file's header. **Deploy order:** after 123-129 have been
  applied (sqlx would otherwise apply them out of order after 140).

- **141**: public `access_token_revocation` (backlog drain U003; slot from the
  drain block 140-159, so 123-139 stay free for the in-flight custodian and
  elevation series). Adds `revoked_access_tokens` (a `jti` denylist; no
  tenancy, no row security) and its only write path, the maintenance-owned
  definer `epigraph_access_token_revoke(jti, client, exp)`, which also prunes
  rows whose token expired over 24 hours ago (a clock-skew margin on the
  database clock; the same margin bounds which already expired tokens it still
  records). `epigraph_app` keeps SELECT and
  loses INSERT/UPDATE/DELETE/TRUNCATE. Written by `/oauth/revoke` (signature
  verified first), read by both API bearer middlewares, `/oauth/introspect` and
  the MCP bearer middleware. Pinned by `app_role_table_lockdown.rs` (its
  `CLOSED` list and `::access_token_revocations_go_through_the_definer`,
  `::access_token_revocation_prune_keeps_a_day_of_clock_skew_margin`,
  `::a_token_expired_inside_the_skew_margin_is_still_recorded`) and
  `tenancy_backfill.rs::DEFERRED_DEFINER_FUNCTIONS`.
  Undo is in the file's header. **Deploy order:** with the API and MCP binaries
  that read it (they fail closed without it), and after 123-129 have been
  applied (sqlx would otherwise apply them out of order after 141).

Next public migration **outside both reserved tenancy ranges** takes a number
that no file in this directory, no entry in this list and no open branch
carries. Read the head from the directory, not from this file:
`ls migrations/*.sql | tail -1` (`209` when this paragraph was last revised; an
earlier revision said "`133` or later" long after the head had passed it). An
unused number below the head is not free by default: several are held by
entries in this list (133-139 for the elevation stack, 155-157 by the drain
register), and sqlx applies a file numbered below an already-applied head out
of order (see the **Deploy order** notes on 140 and 141).
CI enforces the number: `scripts/ci/check_migration_numbers.sh` (the lint job)
fails a change that adds a `migrations/*.sql` numbered at or below the highest
number on the target branch, or one sharing its number with another file. The
only numbers below the head it accepts are those in a block listed under
[Reserved blocks](#reserved-blocks); none is open.
Numbers inside 060–090 are allocated by §3.1 of the tenancy plan;
numbers inside 092–099 are allocated by the obligation batches that follow it.
Both are claimed one at a time, and a claim is recorded in the tables above **in
the same commit as the file**. Picking a colliding version (checksum mismatch on
a `_sqlx_migrations` row that's already applied) will panic the api binary on
restart.

- **144**: public `null_retired_claim_embedding_3072` (drain U016, backlog
  9217b3fb) — backfills `embedding_3072 = NULL` on retired claims and widens
  052's `chk_deprecated_no_embedding` (same name) to
  `is_current OR (embedding IS NULL AND embedding_3072 IS NULL)`. Slot from the
  drain's migration-slot register; checked before claiming: no open PR branch
  carries a `144`. Sets `lock_timeout = '3s'`. Behaviour in
  `epigraph-db/tests/deprecated_no_embedding_3072.rs`. **Deploy order:** the
  `epigraph-cli reembed` binary that selects only current claims first (an
  older run raises 23514 after this file); apply as a role that bypasses row
  security. Undo is in the file's header. **Validated on a throwaway database
  when written.**

- **148**: public `system_agent_registry` — which agent IS a system role (today
  only `workflow-ingest`, the agent every workflow-ingest row and every REST
  policy challenge is authored by) is RECORDED in `system_agents`, not derived
  from the public constant `"workflow-ingest-system"`. Before this file both
  resolvers looked the agent up by that constant's derived key and created one
  on a miss, so a key rotation (`UPDATE agents SET public_key = <secret>`) made
  the next ingest mint a second agent holding the public-constant key: a split
  identity. The registry is written only by a maintenance session (the definer
  `epigraph_register_system_agent`, or a guarded direct INSERT; a superuser
  where `epigraph_maintenance` does not exist), audited
  (`operator.system_agent_registered`, a reserved event type), immutable
  (UPDATE, DELETE and TRUNCATE refused for every role), app-readable, and
  refuses a human operator, a platform role node, an OAuth principal or an
  agent client's key, an operator, and a retired-linked agent. It snapshots
  the agent's key at registration, and `agents_refuse_registered_system_key`
  refuses that key to every OTHER agent on every path, so even a binary built
  before this file cannot re-create the identity after a rotation (it fails
  closed). `human_operators_refuse_system_agent` keeps a registered system
  agent from later becoming a human, and
  `operator_links_refuse_retired_system_agent` from later being given a
  RETIRED operator link by any definer (permanent, so it could never be bound;
  the bulk legacy-author tie refuses as a whole, and `epigraph-operator
  link-legacy-authors` excludes registered system agents itself). The guards
  take the operator-link advisory lock, so a registration and a concurrent
  link or human registration of one agent serialize; a registration under
  REPEATABLE READ is refused. The resolvers read the registry first: a
  row wins, always; no row on an ARMED database (122) refuses before writing;
  no row on an unarmed database keeps the old key lookup. Author-name paths
  and `POST /agents` refuse the legacy key and any author resolving to a
  registered agent. Slot from the drain register (145-147 assigned
  elsewhere); checked before claiming: no open PR branch carries a 145-159
  migration. Sets `lock_timeout = '3s'`. Pinned by
  `epigraph-db/tests/system_agent_registry.rs`,
  `schema_contract.rs::migration_148_system_agent_registry_keeps_owner_grants_and_acl`,
  `app_role_table_lockdown.rs` (`CLOSED`), `rls_enforcement.rs` (the reserved
  event policy), `tenancy_backfill.rs::DEFERRED_DEFINER_FUNCTIONS` and
  `epigraph-mcp/tests/system_agent_registry_resolver.rs`. **Deploy order:**
  migrate 148 before the binaries that read it (they fail closed without
  it: workflow ingest, REST policy challenges, document and spine ingest with
  authors, and provenance with authors all refuse); every deployed copy of the API and MCP binaries, including any
  container image that embeds the stdio MCP server, at >=148 BEFORE a
  registered agent's key is rotated (an older copy now fails closed on its
  first workflow write instead of splitting); register the system agent
  (`epigraph-operator register-system-agent`, its own committed transaction)
  BEFORE rotating its key and BEFORE arming 122. **Relative to 145-147:** 148
  (and 149) reach shared databases first; the owners of 145-147 renumber them
  above the highest applied version before they land ("Why 107–109"). A
  logical restore loads `system_agents` with `--disable-triggers`. Undo is in
  the file's header. **Validated on a throwaway database when written.**
- **149**: public `author_binding_allowlist` — a third way for a writing agent
  to be bound (122): the agent of an OAuth client NAMED on the
  maintenance-only registry `author_binding_clients`, bound to the registered
  human operator its row names, while every read-time condition holds (row
  not revoked; client `active`, `service` or `agent`, still on its pinned
  agent and that agent's only non-revoked client; the agent neither human,
  linked, an operator of agents nor a registered system agent; the operator a
  live registered human that is not itself linked). Read only by
  `epigraph_author_binding` (a third label, `client_allowlist`) and
  `epigraph_human_of`, both re-bodied (`CREATE OR REPLACE`, same signature,
  owner and ACL re-asserted); no 122/123 check body changes, and nothing on the
  token, bearer, viewer or webhook path reads the registry, so the client's
  agent keeps minting and is never "operated". Written only through two
  maintenance-only audited definers (`platform.` events); guard triggers hold a
  direct write to the same rules, the only change is a final revoke, and no
  session deletes a row. A new operator link of an allowlisted agent is
  refused while its client is not revoked. No row is seeded. The
  `system_agents` read is SOFT (`to_regclass` in plpgsql), so this file applies
  and reads correctly with or without the system-agent registry, in either
  undo order. Sets `lock_timeout = '3s'`. Behaviour in
  `epigraph-db/tests/author_binding_allowlist.rs`; owners and grants pinned by
  `schema_contract.rs::migration_149_author_binding_allowlist_definers_are_owned_and_granted`,
  `app_role_table_lockdown.rs` (`CLOSED` and `NO_WRITE`) and
  `tenancy_backfill.rs` (8 definers at 149, 3 grant entries). Undo:
  `docs/runbooks/149-undo.sql` (restores 122's two bodies first; records one
  `platform.author_binding_allowlist_dropped` event). Checked before claiming: no
  open PR branch and no remote branch carries a `149`. **Deploy order:** with
  (or before) the binaries that call its definers or compare its label (the
  operator CLI, the MCP signer gate); an older binary is harmless while the
  registry is empty. Rows are added only after the binaries and before the
  database is armed. Merge AND deploy after the system-agent registry (148):
  sqlx applies a later-merged 148 after 149, and until 148's `system_agents`
  exists the soft read finds no table, so the "not a registered system agent"
  conjunct is absent and a client whose agent is the public-constant
  workflow-ingest identity is kept off the allowlist only by the operator's
  care (the allow command's agent-client warning). **Validated on a throwaway
  database when written.**
  **Correction (2026-11-23, backlog 38d9dc79).** Two sentences above, and the
  same two in the applied file's header, are no longer true. The `.sql` file
  is not edited (it is applied; a changed checksum breaks deploy).
  - "Nothing on the token, bearer, viewer or webhook path reads the
    registry" is false. The bearer layers (REST `bearer_auth_middleware`
    and `optional_bearer_auth_middleware`, and MCP `call_tool`) read it on
    every request that carries a delegated run token (`dlg`), and the
    run-token grant reads it before it mints one. Both go through
    `AgentRepository::delegated_principal_pool`, which calls
    `epigraph_author_binding` and `epigraph_human_of`. The viewer can reach
    it for any principal: `Viewer::resolve` reads
    `epigraph_live_memberships`, which calls `epigraph_human_of` for
    team-group rows (since 164) and reads `author_binding_clients` directly
    for personal-group rows (since 235). Webhook delivery
    resolves its subscriber through `Viewer::resolve`, so it reads it too.
    The mint's operated-agent refusal (`refuse_operated_agent`) still does
    not consult it.
  - "Read only by `epigraph_author_binding` and `epigraph_human_of`" is
    false too. The readers below are what a grep for
    `author_binding_clients` and `epigraph_allowlisted_operator` under
    `migrations/` and `crates/` found on 2026-11-23. The list is not a
    maintained register: repeat that grep for the current set.
    - Read the table directly: 165's `epigraph_group_role_roster`
      (maintenance sessions only), 199's `epigraph_operator_bound_at`,
      208's `epigraph_countersign_authorship`, and 235's
      `epigraph_team_group_remove_member` and `epigraph_live_memberships`.
    - On the request path, on the caller's own connection (149 grants
      `epigraph_app` SELECT on the table): the agent card's operator field,
      `epigraph-db` `repos/agent_lookup.rs::operator_binding_sql`, read by
      `AgentLookupRepository::find` and `card`, so by MCP `find_agent` and
      `get_agent` and the REST agent search.
    - Call 149's `epigraph_allowlisted_operator`: role derivation
      (`epigraph_role_derived_memberships`, 165, rewritten in 179 and 195,
      which the viewer reaches through `epigraph_live_memberships`) and
      207's `epigraph_bug_report_gate`.
  Behaviour is pinned by `epigraph-api/tests/delegated_run_token_viewer.rs`,
  `epigraph-mcp/tests/delegated_run_token_viewer.rs`,
  `epigraph-db/tests/delegated_principal.rs` and
  `epigraph-db/tests/personal_group_allowlisted_writer.rs`.
- **150**: public `drop_uq_claims_content_hash_agent` (drain U044, backlog
  00f1a517) — `ALTER TABLE claims DROP CONSTRAINT IF EXISTS
  uq_claims_content_hash_agent`, so every database matches the long-lived one
  (see "Known schema drift" above). The `(content_hash, agent_id)` dedup is
  the application's advisory lock from the same PR. A no-op on the long-lived
  database; cannot fail on data. Slot from the drain register (147 released);
  checked before claiming: no open PR branch carries a `150`. Sets
  `lock_timeout = '3s'`. Its effect is pinned by
  `claim_repo_helpers.rs::migrated_claims_carry_no_full_content_hash_agent_unique`;
  the lock that replaces it by `epigraph-db/tests/claim_repo_helpers.rs`
  (`the_dedup_race_is_serialized_*`,
  `the_dedup_lock_is_held_until_the_callers_transaction_commits`) and
  `epigraph-api/tests/post_claims_dedup_409.rs`. **Deploy order:** none
  against other migrations. On a database that still HAS the constraint,
  apply it with (or after) the binaries that take the lock: before them the
  constraint is that database's only race guard. Undo is in the file's header. **Validated
  on a throwaway database when written.**
- **153**: public `armed_lineage_stays_in_group` — once the operator binding
  is armed, a non-privileged session leaves no CURRENT claim naming
  `supersedes` in a different owner group than that predecessor (`OPL02`): at
  the insert, at a re-open, and at a first `SET supersedes` on a claim that
  stays current. 074 fills only an undeclared owner from the predecessor, so a
  declared own-group successor could squat a claim the writer cannot retire
  (the world-owned corpus included) and block its custodial supersede (123's
  inherited-author rule needs "no other current successor"). Re-bodies 123's
  `epigraph_claims_require_operator_binding` (`CREATE OR REPLACE`, same
  signature, owner re-asserted; still registered at 122 in
  `tenancy_backfill.rs`); every refusal 123 makes keeps its code and text.
  Sets `lock_timeout = '3s'`. Behaviour in
  `epigraph-db/tests/armed_lineage_stays_in_group.rs`. Undo:
  `docs/runbooks/153-undo.sql` (restores 123's body; run it before
  `123-undo.sql`). Checked before claiming: no open PR branch and no remote
  branch carries a `153`. **Deploy order:** none against the binaries (the
  refusal is `OPL02`, already mapped everywhere); it may apply before or after
  any lower-numbered migration that does not re-body this function (sqlx
  applies every embedded, unapplied version in order); one that does must be
  rebased onto this body. Before arming, census the pre-existing dangling
  current successors and confirm the world group has no live writer
  (`docs/deploy.md`, migration 153, steps 3 and 4).
  **Validated on a throwaway database when written.**
- **154**: public `seed_claim_validity_frame` — seeds the canonical
  `claim_validity` frame at prod's fixed id
  `8a594393-c343-4f1a-b942-5c5b7862f792` (public, nil world group,
  `{supported, refuted, uncertain}`) with `ON CONFLICT (id) DO NOTHING`, after
  refusing (RAISE, naming it) any OTHER frame already holding the name, and
  then VERIFIES the row with that id is exactly the canonical one, RAISING
  otherwise. It never UPDATEs a row, so on prod (where the row exists since
  2026-06-15) it is a no-op. Why: `POST /claims/:id/assess` now resolves its
  default frame by this id and never creates it
  (`edge_factor::resolve_claim_validity_frame`); the by-name get-or-create let
  the first caller to name a frame `claim_validity` (`frames.name` is UNIQUE)
  refuse every later assess or receive its evidence. Adds no object, so no
  register edit. Sets `lock_timeout = '3s'`. Apply as a role that bypasses
  row security: under any other role the seed and verify of the public
  canonical row still work (077's registry policy admits public rows and
  `('public', world)`), but a NON-public name squatter is invisible to the
  pre-check and surfaces only as a bare 23505 from the INSERT. A non-prod
  database that already holds `claim_validity` under ANOTHER id RAISEs here
  by design and needs that frame resolved by hand first. Behaviour in
  `epigraph-db/tests/claim_validity_frame_seed.rs` and
  `epigraph-api/tests/assess_canonical_frame.rs`. Undo: delete the row only on
  a database where this file inserted it and nothing references it; never on
  prod. Checked before claiming: no open PR branch and no remote branch
  carries a `154`. **Deploy order:** apply before (or with) the binary that
  resolves by id; that binary refuses assess with no `frame_id` until the row
  exists. **Validated on a throwaway database when written.**
- **158**: public `maintenance_delete_frames` (drain U048, backlog 34b3175c) —
  `GRANT DELETE ON public.frames TO epigraph_maintenance`, role-guarded like
  117 section 4, and nothing else. 070 gives the maintenance role no DELETE;
  `epigraph-operator delete-frames` removes listed test/probe frames on a
  NOSUPERUSER maintenance login and failed there with "permission denied for
  table frames". The four cascade tables are emptied by their FKs' ON DELETE
  CASCADE, which runs as the child table's owner, so 158 grants no DELETE on
  them (the role already holds DELETE on `mass_functions` from 115, and none
  on `claim_frames`, `ds_combined_beliefs` or `ds_bayesian_divergence`); the
  tool's plan, `FOR UPDATE` re-plan and `pg_stat_xact_user_tables` census
  account for every cascaded row. **Effective reach:** any session acting as
  `epigraph_maintenance` (not only `delete-frames`) can now delete a frame,
  and through the cascade that also deletes the frame's rows in those three
  tables. A bare `DELETE FROM frames` on the maintenance DSN neither refuses
  nor audits; only the tool does. Row security is unchanged (115's
  `frames_delete_owner` admits a maintenance session through
  `epigraph_bypass()`). Sets `lock_timeout = '3s'`. Behaviour in
  `epigraph-cli/tests/operator_delete_frames.rs`. Undo in the file's header.
  Slot from the drain register (155-157 reserved); checked before claiming: no
  migration on main and no open PR branch carries a `158`. **Deploy order:**
  none against other migrations or the binaries (a grant; an older binary has
  no `delete-frames`). **Validated on a throwaway database when written.**
- **159**: public `community_bootstrap_maintenance_only` (drain X14, backlog
  `7cdea6f1`). Re-states 106's `epigraph_community_add_member(uuid, uuid,
  uuid)` (`CREATE OR REPLACE`, same signature; owner and grants kept, so no
  re-own and no `REVOKE`/`GRANT`) with ONE condition changed: a group that has
  NEVER had a membership row (migration 068's legacy communities) is
  bootstrapped only by a maintenance session (`epigraph_bypass()`); any other
  actor answers `'denied'`, nothing written. Before it, the first
  `groups:admin` principal to list a perspective into such a group became its
  live member and could then admit anyone. Every outcome for a maintenance
  session, and every other rule of 106 (actor, locks, `'denied_readmit'`,
  projection), is unchanged. The same condition also closes a community with
  no projected group of kind `'community'` to app sessions: under 106 it
  accepted a bare `community_members` row from any actor. A later migration
  that re-states this function must start from 159's body and keep its
  `OR NOT public.epigraph_bypass()` term. A copy of 106's body re-opens the
  bootstrap, and an out-of-order apply on a deployed database would let it
  win. Pinned as `epigraph_app` by
  `epigraph-db/tests/community_membership_integrity.rs`. Undo: re-run 106's
  `CREATE OR REPLACE FUNCTION public.epigraph_community_add_member` statement
  (re-opens the hole); it creates and changes no rows. **Deploy order:** none
  against the binaries (the refusal is the existing `'denied'` outcome, already
  mapped to 403). After it applies, a legacy community with no member stays
  closed until an operator seeds a member from a maintenance session or gives
  it an admin (PR-18). Slot 159 per the drain's slot register; 154-158 are
  claimed elsewhere. **Validated on a throwaway database when written.**
- **162**: public `agent_key_retire_closes_window`. Re-states 118's
  `epigraph_agent_key_set_status(uuid, text, text, uuid)` (`CREATE OR
  REPLACE`, same signature; owner and grant re-asserted idempotently, as 140
  does) with ONE change: both transitions (active -> rotated, anything but
  revoked -> revoked) also set `valid_until = LEAST(valid_until, now())`.
  Before it, a rotated or revoked key kept an open-ended validity window, so
  a "key valid at the claim's created_at" check would keep binding signatures
  made after the key was retired. `LEAST` ignores NULL, so an open window
  ends at the transition and an already-ended window keeps its earlier end.
  The rotate handler opens the new key's window no earlier than the returned
  `valid_until`. Pinned by `epigraph-api/tests/agent_mutation_auth_test.rs`
  (`*_closes_*_window`, `revoke_agent_key_never_reopens_or_extends_a_closed_window`)
  and, for the app role's transitions, `epigraph-db/tests/app_role_table_lockdown.rs`.
  Existing retired rows keep `valid_until` NULL (not reconstructed). Undo:
  re-run 118's `CREATE OR REPLACE FUNCTION public.epigraph_agent_key_set_status`
  block. Slot: 160 and 161 are carried by open PR branches, so 162 is the
  first number free on `main` and on every open PR branch; an apply before
  160/161 is harmless (sqlx applies a lower pending version, and neither of
  them touches this function). **Deploy order:** none against the binaries (an
  older binary ignores the returned `valid_until`). **Validated on a throwaway
  database when written.**

- **161**: public `agent_identity_lineage` (agent identity lineage design
  D2-D4, slice S1). Creates the role `epigraph_identity_attestor` NOLOGIN and
  a member of nothing (operations grants LOGIN and a password out of band; no
  migration carries one), and REFUSES to apply if the role already exists and
  `epigraph_identity_attestor_faults()` names anything (an elevated attribute,
  a membership, or another role able to act as it); where the migration
  cannot create the role, the header's section 2 lists the grants operations
  run after provisioning it; the FORCE-RLS tables `agent_prompt_blobs`
  (content-addressed zstd; UPDATE, DELETE and TRUNCATE refused for every
  role, a superuser included, short of disabling triggers),
  `agent_prompt_snapshots` (only `last_seen` moves, forward; no TRUNCATE) and
  `agent_succession` (append-only, no TRUNCATE), each readable and writable
  by a maintenance-owned definer frame only; moves `epigraph_link_operator`'s body unchanged into the
  maintenance-only invoker `epigraph_link_operator_body(uuid, uuid, jsonb)`
  (the entry point keeps its owner, ACL and edge properties); adds the
  definer `epigraph_register_agent_identity(...)`, EXECUTE-able by the
  attestor ALONE (PUBLIC, `epigraph_app` and its owner revoked), which finds
  or creates the identity (checked against its own snapshots, never against
  app-writable properties), stores the snapshot, records the succession,
  binds the signing key once (a different key while one is active is AID08)
  and inherits a LIVE-linked parent's operator, except into an unlinked
  identity already running in another group (`shared_identity`) or where the
  link body refuses (`link_refused`); the result reports `inherited`,
  `link_live` and a reason (AID03 / AID05 / AID07 / AID08 refuse and change
  nothing); adds the definer `epigraph_agent_prompt_history(uuid)` for the
  request DSN (operator or admin; AID06 otherwise), whose lineage walk is
  breadth-first, one step per member; reserves the `agent.identity_` audit
  family; guards `agent_keys` so that `signing` and `identity-legacy` rows
  are written, and their status moved, only by the attested registration or
  a maintenance session (`epigraph_agent_key_set_status` gains that gate);
  and backfills one active `identity-legacy` `agent_keys` row per existing
  agent through the re-runnable maintenance function
  `epigraph_backfill_legacy_agent_keys()`, which the cut-over (S5) runs
  again.
  Behaviour in `epigraph-db/tests/agent_identity_lineage.rs` and
  `agent_identity_repo.rs`; `operator_link.rs` pins the entry point unchanged.
  Undo is in the file's header. Slot: 160 is carried by a non-PR remote branch,
  so 161 is the first number free on `main`, on every open PR branch and on
  every remote branch. **Deploy order:** AFTER the rotate-route caller check
  (slice S0) and with a binary whose `AgentKeyRepository::get_active_key`
  reads only `signing` keys (this PR). The backfill gives every agent an
  active `identity-legacy` key, so it changes what the live list-keys and
  rotate routes see. 161's guard already refuses the application role any
  write to that key type, and to `signing` keys; the HTTP rotate and revoke
  routes therefore cannot touch either type after 161, and rotating or
  revoking one is a maintenance act. The attestor login is provisioned after
  the migration. **Validated on a throwaway database when written.**

- **163**: public `agent_key_set_status_closes_window` (agent identity
  lineage design D2, slice S2). Re-states `epigraph_agent_key_set_status`
  from 161's body (the AK02 attested-key gate included) so that both
  transitions, to `rotated` and to `revoked`, also set
  `valid_until = LEAST(valid_until, now())`: a rotated signing key then keeps
  binding, in `verify_claim`, the claims it signed while active, and binds
  nothing dated after the rotation. Owner and ACL unchanged. Pinned by
  `epigraph-mcp/tests/verify_claim_key_binding.rs`
  (`a_rotated_signing_key_still_binds_what_it_signed_before_the_rotation`).
  The rotate-route caller-check slice carries a `162` making the same window
  change to 118's body without the AK02 gate; 163 is the union and, as the
  higher number, applies last in either order, so every database converges
  on both. Undo: re-run 161's `CREATE OR REPLACE FUNCTION` block. Slot: 162 is
  carried by that slice's branch; 163 is free on `main` and on every remote
  branch. **Deploy order:** with or after 161, and after that 162 if it has
  been applied. **Validated on a throwaway database when written.**

- **164**: public `keyless_team_group_verbs`. Relaxes `groups_public_key_shape`
  (060) so a `kind = 'team'` group may carry 0 OR 32 key bytes (keyed groups
  stay valid), reserves the `group.` `security_events` family to a privileged
  session or definer frame (RESTRICTIVE insert policy
  `security_events_group_roster_privileged`, the 123/148 shape), and adds four
  SECURITY DEFINERs owned by `epigraph_maintenance`, EXECUTE revoked from
  PUBLIC and `epigraph_app` and granted to the maintenance role only:
  `epigraph_create_team_group(text, uuid, text)`,
  `epigraph_team_group_add_member(uuid, uuid, text, text)`,
  `epigraph_team_group_remove_member(uuid, uuid, text)` and
  `epigraph_team_group_set_member_role(uuid, uuid, text, text)`. A created
  group is keyless (empty `public_key`, no `group_key_epochs` row, empty
  shares, `did_key = did:epigraph:group:<id>`) and its creator and first admin
  is a registered human operator. Because a maintenance session switches off
  109's and 122's membership triggers, each verb restates the rules in its
  body, armed or not: SQLSTATE `GRP01` (an admin must be a Person), `GRP02`
  (the last live admin stays, decided under the `groups` row lock), `GRP03`
  (an operated agent is a member, at any role, only where its operator writes;
  an operator is not removed or demoted to reader under its live agents),
  `GRP04` (a member must belong to a live human operator: unbound and
  retired-linked agents are refused), `GRP05` (member verbs act only on
  active team groups in the verbs' `did:epigraph:group:` namespace) and
  `GRP06` (one active verb-made team group per normalised name; the refusal
  names the holder). `GRP02` counts only admins that are still registered
  humans, decided under a `FOR NO KEY UPDATE` lock on the `groups` row.
  Removal is a revoke; a re-add inserts a new row at the next epoch, so a
  revoked row is never revived. One `group.*` audit row per applied act, with
  the CLI's process context under `actor` (read from the transaction-local
  `epigraph.operator_actor`, via the invoker `epigraph_team_group_actor()`).
  The verbs are the ONLY writer of a verb-made group: the definer trigger
  `group_memberships_team_roster_verbs_only` (owned by maintenance) and the
  invoker triggers `groups_team_verbs_only_insert` / `_update` refuse (42501)
  every non-maintenance write to such a group's roster or row, and any new
  keyless team group, whatever principal the session is stamped as (so the
  REST remove route is refused on these groups too). It also re-states 077's
  `epigraph_live_memberships(uuid)`: a verb-made group's live row counts in a
  viewer's group set only while the member still belongs to a registered
  human operator, so a revoked allowance or registration ends claim access at
  the next resolve without a write (REST group routes that read the roster
  table directly still see the row until it is removed). Callers: `epigraph-operator create-group` and
  `group-member add|remove|set-role`. Pinned by
  `epigraph-db/tests/team_group_verbs.rs` and
  `epigraph-cli/tests/operator_team_group.rs`; registered in
  `tenancy_backfill.rs` (definer register, grant list, the invoker exemption,
  and `epigraph_live_memberships` moved out of the frozen pre-register list),
  `locked_decisions.rs` (call needles) and `rls_enforcement.rs` (the policy's
  row-only arm). Undo in the file's header. Slot: 164 is free on `main`
  (highest 163) and in every open PR; a non-PR remote branch carries 166, so
  166 is not free to take. **Deploy
  order:** none against other migrations or the binaries (new functions,
  triggers that only touch groups no binary creates, a widened CHECK, and a
  re-stated `epigraph_live_memberships` whose signature and answers for every
  existing group are unchanged). The CLI subcommands need the migration
  applied. **Deploy precondition:** confirm the deployed `groups` table
  carries 060's `groups_public_key_shape` (the re-added, looser CHECK then
  validates trivially); if it does not, count the rows the new CHECK would
  refuse before applying. **Validated on a throwaway database when written.**

- **165**: public `group_role_membership`. Group membership DERIVED from 123's
  time-windowed role assignments. Adds `group_role_bindings (group_id, role,
  member_role reader|writer, include_agents, reason, created_*, revoked_*)`:
  ENABLE+FORCE row security (read by a privileged session or a
  maintenance-owned definer frame; written by a maintenance session; no
  DELETE), the partial unique index `group_role_bindings_one_live`, and four
  triggers: `_guard_insert` (`GRB01` the role elevates or reads the audit
  trail; `GRB02` the group is personal, world, seed or not active; recorded
  live, stamped by the database), `_guard_update` (only an end, once),
  `_refuse_delete`, and `_audit` (`platform.group_role_bound` /
  `platform.group_role_unbound`). Three maintenance-only definers:
  `epigraph_define_group_role(text, text, uuid, text, boolean, text)` (a role
  node, a catalog row with `elevates`/`reads_audit` forced false, and the
  binding; `GRB03` on an existing key), `epigraph_bind_group_role(text, uuid,
  text, boolean, text)` and `epigraph_end_group_role_binding(uuid, text)`. No
  role or binding is seeded: a fresh database keeps 123's two catalog roles.
  The derivation `epigraph_role_derived_memberships(uuid, timestamptz)`
  (maintenance-owned, NOT app-executable): for each live binding, the
  principal when it holds a live assignment of the role, and (with
  `include_agents`) an agent whose ACTING live link (107's
  `epigraph_operator_actor`) or live 149 allowance names such a human.
  Re-states `epigraph_live_memberships(uuid)` as 164's body UNION the derived
  rows at `now()` (signature, result, owner and app grant unchanged), and
  123's `epigraph_require_writer_scope` (OPL02, armed only) to admit, after
  122's direct test, the WRITING PRINCIPAL's own derived `writer` membership
  (the viewer's rule, so a retired-linked or deactivated agent of a role
  holder is refused even with a forged stamp or its OPL01 valve open). 122's
  `epigraph_operator_writes_group` (the membership door, the team-group
  verbs) is NOT changed: it stays direct-only so no explicit row can outlive
  a window. `epigraph_group_role_roster(uuid, timestamptz)` (maintenance only)
  answers a group's derived members at an instant. Nothing is written for a
  derived member; a membership lapses at `valid_to` on the next viewer
  resolution (claim writes, armed: the first statement after it, at
  `clock_timestamp()`, even inside an older transaction). Callers:
  `epigraph-operator define-group-role`, `bind-group-role`,
  `end-group-role-binding`, `group-roster`; `grant-role` now reads the role
  catalog. Pinned by `epigraph-db/tests/group_role_membership.rs`,
  `schema_contract.rs::migration_165_role_membership_definers_are_owned_and_granted`
  and `epigraph-cli/tests/operator_group_role.rs`; registered in
  `tenancy_backfill.rs`, `locked_decisions.rs` (call needles, request-path
  read bans, the FORCEd set), `rls_enforcement.rs`, `elevation_arms_census.rs`,
  `app_role_table_lockdown.rs`, `epigraph_api::state::FORCE_PROTECTED_SET` and
  `docs/runbooks/079-undo.sql`. Undo in the file's header. **Deploy order:**
  after 164 (it re-states 164's `epigraph_live_memberships` body). A LATER
  migration that re-states `epigraph_live_memberships` or
  `epigraph_require_writer_scope` must start from 165's body, or the derived
  arm is silently dropped (fail-closed: role members lose the group);
  `schema_contract.rs::migration_165_derived_arms_survive_at_head` fails if
  it is. The other order is refused by 165 itself: it checks the md5 of both
  functions' current bodies against 123's and 164's and RAISEs `55000`
  (changing nothing) when another migration re-bodied either first, so an
  out-of-order apply can never drop that migration's delta. A consequence:
  any edit to 164's `epigraph_live_memberships` body or 123's writer scope
  body must update 165's expected md5. No binary change is needed for the
  derivation itself; the CLI subcommands need
  the migration applied. **Validated on a throwaway database when written.**
- **168**: public `outsider_owned_challenges` (operator rulings R-CH1 and
  R-CH1b, backlog 2f2eeaea). An OUTSIDER's challenge (a challenger that
  cannot write the claim's owning group) on a PUBLIC claim is owned by the
  outsider. Adds `challenges.writer_owned` (114's marker, default false, no
  row re-owned) and two triggers on 114's unchanged functions:
  `challenges_attach_writer` (`epigraph_attach_writer_owner()`, BEFORE INSERT)
  and `challenges_writer_owner_guard` (`epigraph_writer_owner_guard()`, 114's
  WHEN clause). Re-states `epigraph_inherit_tenancy_stmt` (114's body,
  `challenges` added to the writer-owned skip) and `epigraph_propagate_tenancy`
  (122's body plus one `IF` skipping writer-owned challenges; `challenges` is
  not in `writer_tables`, so privatizing a claim never drags an outsider's
  challenge along). Adds `challenges_claim_readable`, a RESTRICTIVE `FOR SELECT`
  policy: a challenge is readable only with its claim (R-CH1b), so the
  outsider's public row is no existence oracle for a privatized claim. Adds
  `epigraph_resolve_challenge(uuid, text, jsonb)` (ruling R-3), a
  maintenance-owned definer granted to `epigraph_app`: a writer of the
  CHALLENGED CLAIM's owning group sets a challenge's `state` (`under_review`,
  `accepted`, `rejected`), `resolved_by` (the session principal),
  `resolved_at` and `resolution_details`, and nothing else, with one
  `security_events` row (`challenges.claim_owner_resolution`) naming the
  resolver; it refuses an elevated session and a challenge its challenger
  withdrew, and answers an unreadable claim's challenge as "not found". Pinned by `epigraph-db/tests/challenge_ownership.rs`
  and `elevated_arms.rs`. Undo: drop the function, the policy and the two
  triggers, re-run 114 section 3b and 122 section 8, then drop the column.
  **Deploy order:** after 114, 115 and 122, independent of 154 and later; apply
  before a binary with the matching repo/route changes serves. **Validated on
  a throwaway database when written.**

- **180**: public `aid03_legacy_fleet_parent`. 161's AID03 refused every
  `agent_type 'human'` parent, and the pre-161 create path
  (`AgentRepository::create`, which names no `agent_type`) left every fleet
  identity at that column default, so the host's first keyed registration of
  a group's successor was refused and fell back to registering it with NO
  parent (no succession, no inherited link). Adds
  `epigraph_is_legacy_fleet_parent(uuid)` (maintenance-owned definer, no
  `epigraph_app` EXECUTE): `agent_type` exactly `'human'`, a LIVE (not
  retired) `operator_links` row naming it as the agent (attested; a retired
  link does not count, because `epigraph_link_legacy_authors` writes retired
  ownership ties in bulk for any author, and the self-writable `llm_model`
  is not read, because the host finds the parent by a legacy key anyone can
  compute and plant a row under), an
  `identity-legacy` key for its own public key (161's backfill),
  not a keyless OAuth human (`key_kind 'derived'` or the `oauth-principal`
  label), never a `human_operators` row (revoked included), and no
  `client_type 'human'` OAuth client naming it as `agent_id` (any status).
  Re-states `epigraph_register_agent_identity` from 166's body with two
  marked deltas: AID03 also accepts a parent for which that holds (161's live
  human-operator refusal still applies to every parent); and step 5b never
  copies a parent's role attachment back onto its source, i.e. when the
  row's `inherited_from` chain (detached rows included) reaches a row of the
  child, or "the parent succeeded the child" is on record (a revert to an
  earlier, possibly detached identity), counting withheld rows in the audit
  row (`role_attachments_withheld`). The cost: the reverted identity then
  holds no attachment, so 166's restriction (ROL01, may-run) no longer
  applies to it; attach the running identity by name after a revert if it
  must hold. (Amended by **195**: the reverse-pair guard is dropped, the
  chain guard kept, so a revert onto a predecessor restricts again.) Adds
  `epigraph_record_legacy_succession(child, parent, group_folder, reason)`,
  maintenance-session only and audited (`agent.identity_succession_recorded`):
  for a child the host registered parentless in that folder, with no
  succession row or display parent, a legacy parent created no later than it
  and holding no live role attachment, both live-linked to the same
  operator, it writes the `agent_succession` row and the display parent,
  and moves no link. The folder is checked first: a (child, parent) pair
  already on record in any folder, named for a folder the child also
  registered parentless in, is a repeat (`recorded = false`, nothing written;
  a shared identity runs in several folders), while a folder the child never
  ran in is refused `AID10`; a second, different parent is refused `AID10`.
  The (child, parent, folder) triple is the caller's assertion (no SQL can
  derive a folder's legacy parent): take it from the host's refusal alert. Pinned by
  `epigraph-db/tests/legacy_fleet_parent.rs`. Undo:
  `docs/runbooks/180-undo.sql` (tested: it returns the `public` catalog to
  below 180 and refuses `55000` over any registration body but 180's or
  166's). A precondition checks the md5 of 166's registration body and
  RAISEs `55000` (changing nothing) over any other body; any later edit to
  that body must update 180's expected md5, and a later migration that
  re-states the registration starts from 180's. Once the legacy operator
  links are retired, a cut-over naming a legacy parent falls back to a
  parentless registration plus an alert, and the record refuses it: record
  any skipped succession first. **Deploy order:** after 166; independent of
  179 (179 does not touch the registration, so 180's precondition holds
  either way). Run `180-undo.sql` before `166-undo.sql`. **Validated on a
  throwaway database when written.**

- **166**: public `role_attached_agents` (agent identity lineage design D6:
  role-attached agents run only while a human holds the role). Adds the
  append-only, FORCE-RLS `role_agents` (role, agent, window), written only
  by a maintenance session (`epigraph_attach_agent_to_role` /
  `epigraph_detach_agent_from_role`) or a maintenance-owned definer frame,
  each attach and detach audited `platform.role_agent_*`. An attachment
  follows the identity's registered lineage forward (`agent_succession`;
  amended by **195**: each successor's copy names its predecessor's row,
  not the new attachment), and 161's registration copies a parent's live attachments to a new child
  over every gap the child's own rows leave (re-stated with one marked step,
  5b). A SHARED successor (one that runs in another group folder) is copied
  too, fail closed, and flagged (`role_attachments_shared` on the
  registration audit row, `platform.role_agent_copied_shared` on the
  lineage path) so the host alerts every affected group (an unlinked
  shared successor stays refused, even while the role is held, until it is
  linked by hand); an attach and a
  successor's registration serialise on the registration's lock. Once
  armed, every write an application session STAMPED as an attached agent
  makes is refused `ROL01` unless every live attachment's role is held now
  (`clock_timestamp()`) by the agent's live-linked human: a statement
  trigger (`role_agent_write_check`) on every table the application role
  writes (79 on a clean migrate, plus whatever the catalog grants it when
  166 runs; on `security_events` every operation but INSERT, so an actor's
  own audit row lands), a `claims` row trigger for the claim's author (an
  UPDATE of anything but the caches the database derives from everyone's
  evidence, or a DELETE), and re-stated `epigraph_require_writer_scope`
  (165's body, its role-derived writer arm kept verbatim) and 123's
  `epigraph_require_attributable` for a claim INSERT, re-open or
  re-attribution. An agent that could be attached writes only under READ
  COMMITTED, attached or not (a stale snapshot misses an attach or an end).
  A privileged session is exempt; a retired author identity is the one
  relief. Adds `epigraph_role_agent_may_run(uuid)` for `epigraph_app`
  (epigraph-mcp's boot check) and `epigraph_identity_attestor` (the host).
  A catalog ratchet in `role_attached_agents.rs` pins the table set on a
  clean migrate and `epigraph-tenancy-backfill verify` re-measures it on a
  deployed database. STATED LIMITS (header sections 1 and 3): an UNSTAMPED
  application write (the raw-pool sites `no_unscoped_pool` counts, and
  epigraph-mcp's raw-pool writes such as `publish_event`) is not checked on
  its writer outside `claims`' author; a holder of the application DSN can
  stamp another principal, none, or change the stamp mid-statement; and the
  statement check runs once per statement. Another principal's change to
  what an attached agent's claim says (its `truth_value` included) is
  refused in that agent's gap. Needs PostgreSQL 14+ (multiranges).
  Behaviour in `epigraph-db/tests/role_attached_agents.rs` and
  `epigraph-mcp/tests/role_agent_boot_refusal.rs`. Undo:
  `docs/runbooks/166-undo.sql` (tested: it returns the whole `public`
  catalog to below 166, restoring 165's writer-scope body). Slot: 166 is
  free on `main` and on every remote branch (164 is carried by another
  branch). Depends on 123, 153, 161 and 165. A precondition checks the md5
  of the three bodies it re-states (165's writer scope, 123's attribution
  check, 161's registration) and RAISEs `55000` (changing nothing) when
  another body is in place, so applying 166 before 165, or over a later
  re-statement, cannot silently drop that migration's arm; any edit to one
  of those three bodies must update 166's expected md5.
  **Deploy order:** after 165, and the migration BEFORE any epigraph-mcp built against it
  (that binary calls `epigraph_role_agent_may_run` at boot and exits when it
  is absent), and an attached identity is attached only AFTER the host has
  registered it (otherwise its registration aborts `AID09`). Where the
  attestor login is created after this migration, add `GRANT EXECUTE ON
  FUNCTION public.epigraph_role_agent_may_run(uuid) TO
  epigraph_identity_attestor;` to 161's out-of-band recipe. **Validated on a
  throwaway database when written.**
- **169**: public `cascade_audit_reads_admin_only` (backlog 9d6f21c5 part 2,
  operator ruling R-6). Recreates `security_events_read` from 129's body
  with the own-row arm narrowed: a principal no longer reads the
  `cascade.admin_applied` / `cascade.belief_rederived` rows naming it. Those
  rows (the ones written before the agent-less `*_ids` companion rows carry
  other writers' edge and claim ids) are kept as written; instance admins /
  custodians read them through 129's standing arm (unarmed) or elevated
  (armed), and the session arms are unchanged. Pinned by
  `epigraph-db/tests/elevated_arms.rs`
  (`applied_cascade_rows_are_read_by_custodians_not_by_their_trigger`) and
  `epigraph-db/tests/admin_scope_enforcement.rs`
  (`the_169_upgrade_keeps_legacy_cascade_rows_and_its_undo_restores_the_read`).
  Undo: `docs/runbooks/169-undo.sql` (run it before `129-undo.sql`). No
  deploy order. On a database already past 169 it applies out of order
  (below the head); no later migration (170 onward) re-creates
  `security_events_read`, so the order of application does not change the
  resulting policy. **Validated on a throwaway database when written.**

- **170**: public `challenge_resolution_definer_only` (operator ruling R-13,
  backlog c6e20f43). A challenge's resolution columns (`state`, `resolved_by`,
  `resolved_at`, `resolution_details`) change only through 168's
  `epigraph_resolve_challenge`, which stamps the real caller. Adds the invoker
  guard `epigraph_challenge_resolution_guard()` (re-owned to
  `epigraph_maintenance`, registered in `tenancy_backfill.rs`'s invoker
  exemptions) on four ROW triggers: for an application session (not
  114's `epigraph_session_is_privileged_writer()`), an UPDATE may only be the
  CHALLENGER withdrawing its own UNRESOLVED challenge (`pending` /
  `under_review` -> `withdrawn`, `challenger_id` = the session principal, the
  other three columns unchanged), and an INSERT is born
  `pending` with no resolver, time or details; anything else is refused
  `CR07` (42501); `challenger_id` is the filer and fixed at filing (an
  INSERT's must be the session principal, an UPDATE may not change it), else
  `CR08` (42501); a DELETE is refused `CR09` (42501): the challenger retracts
  by withdrawing, and no binary deletes a challenge on an application session
  (the seal ceremony's delete runs on a maintenance connection). Closes the
  forged-`resolved_by` gap 168 left: the outsider
  owns its row, so 077 let it plain-UPDATE its own resolution columns. 168's
  definer passes (its maintenance-owned frame reads as privileged), so R-14
  (re-resolve, direct `pending` -> `accepted` / `rejected`, audited) is
  unchanged. Pinned by `epigraph-db/tests/challenge_ownership.rs`. Undo: drop
  the four triggers and the function. **Deploy order:** after 168; independent
  of the binaries. **Validated on a throwaway database when written.**
- **171**: public `evidence_dedup_in_application` (backlog 12b68201,
  operator ruling R-77). `ALTER TABLE evidence DROP CONSTRAINT IF EXISTS
  evidence_content_hash_claim_unique`, 001's `UNIQUE (content_hash,
  claim_id)`, so every database matches the long-lived one, which never
  carried it (only `evidence_pkey`) and holds same-owner duplicate rows. The
  key spanned owners: an evidence write whose body equalled a row another
  group holds on the same claim was refused, and the refusal confirmed that
  unreadable row and its content. The de-duplication is now the
  application's, as 150 did for claims: `EvidenceRepository` writes the row,
  reads back its owner and visibility, takes a transaction-scoped advisory
  lock on `(content_hash, claim_id, owner)` and refuses (`DuplicateKey`, a
  savepoint undoes the write) only a row with the same digest, claim, owner
  and visibility; another owner's body is never consulted. A no-op on the
  long-lived database; cannot fail on data (it builds no index). A closing DO
  block refuses (`55000`) if any unique index on `evidence` still covers both
  columns. Sets `lock_timeout = '3s'`. Pinned by
  `epigraph-db/tests/evidence_dedup_per_owner.rs` (including the race and
  `migrated_evidence_carries_no_unique_key_over_body_and_claim`),
  `epigraph-api/tests/evidence_content_oracle_test.rs` and
  `epigraph-mcp/tests/evidence_content_oracle_app_role.rs`. Section 3 gives
  evidence rows sealed before the seal wrote a digest sentinel (an
  `evidence_encryption` row exists) that per-row sentinel
  (`privatization::SEAL_EVIDENCE_DIGEST_SENTINEL`, same expression), so a
  sealed row's plaintext digest stops confirming a guessed body; unseal
  rebuilds such a row's digest as BLAKE3 of the restored body. IRREVERSIBLE
  for a sealed row whose body was NULL (external evidence): its
  writer-supplied digest stays the sentinel after unseal (count first:
  `SELECT count(*) FROM evidence_encryption`). A second DO block refuses
  (`55000`) if a sealed row is left without the sentinel. Pinned by
  `epigraph-db/tests/evidence_seal_digest_backfill.rs`. Slot 171 assigned
  by the bug-wave plan; free on `main` and in every open PR when committed.
  **Deploy order:** the matching binaries FIRST (the epigraph-api server,
  with the hosted jobs it runs, and epigraph-mcp), then 171. Against 171 an
  older binary's `ON CONFLICT (content_hash, claim_id)` in
  `record_derivation_conn` fails 42P10 (as it already does on any database
  without the key), and its other evidence writes are not de-duplicated at
  all (an identical retry adds a row, as on the long-lived database today);
  after section 3 its seal would leave the plaintext digest on rows it seals
  and its unseal would keep the sentinel on rows it restores. No seal or
  unseal may be in flight while 171 applies. The new binaries work on either
  side, but while a database still has the key a write that collides with
  another owner's row is still refused: the cross-owner refusal ends when 171
  applies, not when the binary ships. **Client-visible from the binary
  deploy** on a database without the key: a same-owner, byte-identical
  evidence write on a claim already holding that body (which stores a second
  row today) is refused as a duplicate (HTTP 400; the MCP evidence-writing
  tools answer an error and roll the whole submission back, label merges
  included). Undo is in the file's header.
  **Validated on a throwaway database when written.**
- **172**: public `refresh_rotate_pins_builtins` (backlog 1228c284).
  Re-states 140's `epigraph_refresh_token_rotate` with `SET search_path =
  pg_catalog, pg_temp` (was `pg_catalog, public`) and its `unnest(` and
  `now()` calls written `pg_catalog.`-qualified; nothing else changes. A
  `public.unnest(text[])` is an exact argument-type match and wins over
  `pg_catalog.unnest(anyarray)` whatever the path order, so 140's pin did not
  keep the call in `pg_catalog`. Owner and grant re-asserted as 140 does.
  Pinned by `schema_contract.rs::migration_140_rotate_definer_keeps_owner_grant_and_search_path`
  (reads the body at head) and
  `app_role_table_lockdown.rs::rotation_ignores_a_public_overload_of_the_builtins_it_calls`.
  A later re-statement of this function must start from 172's body. The other
  definers that call unqualified built-ins under a path including `public`
  are the same class and are not changed here. Undo: re-run 140's `CREATE OR
  REPLACE FUNCTION` block. Slot: 172 and 173 are assigned to this batch and
  are free on `main` and in every open PR. **Deploy order:** after 140; no
  binary change. **Validated on a throwaway database when written.**
- **173**: public `harvester_tables_tenancy_posture` (ruling R-66, backlog
  90d7baf0; closes 154efca2, ledger F-089-B). Brings `harvester_sources` and
  `harvester_audit_reports`, the two FK neighbours of the hand-registered
  tier-A `harvester_fragments` that neither generator finds, under tenancy
  with `harvester_fragments`'s posture: `owner_group_id` and `visibility` NOT
  NULL with no default; 062's three constraints, validated; ENABLE + FORCE
  row security; 077's `<t>_tenancy`, 115's restrictive `<t>_delete_owner`
  and `<t>_owner_immutable`. Existing rows are DERIVED, never defaulted: a
  report from its fragment, a source from its fragments when they agree on
  one pair; anything else refuses with `HVT01` and changes nothing. Before
  deriving, it also refuses (`HVT01`, nothing changed) when either table holds
  a row and the migrator cannot read every fragment (not a superuser, no
  BYPASSRLS, not a maintenance member): `harvester_fragments` is FORCEd, and
  a filtered read would derive a source from its public fragments only,
  more readable than the rest. A source
  takes 074's root `harvester_sources_require_tenancy` (declare both columns,
  or the seed escape hatch, or 23502). A report always carries its
  fragment's pair: `harvester_audit_reports_inherit_tenancy` stamps it at
  INSERT over any declaration, and
  `harvester_fragments_audit_reports_inherit_tenancy` re-stamps a fragment's
  reports whenever the fragment's own pair changes (arm (d), 089, operator
  re-own or restrict). Two new maintenance-owned definers
  (`epigraph_audit_report_inherit_tenancy`,
  `epigraph_fragment_audit_reports_follow`), registered in
  `tenancy_backfill.rs`. The two `tenancy_exempt` rows an earlier revision
  of this file added are gone (the registry is back to 069's twelve). Grants
  are unchanged: the application role reads both tables and writes neither
  (118 section 6). No elevated read arm (126) is added, so a custodian's
  elevated session reads these rows only where tenancy admits; both are on
  `elevation_arms_census.rs`'s excluded list with that reason. Pinned by
  `harvester_tenancy.rs` (as `epigraph_app`, with `harvester_fragments` as
  the control: a non-member cannot read another group's row in either
  table, a member can, public rows stay readable; the 172 -> 173 derivation
  and refusal on seeded rows, and the refusal of a migrator that reads only
  some fragments; the write side; a report follows its fragment when a claim
  is narrowed and when the fragment is re-owned) and by
  `tenancy_coverage.rs::the_harvester_neighbours_carry_the_fragment_row_security`
  (policy expressions compared with `harvester_fragments`'s own). Registered
  in every FORCE list (`epigraph_api::state::FORCE_PROTECTED_SET`,
  `locked_decisions.rs`, `rls_enforcement.rs`, `docs/runbooks/079-undo.sql`).
  Its three triggers are a boot-check tier
  (`epigraph_api::state::TENANCY_TRIGGERS_173`), required once either of its
  two functions exists, so a dropped one refuses to serve
  (`tenancy_trigger_boot_refusal.rs`).
  REWRITTEN IN PLACE: the earlier revision only declared the two tables
  exempt and was never applied to a deployed database; a throwaway database
  that applied it fails the checksum and must be recreated, not repaired.
  Undo: the steps in the file's header (drop the triggers, policies, guards,
  constraints, columns and the two functions; remove the two names from
  `079-undo.sql`). Slot: see 172. **Deploy order:** apply 173 before, or
  with, the API binary carrying the two names in `FORCE_PROTECTED_SET`; that
  binary refuses to serve on a database where the two tables exist but are
  not FORCEd (partial FORCE). An older binary on a migrated database is
  unaffected. Any external writer of either table must declare a source's
  tenancy from 173 on. **Validated on a throwaway database when written.**
- **174**: public `refresh_chain_issuing_app` (backlog 7a2111e6, U002
  follow-up). Adds `refresh_tokens.issued_to_client_id` (the connector app an
  authorization-code chain was issued to; no foreign key, read as "not
  active" when the app cannot be found), granted to `epigraph_app` as a
  column SELECT. A `BEFORE INSERT` trigger,
  `refresh_tokens_inherit_issuing_app` (SECURITY INVOKER), gives a rotated
  successor its family's app, with a partial index over the bound rows for
  the lookup. `epigraph_refresh_token_rotate` is NOT restated, so 174
  commutes with any migration that restates it (172 included). Adds
  `epigraph_refresh_token_revoke_client_app(uuid, uuid)`, a SECURITY INVOKER
  operator revoke keyed by (per-user client, app), EXECUTE for
  `epigraph_maintenance` only. Both functions pin `search_path = pg_catalog,
  pg_temp`. Pinned by `epigraph-api/tests/oauth_refresh_hardening.rs` (app
  role end to end, including a bound chain rotated twice before its app is
  suspended; the revoke run as the maintenance role). Existing chains stay
  unbound (NULL). Undo is in the file's header. **Deploy order:** before the
  API binary built against it (without the column, every refresh-token mint
  and every refresh fails). **Validated on a throwaway database when written.**

- **175**: public `edge_relationship_canonical_spelling` (backlog 3ce5e00c,
  U014 PR-2). The schema half of one lower-case spelling for the case-folded
  relationships `supports` / `contradicts` / `corroborates` / `refutes`
  (writers store `canonical_relationship`; readers match
  `relationship_spellings`). Re-states 011's `edge_to_factor_type` verbatim
  plus `corroborates` (evidential_support 0.85/0.85) and `refutes`
  (mutual_exclusion), so a lower-case claim/claim edge of either gets the
  factor its upper-case spelling always got (new MCP `link_epistemic`
  `corroborates` / `refutes` edges now get one too). Rebuilds 090's
  `edges_symmetric_relationship_uniq` keyed and filtered on
  `lower(relationship)`, so a legacy matcher `CORROBORATES` and a new matcher
  `corroborates` over one pair are one key. Pinned by
  `epigraph-db/tests/edge_relationship_canonical_write.rs`. Existing rows are
  NOT rewritten here: the fold is the operator runbook
  `docs/runbooks/edge-relationship-casefold.sql` (backup table, undo in
  `edge-relationship-casefold-undo.sql`), run after this migration. **Deploy
  order (binding):** epigraph-api first (only it applies migrations), THEN
  epigraph-mcp / epigraph-jobs / `decompose_claims`, THEN the operator fold. A
  matcher binary running against a database without 175 writes `corroborates`
  edges that get no factor (AFTER INSERT trigger, no backfill) and fall outside
  090's index; see the file header. **Deploy precondition:** the census in the
  file header (expected zero rows). Undo:
  re-run 011's function body and 090's index statement. **Validated on a
  throwaway database when written.**
- **176**: public `caller_refusal_codes` (backlog e2c22c7c, operator ruling
  R-25). Re-states twelve functions from their latest definitions so that the
  designed refusals in functions an application session runs on a caller's
  write (EXECUTE-able by `epigraph_app`, or triggers on tables it may write)
  open with a refusal code, which PR #686's fail-closed MCP `internal_error`
  passes and the shared HTTP mapper maps (`epigraph_db::CALLER_REFUSAL_CODES`)
  to a 4xx carrying the message:
  `AAR01`-`AAR11` (`epigraph_admin_act_args`), `AAR12`
  (`epigraph_propose_admin_act`), `TEN01` (`epigraph_owner_immutable_guard`),
  `TEN02` (`epigraph_writer_owner_guard`), `GRM01`-`GRM06` (108, 109 and 164's
  guards on `groups` and `group_memberships`), `PRV01`
  (`epigraph_no_public_sealed`) and `AGK01`
  (`epigraph_agents_refuse_registered_system_key`, whose system role moves to
  DETAIL). Reach when written: AGK01 through `POST /api/v1/agents` and the MCP
  document ingest (it answered the generic error before 176); AAR01-AAR12
  through propose-admin-act (already relayed as text); the TEN, GRM and PRV
  arms are reached by no shipped route or tool and are coded for a later
  path that does. Only RAISE statements change, each keeping its SQLSTATE; owner,
  ACL, SECURITY mode, search_path and volatility are kept by CREATE OR
  REPLACE. Pinned by `epigraph-db/tests/caller_refusal_codes_restatement.rs`
  (a database before 176 against the same database at 176) and the refusal
  tests `epigraph-api/tests/caller_refusal_codes_http.rs` and
  `epigraph-mcp/tests/caller_refusal_codes_mcp.rs` (AGK01 through the real
  route and tool; the others through the mappers). The header lists what is
  deliberately NOT coded and why. Undo: re-run each function's latest prior
  definition (named in the file). **Deploy order:** after 168 (every body it
  starts from is at or below 168). A LATER migration that re-states one of
  these functions must start from 176's body or it drops the code. **Validated
  on a throwaway database when written.**
- **179**: public `role_binding_attached_agents`. A third mode for 165's
  role bindings: the role HOLDER plus the agents ATTACHED to the role (166's
  `role_agents`) only. Adds `group_role_bindings.attached_agents boolean NOT
  NULL DEFAULT false` and the CHECK `group_role_bindings_one_agent_mode`
  (never together with `include_agents`); existing bindings keep 165's
  meaning, no backfill. Modes: `holder_only` (both false),
  `registered_agents` (165's `include_agents`), `attached_agents`. In the
  attached mode an agent is a member while it has a live, undetached
  attachment to the BOUND role AND its own human (165's agent arm: acting
  live link or live client allowance) holds a live assignment of the role;
  an agent registered to the holder but not attached, and an agent attached
  while another human holds the role, are not members (the same rule as
  166's `ROL01`). Which attachments count: an operator's own attachment
  (`inherited_from` NULL) as it is; a SUCCESSION COPY (166's registration
  step 5b or its attach-time lineage follow) only for an agent that runs in
  ONE group folder (`agent_prompt_snapshots`) which the identity the operator
  attached (the root of the `inherited_from` chain) also runs in. So a
  same-folder successor (a prompt or model change) keeps the group, while a
  SHARED successor (166 copies to those too, flagged `shared_identity`), a
  successor registered in another folder, and copies of their copies admit
  nothing. This overturns 166's "a copy never grants" premise for this mode
  only; 166 itself is unchanged (every copy still refuses under `ROL01`). A
  copy also counts only while EVERY row of its `inherited_from` chain, the
  root included, is un-detached and inside its window: detaching the
  attached identity revokes every successor copied from it, and a revert to
  a detached identity (registered again with its successor as parent)
  regains nothing. Re-attaching the root does not bring back a successor
  whose old copy still covers the window (166 copies into gaps only): detach
  that copy and attach the running identity itself. Re-states `epigraph_role_derived_memberships` (165's body
  plus the attached arm; the viewer set, the writer scope and the roster all
  ask it, none is re-stated), `epigraph_group_role_bindings_guard_update`
  (the mode joins the immutable tuple) and `epigraph_group_role_bindings_audit`
  (the row names `attached_agents` and `agent_mode`). Adds mode-taking
  overloads `epigraph_bind_group_role(text, uuid, text, text, text)` and
  `epigraph_define_group_role(text, text, uuid, text, text, text)`
  (maintenance only, not app-executable; unknown mode `22023`); 165's
  boolean signatures are unchanged. Callers cast the mode argument
  (`$4::text` / `$4::boolean`): a client caching statements by SQL text
  otherwise reuses one overload's statement for the other. GRB01 is NOT
  relaxed (an elevating or audit-reading role is bound in no mode). CLI:
  `define-group-role` / `bind-group-role --agent-mode MODE`. Pinned by
  `epigraph-db/tests/group_role_membership.rs` (the 179 section),
  `schema_contract.rs::migration_179_attached_mode_definers_are_owned_and_granted`
  and `::migration_179_attached_arm_survives_at_head`, and
  `epigraph-cli/tests/operator_group_role.rs`. Undo in the file's header. A
  precondition checks the md5 of the three 165 bodies it re-states and
  RAISEs `55000` (changing nothing) over any other body; a LATER re-statement
  of the derivation must start from 179's body (the head pin fails
  otherwise). Slot: 170-178 are carried or reserved by other in-flight work.
  Amended by **195** (a detach is sticky per identity and cuts off the
  lineage below it: no copy admits an identity holding a detached row for
  the role, or descending from one through identities with no live
  attachment made by name, nor anything copied through a copy such an
  identity holds).
  **Deploy order:** after 165 and 166; before any operator CLI call with
  `--agent-mode attached_agents` (the other modes work without it).
- **181**: public `group_admin_reseal_mark` (backlog 323773fe, ruling
  R-56). One SECURITY DEFINER, `epigraph_mark_group_reseal_required(p_group
  uuid) RETURNS void`, that writes only `groups.reseal_required_at =
  COALESCE(reseal_required_at, now())` on that one row. It admits a caller
  whose session principal is a live admin of the group
  (`epigraph_is_group_admin`), or a privileged session (which can already
  write the column directly); an ELEVATED session gets `GRA03` / 42501 first
  (126's `groups_elevated_no_update` is an `epigraph_app` policy and does not
  apply inside the maintenance-owned frame, so the definer refuses it itself,
  as 168's CR05 does), anyone else gets `GRA01` / 42501, and an UPDATE that
  matched no row gets `GRA02` / 42501. Path pinned as 172
  (`pg_catalog, pg_temp`, built-ins qualified); owner
  `epigraph_maintenance`; EXECUTE revoked from PUBLIC and granted to
  `epigraph_app`. `GroupMembershipRepository::revoke_member_unless_last_admin_conn`
  calls it under the roster lock and before the guarded revoke, so a group
  admin who did not create the group can remove a member (before this,
  `groups_tenancy`'s creator-only WITH CHECK refused the mark and the whole
  removal). Pinned by `group_reseal_mark.rs` (direct calls on the application
  role, catalog shape), `elevated_arms.rs` (`GRA03`) and
  `group_routes_app_role.rs`; registered in
  `tenancy_backfill.rs` (`DEFERRED_DEFINER_FUNCTIONS`, grant list). Undo:
  `DROP FUNCTION public.epigraph_mark_group_reseal_required(uuid)` with the
  repository change reverted. Slot: 181 is assigned to this batch (moved from
  179, which an open PR holds) and is free on `main` and in every open PR.
  **Deploy order:** with or after 172, and before (or with) the API binary
  that calls it. Without 181 that binary's call raises 42883 (function does
  not exist), so EVERY member removal is a 500, the creator's included. A
  grant that no-opped (role absent when 181 ran) shows on that route as a 403
  for every removal instead; `epigraph-tenancy-backfill verify` reports both
  the owner and the grant, so run it after 181.
  **Validated on a throwaway database when written.**
- **185**: public `supersede_binds_the_actor` (ruling R-85, backlog
  1a54283d). Once the operator binding is armed, the supersede act's INSERT
  (the inherited-author shape only `ClaimRepository::supersede_act_conn`
  writes, which also records the writer as the successor's `AUTHORED` act
  edge) is checked on its WRITER alone: bound (`OPL01`) and a writer of the
  owner group (`OPL02`), as before. The inherited author is no longer
  attributed to the writer's human, so a bound writer of the group may
  restate a claim whose author is bound to no human (was `OPL01`) or belongs
  to another human (was `OPL02`). 166's `ROL01` on that author is kept (a
  live role-attached author is checked, a retired identity is not). A
  re-open of an inherited successor, and every fresh claim, are still
  attributed. Re-bodies 153's `epigraph_claims_require_operator_binding`
  (`CREATE OR REPLACE`, same signature, owner re-asserted; still registered
  at 122 in `tenancy_backfill.rs`) behind an md5 precondition on 153's body
  (`55000` over any other body, nothing changed). Sets `lock_timeout =
  '3s'`. Behaviour in `epigraph-db/tests/inherited_supersede_binds_the_actor.rs`
  (with the precondition and the rollback), HTTP
  `own_claim_authority_http.rs` and MCP `own_claim_authority_app_role.rs`.
  The relief is keyed on the row's shape (a `BEFORE INSERT` trigger cannot
  see the act edge the act writes after the claim), so
  `epigraph-db/tests/inherited_successor_insert_lint.rs` pins that the only
  non-test code inserting a claim that names `supersedes` is
  `supersede_act_conn` and `evolve_step_conn` (which authors the caller).
  Undo: `docs/runbooks/185-undo.sql` (restores 153's body; run it before
  `153-undo.sql`). Slot: checked free on `main`, in every open PR, every
  remote branch and every local worktree (184 is held by an unpushed branch).
  **Deploy order:** none against the binaries (it only admits writes 153
  refused); it may apply before or after any lower-numbered migration that
  does not re-body this function.
  **Predeploy check:** `SELECT md5(prosrc) FROM pg_proc WHERE oid =
  to_regprocedure('public.epigraph_claims_require_operator_binding()')` must
  print `292b24b3dfb6b342f6f60d7868666236` (153's body). Any other value
  means 185 refuses (`55000`, nothing changed) and the migration run stops
  there, so later migrations in the same run do not apply either.
  **Validated on a throwaway database when written.**
  **Since ownership P3 (backlog 3d02368f, no migration):**
  `supersede_act_conn` no longer writes the inherited-author shape. It
  credits the successor to its writer (the stamped actor, or the calling
  admin on a borrow), so the act meets this trigger's writer branch with
  author == writer; the inherited-author relief stays in the body for any
  other INSERT of that shape until a later re-body removes it (which must
  deploy after the P3 binary). Successors written before P3 keep their
  inherited author (no backfill).


- **184**: public `mass_function_retract` (operator ruling R-79, backlog
  f8ec73b7). Retracts ONE mass function (BBA) without deleting it. Adds
  `mass_functions.retracted_at`, `retracted_by` and `retract_reason` (all
  NULL on a live row, all set on a retracted one:
  `mass_functions_retract_columns_together`, validated as it is added under
  the ADD COLUMN's ACCESS EXCLUSIVE lock: the whole migration blocks reads
  and writes of `mass_functions` for one sequential scan, so measure the row
  count before the deploy window). Adds
  `epigraph_retract_mass_function(uuid, text, uuid, uuid)`,
  a maintenance-owned definer granted to `epigraph_app`: the session
  principal retracts a row it can read when it writes the row's owning group,
  or when it presents a token client with a live `claims:admin` grant bound to
  it (111's re-check); an elevated session is refused (RT05); an unreadable
  row is "not found" like a random id; a re-retraction writes nothing and
  answers `already_retracted`; a first retraction appends one
  `security_events` row (`mass_functions.retract`) carrying the row as it
  was, and deletes the stored scoped beliefs (`ds_combined_beliefs`) of the
  row's (claim, frame) that folded it: the global scope, its own perspective
  scope and the community scopes counting that perspective (not an
  `override` row). EFFECTIVE REACH: that DELETE is why the file grants
  `DELETE ON ds_combined_beliefs TO epigraph_maintenance` (the definer's
  owner); the grant is on the role, so every maintenance-DSN session can
  delete those derived rows; no application role gains anything. Ruling
  R-103: a retracted row HOLDS its upsert key, and becomes live again only
  through `epigraph_unretract_mass_function(uuid, text, uuid, uuid)` (the same
  authority, codes and readability as the retraction; a reason is required;
  one `mass_functions.unretract` audit row; it deletes the stored scoped
  beliefs that will fold the row again; `not_retracted` writes nothing).
  Guards: no direct mark (`mass_functions_retract_guard`, RT06) and no INSERT
  that arrives retracted (`mass_functions_retract_insert_guard`, RT06), both
  passed by a privileged session and a maintenance-owned definer frame; no
  change to a retracted row's assessment (masses, conflict_k,
  combination_method, source_strength, locality_tag, evidence_id, created_at)
  in any session or frame (`mass_functions_retracted_rewrite_guard`, RT07,
  42501), so a write to its key (the repository upsert, which never touches
  the retract columns) is refused and changes nothing; and no clear outside
  the un-retract definer in any session (`mass_functions_unretract_guard`,
  RT06: the clear needs the maintenance role AND the definer's
  transaction-local `epigraph.mf_unretract_id` naming the row). Every fold
  and belief reader excludes a retracted row (`not_retracted_predicate`,
  pinned by `epigraph-db/tests/bba_retract_read_lint.rs`).
  Pinned by `epigraph-db/tests/bba_retract.rs` and
  `bba_retract_elevated.rs`. Undo: in the file header. **Deploy order:**
  after 114 and 126; apply BEFORE a binary with the matching readers serves
  (they name `retracted_at`). **Validated on a throwaway database when
  written.**
- **186**: public `maintenance_delete_retention` —
  `GRANT DELETE ON public.recall_events, public.events TO epigraph_maintenance`,
  role-guarded like 158, and nothing else. The retention job
  `prune_recall_events` runs through `MaintenancePool` (an application-role
  DELETE on the FORCE-RLS `recall_events` matches zero rows), but 070 gave the
  maintenance role no DELETE, so on a NOSUPERUSER maintenance login its dry
  run worked and its real run failed with "permission denied for table
  recall_events". The two tables are exactly the job's two DELETE targets;
  neither is an FK target, and `events_cascade_edges` (an INVOKER trigger)
  deletes from `edges`, where the role already holds DELETE (115). The role
  already held SELECT, INSERT and UPDATE on both (070); row security is
  unchanged. **Effective reach:** any session acting as
  `epigraph_maintenance` can delete any row of either table; the age and
  telemetry-type filters are the job's. A telemetry-only definer is the
  follow-up if `events` is ever closed to the application role's own DELETE
  (allowlisted today in `app_role_table_lockdown.rs`); the file header says
  why it is not done here. Sets `lock_timeout = '3s'`. Behaviour in
  `epigraph-cli/tests/prune_recall_events_maintenance.rs`. Undo in the file
  header. Checked before claiming: no migration on main, open PR, origin
  branch or local worktree carries a `186`. **Deploy order:** none against
  other migrations or the binaries (a grant; the shipped job already issues
  both statements). **Validated on a throwaway database when written.**
- **188**: public `revoke_app_client_approve` (backlog ca3968f6).
  `REVOKE EXECUTE ON FUNCTION public.epigraph_oauth_client_approve(uuid,
  text[], uuid) FROM epigraph_app`, role-guarded, and nothing else. 118 granted
  it for the REST admin approval, but the definer writes the caller's
  `granted_scopes` verbatim and the `clients:admin` / admin-only-scope checks
  live in the route, so any application session could activate a pending
  client with any scope set. Approval is now a maintenance act: a maintenance
  session calls the definer (still audited, `oauth.client_approved`), and
  `POST /api/v1/admin/clients/:id/approve` answers 501 MOVED after its own
  refusals (D9: a request unit holds no maintenance connection). The body,
  owner and `search_path` pin are untouched (no CREATE OR REPLACE); 122's
  reactivation guard stays. Pinned by
  `epigraph-db/tests/app_role_table_lockdown.rs::the_app_role_cannot_approve_an_oauth_client`
  and `epigraph-api/tests/admin_scope_mint.rs::approval_refuses_admin_scopes_and_otherwise_answers_moved`.
  Sets `lock_timeout = '3s'`. Undo in the file header. **Deploy order:**
  with or after the binary that answers the route 501 (an older binary with
  188 applied answers it 500). **Validated on a throwaway database when
  written.**
- **189**: public `events_app_append_only` (backlog 796c55aa).
  `REVOKE UPDATE, DELETE, TRUNCATE ON public.events FROM epigraph_app`,
  role-guarded, and nothing else: the application role keeps SELECT and
  INSERT (the event bus and best-effort publishes). TRUNCATE was never held
  (077 grants the four DML privileges only) and is revoked as defence in depth.
  `events` has no row security, so before this any application session could
  delete or rewrite a provenance event (`claim.created`, ...), and each delete
  also removed the edges naming it through `events_cascade_edges` (INVOKER).
  Every writer was enumerated (file header): the only DELETE is the telemetry
  prune, which runs on a maintenance login through 186's maintenance DELETE,
  which this file leaves intact and does not re-grant; the only UPDATE is
  `AgentRepository::delete`'s `actor_id` detach, which already deleted nothing
  on the application role (`agents` has no DELETE policy) and now refuses with
  42501. Removes `("events", OPERATIONAL)` from
  `app_role_table_lockdown.rs::ALLOWLIST`. **Deferred:** 186's suggested
  type-restricted prune definer (replacing the maintenance role's table-wide
  DELETE on `events`) is not added here; the maintenance role can still delete
  or rewrite any `events` row (follow-up, file header). Pinned by
  `app_role_table_lockdown.rs::the_app_role_cannot_delete_or_rewrite_events`,
  `::the_maintenance_role_still_deletes_events_the_app_role_cannot` (renamed
  `::neither_role_deletes_a_provenance_event_directly` and inverted by 250), the
  allowlist ratchet, and
  `epigraph-cli/tests/prune_recall_events_maintenance.rs` (the retention job
  still prunes on a maintenance login; an application login's own DELETE on
  `events` is refused). Sets `lock_timeout = '3s'`. Undo in the file header.
  **Deploy order:** after 186 (numeric order); none against the binaries (no
  shipped request-path statement needs the revoked privileges). **Validated on
  a throwaway database when written.**
- **190**: public `definer_search_path_pg_temp_last` (backlog 368ce622).
  (1) Re-states the OAuth refresh-token and access-token revocation definers
  (`epigraph_refresh_token_on_reuse`, `_check`, `_revoke`, `_revoke_by_hash`,
  `_revoke_client` from 118, `epigraph_access_token_revoke` from 141) on 172's
  form: `SET search_path = pg_catalog, pg_temp`, built-ins written
  `pg_catalog.now()` / `pg_catalog.jsonb_build_object(`, no other byte of the
  body changed, owner and ACL kept (the file grants and revokes nothing),
  behind an md5 precondition on all six bodies (`55000`, nothing changed,
  over any other body). (2) A catalog sweep appends `, pg_temp` to the path of
  every SECURITY DEFINER function that does not list it (29 at 186, all
  `pg_catalog, public`): without it the session's temporary schema is searched
  first for relation and type names. `ALTER FUNCTION .. SET search_path`
  changes neither a body nor any other configuration entry. (3) A
  postcondition refuses if any definer still lacks a trailing `pg_temp`.
  Sets `lock_timeout = '3s'`. Pinned by
  `epigraph-db/tests/definer_search_path_ratchet.rs`: every definer pins a path
  with `pg_temp` last (no allowlist); the definers whose path still names
  `public` (197 at 190) are exactly `PUBLIC_PATH_REGISTER`, which may only
  shrink, so a NEW definer must use 172's form or be registered visibly; a
  pg_catalog-only definer names every `public` relation, type and function
  qualified; the six bodies' shape; what 190 changed (paths and the six bodies
  only), its md5 precondition and its sweep's refusal. Slot: 190 is assigned
  to this batch and is free on `main` and in every open PR. **Deploy order:**
  none against the binaries (no signature or behaviour changes); after 118
  and 141. A later `CREATE OR REPLACE` of any definer replaces its path, so it
  must pin one with `pg_temp` last. The sweep runs once, when 190 applies: a
  definer created by a migration numbered below 190 that is applied AFTER
  190 (an out-of-order apply) is not swept, so it must pin `pg_temp` last
  itself. The sweep refuses (`55000`, nothing changed) a path that lists
  `pg_temp` anywhere but last.
  **Predeploy checks:** (1) `SELECT md5(prosrc) FROM pg_proc WHERE oid =
  to_regprocedure('public.epigraph_refresh_token_revoke(uuid, text)')` must
  print `4b72ecd708b56548ca5eae0b0e9e8fbb` (and likewise for the other five,
  listed in the file); any other value means 190 refuses and the migration run
  stops there. (2) The definers the sweep will change: `SELECT
  p.oid::regprocedure, p.proconfig FROM pg_proc p WHERE p.prosecdef AND
  p.pronamespace = 'public'::regnamespace AND NOT EXISTS (SELECT 1 FROM
  unnest(p.proconfig) c WHERE c ~ '^search_path=(.*[ ,"])?pg_temp"?$')`
  is expected to list exactly the 29 `pg_catalog, public` definers the file
  header names (the six it re-states and the 23 in its UNDO); a row with
  `pg_temp` before another schema means 190 refuses. Undo: the file header
  (the six `CREATE OR REPLACE` statements only, no GRANT or REVOKE, and the
  23 named path reverts). **Validated on a throwaway database when written.**
- **191**: public `retire_operator_link` (backlog 4dec90c2). Before it no
  definer changed an `operator_links` row, the table had no UPDATE policy or
  maintenance UPDATE grant, and 122's `operator_links_audit` fired on INSERT
  only, so retiring an existing LIVE link took a raw superuser UPDATE with no
  audit row. Adds `epigraph_retire_operator_link(agent, reason,
  revoke_membership)`: SECURITY DEFINER on 172's `pg_catalog, pg_temp` path,
  owned by and EXECUTE-able by `epigraph_maintenance` only; refuses an
  elevated session (OLR02) and any non-maintenance session (OLR01, both
  42501), a blank reason (22004); takes 107's `epigraph.operator_links`
  advisory lock; returns `no_link` / `already_retired` without writing
  (idempotent); refuses while the agent holds a live writer/admin row in the
  link's operator group (OLR03, 55000) unless `revoke_membership` revokes it in
  the same act; 148's system-agent trigger refuses a registered system agent.
  Re-bodies 122's `epigraph_operator_links_audit` (md5 precondition on 122's
  body; its `public, pg_temp` path, owner and ACL kept) and re-creates its
  trigger AFTER INSERT OR UPDATE OF `retired`: every flip writes one
  `operator.link_retired` / `operator.link_unretired` row with the reason and
  `via` (the verb, or `direct`). Adds the retire-only guard
  `operator_links_retire_only` (BEFORE UPDATE, INVOKER: for every login but a
  superuser only `retired` false -> true, OLR04 / 42501 otherwise; and that
  flip only once the agent holds no live writer/admin row in the operator
  group, OLR03 / 55000, so a maintenance login's direct UPDATE meets the
  verb's precondition; the direct path is not serialised by 107's lock),
  `GRANT UPDATE (retired)` to the maintenance role, the UPDATE policy
  `operator_links_definer_retire` (`epigraph_definer_bypass()`), and the
  RESTRICTIVE `security_events_operator_link_retire_privileged` reserving both
  event types. CLI: `epigraph-operator retire-link`. Pinned by
  `epigraph-db/tests/operator_link_retire.rs`, `schema_contract.rs`
  (`migration_191_*`) and `epigraph-cli/tests/operator_retire_link.rs`. Undo in
  the file header. **Deploy order:** none against other migrations; the CLI
  verb needs 191 (42883 without it). **Validated on a throwaway database when
  written.**
- **193**: public `claim_is_compound_definer` (backlog 0dc20fad) —
  `public.epigraph_claim_is_compound(uuid) RETURNS boolean`, SECURITY
  DEFINER, owned by `epigraph_maintenance`, STABLE, `SET search_path =
  pg_catalog, pg_temp` (172's form). Its body is `claim_role::IS_COMPOUND_SQL`
  over the claims row `c`, every relation `public.`-qualified and `now()` as
  `pg_catalog.now()`, and nothing else. `MassFunctionRepository::
  cache_owner_frame_for_claim`'s compound guard calls it instead of splicing
  the predicate, so on an application session whose row security hides a
  compound's whole decomposition the compound still has no cache owner (the
  per-request refreshes of `assess` and BBA retract / un-retract no longer
  refold or vacate it). Reveals one boolean per claim id. EXECUTE revoked from
  PUBLIC, granted to `epigraph_app` and `epigraph_maintenance` (role-guarded
  like 184); registered at 193 in `tenancy_backfill.rs`
  `DEFERRED_DEFINER_FUNCTIONS` (it fails open under a non-bypassing owner).
  Body pinned to the Rust template by
  `epigraph-db/tests/claim_is_compound_definer.rs`; agreement over the role
  fixtures by `claim_role.rs::assert_one_spelling`. Undo in the file header
  (a `DROP FUNCTION`, only after rolling the binary back). Checked before
  claiming: no migration on main, open PR or origin branch carries a `193`.
  **Deploy order:** apply BEFORE a binary whose owner lookup calls the
  function serves (without it every owner lookup errors 42883); an older
  binary ignores it. **Validated on a throwaway database when written.**
- **194**: public `retracted_bba_delete_guard` (H10; operator rulings
  R-79 / R-103; SPEC section 10.1 S-1). A RETRACTED mass function is deleted
  only by the audited purge definer, including the deletes the `ON DELETE
  CASCADE` foreign keys from `claims` and `frames` perform. Adds
  `mass_function_purge_grants` (one row names one `mass_functions` id for the
  current transaction; `REVOKE ALL` from PUBLIC and `epigraph_app`;
  `epigraph_maintenance` gets SELECT, INSERT, DELETE), the helper
  `epigraph_mf_purge_granted(uuid)` (STABLE definer, executable by
  `epigraph_app`, `epigraph_maintenance` and a non-superuser owner of
  `mass_functions`, the role an FK cascade runs as), the purge definer
  `epigraph_purge_mass_functions(uuid[], text)` (maintenance only; a reason
  of 1..2000 chars; grants, deletes, clears its grants, and appends one
  `mass_functions.purge` security event carrying every deleted row whole and
  the reason), and the guard trigger `mass_functions_retracted_delete_guard`
  (`BEFORE DELETE ... FOR EACH ROW WHEN (OLD.retracted_at IS NOT NULL)`,
  SECURITY INVOKER) that refuses `SR09` (42501) any delete of a retracted row
  no grant of the current transaction names. The exception is the grant
  ONLY: no session setting and no `epigraph_definer_bypass()`, both of which
  an FK cascade started by an application session can satisfy. Re-bodies
  117's `epigraph_cascade_delete_edge_bbas(uuid[], text)` with `retracted_at
  IS NULL` on its privileged DELETE and on its owner arm's candidate select
  (so a retracted row is neither deleted nor counted toward CD02), stating
  `search_path = pg_catalog, public, pg_temp`, behind a precondition on 117's
  md5 (`39f3eacd53e7717a323759ec91b5c2c0`) and on a `proconfig` of exactly
  117's or slot 190's path (`55000` otherwise, nothing changed; 194 does not
  depend on 190). The new definers are on 172's form (`pg_catalog,
  pg_temp`, every name qualified). Claim and frame hard-deletes purge first,
  then delete (`epigraph-operator delete-frames` does). **Residual** (184's
  posture): a maintenance login can insert a grant row directly. Sets
  `lock_timeout = '3s'`. Behaviour in
  `epigraph-db/tests/mass_function_purge_guard.rs` (incl. the FK-cascade
  attack under a superuser and a NOSUPERUSER non-maintenance table owner,
  the precondition, the undo); FK actions on `claims`, `edges` and
  `mass_functions` in `epigraph-db/tests/fk_action_guard_ratchet.rs`. Undo:
  `docs/runbooks/194-undo.sql`. Checked before claiming: no migration on
  main, open PR, origin branch or local worktree carries a `194`.
  **Deploy order (binding):** only AFTER the release that keeps retracted
  rows on every privileged delete path (SPEC phase 1 K4a) is installed on
  every binary that deletes `mass_functions` on a privileged connection; the
  purge callers (`epigraph-operator delete-frames`) after the migrate.
  **Predeploy check:** `SELECT md5(prosrc), proconfig FROM pg_proc WHERE oid
  = to_regprocedure('public.epigraph_cascade_delete_edge_bbas(uuid[],
  text)')` must print 117's md5 and one of the two paths.
  **Validated on a throwaway database when written.**
- **196**: public `idx_claims_theme_current_tenancy` (backlog 57917c13,
  Atlas P3a). A `-- no-transaction` covering partial index, one `CREATE
  INDEX CONCURRENTLY IF NOT EXISTS` statement: `claims (theme_id) INCLUDE
  (visibility, owner_group_id) WHERE theme_id IS NOT NULL AND is_current`.
  It serves `ClaimThemeRepository::overview_page`, the one `GROUP BY
  theme_id` pass behind `GET /api/v1/graph/themes/overview`'s live,
  viewer-scoped member counts: every column any qual on that pass reads is
  in the index, so it can be an index-only scan on all-visible pages. The
  predicate is the bare `is_current` (the column is NOT NULL) because
  partial-index implication is proved syntactically. Registered in
  `tenancy_migration_shape.rs::INDEX_MIGRATIONS` (validity checked). No
  function, policy, grant or data change. Undo: `DROP INDEX CONCURRENTLY IF
  EXISTS public.idx_claims_theme_current_tenancy` (nothing names it). A
  failed build leaves an INVALID index; drop it and re-run (see "Recovery"
  below). Checked before claiming: `195` is held by an origin branch
  (`195_role_detach_sticky_and_revert_restricts.sql`), `197` by a sibling
  Atlas P3a unit; no migration on main or on any fetched origin branch
  carries a `196` (`git log --all -- 'migrations/196*'` is empty). **Deploy order:** any; an older binary ignores the index. Build it
  in a quiet window (see "Production window" below). **Validated on a
  throwaway database when written.**
- **197**: public `atlas_theme_layout` (Atlas P3a; backlog f9b4a488,
  2b5bd83e, 4321ae80; owner ruling A1). A shared theme and region layout,
  computed only from public current claims and public in-force edges by the
  operator CLI `atlas_layout` on the maintenance DSN. Four untenanted derived
  tables: `atlas_layout_runs` (one row per build: algo, params, the build's
  visibility epoch, counts, a SHA-256 digest of the placed theme ids),
  `atlas_layout_regions` (ordinal, label, `x`/`y`/`r`, and a `vector(1536)`
  centroid that is the normalised mean of public theme centroids),
  `atlas_layout_themes` (one position per placed theme, FK to
  `claim_themes` ON DELETE CASCADE, and a shared `rank_in_region`) and
  `atlas_layout_theme_links` (public link counts per theme pair and
  lower-cased relationship). None has a `claim_id` column or an FK to
  `claims`. Adds the one-row `atlas_layout_epoch` and the definer
  `epigraph_atlas_layout_narrowed()` (172's `pg_catalog, pg_temp` form, owned
  by `epigraph_maintenance`, EXECUTE revoked from PUBLIC), fired by the row
  triggers `claims_atlas_layout_narrowed` and `edges_atlas_layout_narrowed`
  (AFTER UPDATE, no column list, `WHEN OLD.visibility = 'public' AND
  NEW.visibility IS DISTINCT FROM 'public'`): any narrowing of a public row,
  whatever the write path, bumps the epoch in its own transaction (once per
  transaction, through a transaction-local guard, so a bulk narrowing does not
  stack one epoch row version per row), and a run is served only while its
  recorded epoch equals the current one. The
  application role keeps SELECT only on all five tables; the maintenance role
  gets SELECT, INSERT, DELETE on the four layout tables and SELECT, UPDATE on
  the epoch. Sets `lock_timeout = '3s'`. Pinned by
  `epigraph-db/tests/atlas_layout_repo.rs` (the epoch triggers, the catalog
  shape of the definer, the role grants), `epigraph-cli/tests/atlas_layout_bin.rs`
  and `epigraph-api/tests/graph_layout_route_test.rs`; registered in
  `tenancy_backfill.rs` `DEFERRED_DEFINER_FUNCTIONS`. Undo in the file
  header. Checked before claiming: 194 is the head on main; 195 is held by an
  origin branch and 196 by sibling Atlas unit U1. **Deploy order:** apply
  before a binary that serves `GET /api/v1/graph/themes/layout`; an older
  binary ignores the tables. Narrowing transactions serialise on the epoch
  row. **Validated on a throwaway database when written.**
- **199**: public `agent_prompt_snapshot_at` (backlog 48421526, a claim's
  provenance) — `public.epigraph_agent_prompt_snapshot_at(uuid, timestamptz,
  boolean) RETURNS TABLE (snapshot_id, model, prompt_hash, started_at)`,
  SECURITY DEFINER, owned by `epigraph_maintenance`, STABLE, PL/pgSQL, `SET
  search_path = pg_catalog, pg_temp` (172's form). The prompt snapshot an
  agent was running at an instant: per snapshot row the latest recorded start
  at or before it (`last_seen`, else `first_seen`), the latest such start
  winning. Gated by 161's prompt-history gate (its `v_admin` text, pinned
  equal by `epigraph-db/tests/prompt_snapshot_at_definer.rs`, plus
  `epigraph_human_of(agent, false)` against the session principal): a
  refused caller gets ZERO rows, never AID06. `p_open = true` skips the gate;
  the request server passes it from the one constant
  `epigraph_db::PROMPT_SNAPSHOT_AUDIENCE` (ruled: gated), and only for a
  claim the caller already read. Returns no file content. EXECUTE revoked
  from PUBLIC, granted to `epigraph_app` and `epigraph_maintenance`
  (role-guarded); registered at 199 in `tenancy_backfill.rs`
  `DEFERRED_DEFINER_FUNCTIONS` and in its app-grant check. Undo in the file
  header (a `DROP FUNCTION`, only after rolling the binary back). Slots 195
  (open PR) and 196-198 (reserved elsewhere) are skipped; checked before
  claiming: no migration on main, open PR, origin branch or local worktree
  carries a `199`. **Deploy order:** apply BEFORE a binary whose claim read
  calls it serves (without it every `GET /api/v1/claims/:id` and MCP
  `get_claim` errors 42883); an older binary ignores it. **Validated on a
  throwaway database when written.**

- **195**: public `role_detach_sticky_and_revert_restricts`. Four measured
  gaps in 166/179/180's handling of role attachments.
  (1) A detach was per ROW, so an identity the operator detached was
  admitted again in 179's attached mode by a later copy whose chain did not
  pass through its detached row: a multi-hop revert after the documented
  restore (attach A; B, C succeed it; detach A; restore C by name; the job
  reverts to A, parent C), 166's attach-time follow onto a reverted identity
  (attach A; B succeeds it; detach A; revert to A; restore B by name), and
  any successor registered from such a copy. (2) 166's attach-time follow
  flattened its copies (every successor's copy named the new attachment,
  however deep), so the chain walk never saw the identities in between: a
  successor of a detached identity was admitted once an ancestor was
  attached by name, and detaching an identity after an ancestor's attach
  revoked nothing the follow copied below it, while the same lineage built
  by the registration answered the other way. (3) 180's reverse-pair guard
  withheld the registration's copy from an identity that was never
  detached, so after the operator attached B by name a revert to A left A
  outside 166's restriction (ROL01, may-run) while B was held. (4) A
  detach of the identity a job runs did not cut off the job: a copy's chain
  names rows, not the identities an agent was registered from, so when the
  job reverted to an earlier identity that still held a live copy (Q
  attached by name; P, A succeed it; detach A; the job reverts to P, parent
  A) that identity kept the group, read and write, and a successor
  registered from a detached and a clean parent was admitted or not by
  which parent its copy chained through (order-dependent). Re-states
  `epigraph_role_derived_memberships` from 179's body: a succession copy
  (`inherited_from` set) admits nothing to an agent that is CUT OFF from
  the role, nor through a copy such an agent holds. An agent is cut off
  when it holds ANY detached `role_agents` row for the role, or when a
  parent recorded in `agent_succession` (a revert's included) is cut off
  and holds no live DIRECT row for the role at the instant asked. So a
  detach cuts off every identity registered below the detached one, in
  either direction of a revert and however many registrations later, up
  to the first identity on the way that the operator attached by name. Up
  to that identity the answer does not depend on the order the lineage was
  built in or on which parent a copy chains through; below it (for example
  a successor of a detached identity that was then attached by name again,
  the documented restore) the identity's own copy chain decides: out when
  it runs through the old, detached copy (registered before the detach),
  in when it names the row made by name (registered after the restore) or
  chains through a clean parent. The walk sees only recorded successions:
  a revert counts only when it is registered (the earlier identity's key
  again, naming the one it reverts from as parent), and a job's next
  identity is below the one that ran only when registered with that one
  as its parent; a job that goes back to an identity without that
  registration records no edge, and that identity keeps the group through
  a clean old copy, as does an edit or revert registered with another
  parent than the identity the group's lane ran last (a host that keys
  the parent per model). So a detach of the identity a job runs reaches
  the job's later edits and reverts only from a host that keys succession
  on the group's lane (the lane's newest identity, any model, is the
  parent of every edit or revert), and even then never an identity that
  holds a live row made by name: that row is never judged and ends the
  walk, so a job keeps the group by going back to ANY identity it can run
  that holds one, its revert registered or not (after a documented
  restore, a revert to an older identity attached by name, registered
  with the detached, restored one as parent, stays in, and so does the
  next edit from it). That is permanent, whatever the host records. What
  cuts a job off under any host, for EVERY role the group is bound to in
  attached_agents mode: list every identity the host may run for the
  group (any model, any kind of run) and the identity at the root of
  every un-detached copy they hold, and call 166's detach verb on each
  that holds an UN-DETACHED row made by name in ANY window (a
  future-dated row is not live yet, but opens with no operator act); the
  verb detaches every un-detached row the identity holds for the role.
  List on a maintenance session (`role_agents` is FORCE RLS, so an app or
  read-only session reads no row of it; an empty answer anywhere else
  means nothing). A copy
  counts only through a live row made by name at its chain's root, so
  none of them is admitted again, nor anything registered from them
  later, until the operator attaches one by name. A binding in
  registered_agents mode admits the job through its operator's role
  assignment, which no detach reaches. A lane-keyed host adds only that
  a detach of an identity the job ran also takes every identity it
  registers below that one afterwards that holds no live row made by
  name; never pick for this an identity the host also runs for another
  kind of run or another group, since the detach takes it out there too.
  A detach also reaches the
  identity that runs now when the operator detaches an OLD identity it
  descends from (a registered revert records a succession too), and the
  walk ignores when a succession or a detach was recorded, so an answer
  for a past instant can change after a later revert or detach. A DIRECT
  attachment counts
  as before wherever it sits (so attaching an identity by name re-admits
  it, a revert to an identity attached by name keeps the group through
  that row, and the documented restore still restores the running
  identity and its later successors). A copy written by hand for an agent
  with no recorded succession is judged by its chain alone. Re-states
  `epigraph_register_agent_identity` from 180's body:
  step 5b keeps 180's chain guard and drops the reverse-pair guard, so a
  revert onto a predecessor is copied and restricts like any succession
  (`role_attachments_withheld` now counts chain-guard rows only).
  Re-states `epigraph_role_agents_follow_lineage` from 166's body: the walk
  goes breadth first along `agent_succession`, and each piece of a
  successor's gap names the row of the identity it succeeded that covers it
  (the copy this walk writes for that predecessor, or the predecessor's own
  un-detached row), as step 5b does; a successor with two parents on one
  level runs through one that holds a detached row (or was reached through
  one) first, then the lowest id. Every gap of every successor is still
  copied, a detached one included, so the restriction stays (skipping a
  detached successor would leave it and its later successors
  unrestricted); the copies are one INSERT in walk order, with 166's reason
  text and shared-successor flag. Signatures, owners, ACLs and
  `search_path` unchanged; no grant. A precondition checks the md5 of
  179's derivation (`65bd0fc12e34b4172607dd2864fb7f66`), 180's registration
  (`c31ae71f307a0573716e51fe17aa5dc8`) and 166's follow
  (`f273e115ab880c9ff2cf7e2bab2f6060`) and RAISEs `55000` (changing
  nothing) over any other body; a later re-statement of any of them starts
  from 195's (derivation `1c5c6925547d6aa0d0a54e718ce6bd47`, registration
  `a792b630dd34b1ab8c36218b5cb698d1`, follow
  `f60c55756be189b751565de942d63a0a`). Rows already written are left as
  they are (the table is append-only): a copy the 166 follow flattened
  keeps naming the attachment it came from, and a detach of an identity
  in between still reaches it through the lineage walk, up to the first
  identity holding a live row made by name (below that row its chain
  decides). Pinned by
  `epigraph-db/tests/group_role_membership.rs` (the 195 sections),
  `role_attached_agents.rs::attaching_an_identity_attaches_a_shared_successor_and_flags_it_once`,
  `legacy_fleet_parent.rs` (`a_copy_onto_the_parents_own_predecessor_restricts`,
  `a_copy_whose_chain_reaches_the_child_is_withheld`, the precondition with
  the three md5s, and the undo) and
  `schema_contract.rs::migration_179_attached_arm_survives_at_head` /
  `::migration_195_registration_restricts_a_revert_at_head` /
  `::migration_195_follow_chains_its_copies_at_head`. Undo:
  `docs/runbooks/195-undo.sql` (tested: it returns the `public` catalog to
  below 195 and refuses `55000` over any body but 195's or the one it
  restores, for each of the three); run it BEFORE `180-undo.sql`, which
  refuses a 195 registration.
  Checked before claiming: no migration on main, open PR, origin branch or
  local worktree carries a `195`. **Deploy order:** after 179 and 180; no
  binary depends on it; before attaching any further identity to a role.
  **Validated on a throwaway database when written.**
- **206**: public `claim_visibility_controls`
  (`docs/tenancy/claim-visibility-controls.md`). Five SECURITY DEFINER
  functions on 172's form (`pg_catalog, pg_temp`, every name qualified),
  owned by `epigraph_maintenance`, EXECUTE revoked from PUBLIC and granted to
  `epigraph_app`: the reads `epigraph_writable_teams(uuid)` (the team groups
  an agent writes, its own writer/admin membership or its live human's) and
  `epigraph_default_group(uuid)`, which answer the same on an unstamped
  connection; and the writes `epigraph_set_default_group(uuid)`,
  `epigraph_publicize_claims(uuid[], text)` (group -> public, a live admin of
  the owning group only, sealed claims refused, incident edges re-met with
  widening allowed) and `epigraph_share_claims_with_team(uuid[], uuid, text)`
  (private -> a team the caller writes). Each write is all or nothing: it
  locks the claims it may act on, classifies them, changes nothing unless
  every id passes, raises `VIS04` (40001) if a claim changed under it, and
  writes one `security_events` row. The writes switch to `public, pg_temp`
  only around their write statements (the legacy invoker triggers they fire
  name helpers unqualified) and keep no state in a temporary relation.
  Registered in `tenancy_backfill.rs` (`DEFERRED_DEFINER_FUNCTIONS` and the
  grant register). Pinned by
  `epigraph-mcp/tests/claim_visibility_controls_app_role.rs` and
  `epigraph-api/tests/claim_visibility_http.rs` (on the application role),
  `epigraph-db/tests/definer_search_path_ratchet.rs` and
  `epigraph-db/tests/claim_visibility_controls_undo.rs`. No table, column,
  trigger, policy or index; no earlier body re-stated. Undo:
  `docs/runbooks/206-undo.sql` (tested: run twice, it returns the `public`
  catalog to below 206); it leaves the claims as they stand, the
  `agents.default_group_id` values, the audit rows and the
  `_sqlx_migrations` row. Checked before claiming: no migration on main or
  on an open PR carries a `206`. **Deploy order:** migrate before rolling
  out a binary with the visibility controls (it calls the two reads on every
  claim write that names no visibility); undo only after rolling every such
  binary back. **Validated on a throwaway database when written.**
- **209**: public `agent_default_private` (operator ruling 2026-11-12;
  `docs/tenancy/claim-visibility-controls.md` section 7). Adds
  `agents.default_private boolean NOT NULL DEFAULT false` with the CHECK
  `agents_default_private_or_group` (never set together with
  `default_group_id`), and two SECURITY DEFINER functions on 172's form,
  owned by `epigraph_maintenance`, EXECUTE revoked from PUBLIC and granted to
  `epigraph_app`: the read `epigraph_default_private(uuid)` and the write
  `epigraph_set_agent_default_group(uuid, uuid, boolean)` (a team, private,
  or clear, for the session principal itself or, as a registered live human
  operator, for an agent it holds a LIVE non-retired operator link to; VIS05
  refuses anyone else; one `agent.default_group_set` row per call attributed
  to the caller). Re-states 206's `epigraph_set_default_group(uuid)` to
  delegate to it (same signature, refusals and one audit row; it now clears
  a private default when it sets a team). Registered in `tenancy_backfill.rs`
  (`DEFERRED_DEFINER_FUNCTIONS` and the grant register). Pinned by
  `epigraph-mcp/tests/claim_visibility_controls_app_role.rs` Part D,
  `epigraph-api/tests/claim_visibility_http.rs`,
  `epigraph-cli/tests/operator_set_default_group.rs` and
  `epigraph-db/tests/agent_default_private_undo.rs`. Undo:
  `docs/runbooks/209-undo.sql` (tested: run twice, it returns the `public`
  catalog to below 209, restoring 206's setter body byte for byte); it LOSES
  every private default. Checked before claiming: no migration on main, open
  PR or origin branch carries a `209`. **Deploy order:** migrate and roll out
  the 209 binary together (a 206..208 binary ignores `default_private`), then
  set private defaults; undo only after rolling every 209 binary back.
  **Validated on a throwaway database when written.**
- **210**: public `atlas_team_layout` (Atlas W2; backlog 77f4bf09, design
  `docs/superpowers/specs/2026-11-12-atlas-nested-groups-and-subgraph-view-design.md`).
  Per-team Atlas map storage beside 197's public-only tables. A map is a team
  or community group's (`('group', T)`, read by T's members) or the public
  map (`('public', world)`, read by every session, an unstamped one
  included). Three tier-A tables, each with no-default tenancy columns,
  074's require-tenancy trigger, 115's owner guard plus a visibility guard,
  the standard `<table>_tenancy` policy (ENABLEd and FORCEd) and 115's
  restrictive `<table>_delete_owner`: `atlas_map_epochs` (per map, `n` and
  `left_n` with the `xid8` of the transaction that last bumped each),
  `atlas_map_runs` (one build of one map, unfinished until `finished_at`,
  recording the map's and the public map's four counters) and
  `atlas_map_levels` (one opaque `jsonb` document per (run, hierarchy in
  {meaning, links}, group id) with `schema_version`, `parent_group_id`,
  `theme_id` (FK to `claim_themes` ON DELETE CASCADE) and `level`; the
  primary key makes a level one probe, and a composite FK pins each level to
  its run's tenancy). The application role holds SELECT only. Staleness: the
  statement-level `claims_atlas_map_stale` (transition tables, beside 070's
  cascade) and the row-level `edges_atlas_map_stale` and
  `evidence_atlas_map_stale` (AFTER UPDATE, no column list, `WHEN` the
  signature changed) call the definer `epigraph_atlas_map_bump`: `n` for
  every key of a row's old and new signature (world for public, else the
  owner and an edge's co-owner), `left_n` for the old keys unless the row
  went public, team/community and world keys only, at most once per counter
  per map per transaction (the stored `xid8` markers, which the cascade's
  nested edge and evidence updates then find already set). All four
  functions are on 172's `pg_catalog, pg_temp` form, owned by
  `epigraph_maintenance`, EXECUTE revoked from PUBLIC. 197's epoch and
  triggers are untouched. Registered in every tier-A ratchet (the four
  FORCE-set copies, the tenancy counts, the delete census, the elevation
  census, the materialization register). Pinned by
  `epigraph-db/tests/atlas_map_repo.rs` and `atlas_map_undo.rs`. Undo:
  `docs/runbooks/210-undo.sql` (tested: run twice, it returns the `public`
  catalog to below 210); it LOSES every stored map. Checked before claiming:
  no migration on main or an open PR head carries a `210`. **Deploy order:**
  migrate before or with a binary that lists the three tables in
  `FORCE_PROTECTED_SET` (173's order); creating the `claims`, `edges` and
  `evidence` triggers needs their locks within the 3 s `lock_timeout`, so on
  a busy table it may need a rerun. Undo only after rolling back every binary
  that reads the tables. **Validated on a throwaway database when written.**
- **211**: public `bug_report_evidence_edge` (backlog 2d60f619; the Atlas
  leaf view draws stored `evidence -> claim` edges only, so every evidence
  write stores one). Redefines 207's SECURITY DEFINER
  `epigraph_submit_bug_report` with ONE added statement: after the evidence
  INSERT, a `supports` edge from that evidence row to the report's claim,
  inside a transaction-local search_path window (206's pattern; without it
  the `edges` triggers' unqualified helpers raise 42883 under the definer's
  `pg_catalog, pg_temp` path). The edge is owned like the evidence and the
  claim (the intake group, `group`), so it discloses nothing the evidence
  row does not. Owner and EXECUTE grant re-asserted as 209 does. It writes
  no data on migrate and only redefines a function body, so its order
  against `210` (another branch) does not matter. Pinned by
  `epigraph-db/tests/bug_report_intake.rs`
  (`the_reports_evidence_carries_a_private_supports_edge`) and the SQL arm
  of `epigraph-db/tests/evidence_insert_writes_claim_edge.rs`; the edge is
  registered `Unsigned` in `edge_writer_signing_ratchet.rs` (the definer
  holds no key). Undo: re-apply 207's definition of the function. Checked
  before claiming: no migration on main, open PR or origin branch carries a
  `211`. **Deploy order:** migrate with the binary of this change; an older
  binary is unaffected (the function's signature is unchanged).
  **Validated on a throwaway database when written.**
- **212**: public `sealed_row_vector_guard` (backlog f78526ad; closes the
  tenancy register's `D-SEAL-vector-column-row-guard`). Two `BEFORE UPDATE OF
  embedding, embedding_3072` triggers, `claims_refuse_sealed_vector` and
  `evidence_refuse_sealed_vector`, `WHEN (NEW.embedding IS NOT NULL OR
  NEW.embedding_3072 IS NOT NULL)`, refuse (42501) a vector on a row that has
  its OWN encryption row (`claim_encryption.claim_id`,
  `evidence_encryption.evidence_id`; never keyed on `visibility` or on an
  evidence row's parent claim). The seal's nulling, every UPDATE that names
  neither vector column and every INSERT are admitted, so a legacy sealed row
  that still carries a vector is refused only when a writer touches its
  vectors. The two functions are SECURITY DEFINER on 172's form, owned by
  `epigraph_maintenance` (guarded), EXECUTE revoked from PUBLIC: an INVOKER
  body would see the FORCEd encryption rows only for a session in the sealing
  group and fail open. Pinned by `epigraph-db/tests/sealed_row_vector_guard.rs`.
  Undo: `docs/runbooks/212-undo.sql` (drops both triggers and functions; no
  binary depends on 212). **Deploy order:** none; it can be applied before or
  after the binary. Before applying, run CLAUDE.md's `sealed_with_embedding`
  audit on both tables: a non-zero count is an existing violation that 212
  does not repair (it only stops new ones). To repair one, null BOTH vector
  columns in ONE statement (`SET embedding = NULL, embedding_3072 = NULL`, the
  seal's own form): a statement that nulls one column and leaves the other
  non-NULL still satisfies the WHEN clause and is refused, which includes
  `epigraph-embeddings`' `EmbeddingRepository::delete` (it nulls `embedding`
  only). 212 sets `lock_timeout = '3s'` (as 197 does): if it times out behind a
  long write transaction on `claims` or `evidence`, nothing was applied, and it
  can be re-run when those tables are quiet. **Validated on a throwaway
  database when written.**
- **213**: public `oauth_assertion_nonces` (backlog 950696a1, step 1). An
  agent's Ed25519 `client_credentials` assertion is now single use: the table
  `oauth_assertion_nonces(agent_public_key, nonce, expires_at, used_at)`
  (primary key `(agent_public_key, nonce)`, 32-byte key and 16-byte nonce
  CHECKs, no FK, no tenancy columns, no row security, like 141's
  `revoked_access_tokens`) and
  one SECURITY DEFINER on 172's form, owned by `epigraph_maintenance`,
  EXECUTE revoked from PUBLIC and granted to `epigraph_app`:
  `epigraph_oauth_assertion_nonce_consume(bytea, bytea, timestamptz)` answers
  `'recorded'` when it records the pair, `'replay'` when it is already
  recorded (one `INSERT .. ON CONFLICT DO NOTHING`), and `'expired'`,
  recording nothing, when the caller's expiry has already passed on the
  database clock (API host and database clocks skewed by more than the 60 s
  margin; refused 401 and logged as skew, not as a replay), raises 22023 on a malformed key or
  nonce or an expiry more than an hour ahead, and lazily prunes up to 1000
  rows past their expiry (`FOR UPDATE SKIP LOCKED`). The application role
  keeps SELECT only. The record is keyed by the public key the signature
  verified under, not by the `oauth_clients` row: an agent's `client_id` is
  its hex key as registered, and hex decoding accepts either case, so two
  rows spelling one key differently would otherwise each grant a captured
  assertion one more use. ACCEPTED BOUND: any session on the application
  DSN can call the definer with any key and nonce, so it can grow the table
  for up to an hour per row (AN03 bounds how long a row lives, not how many
  there are; each call prunes at most 1000). That DSN can already write far
  larger tables, and nonces are random, so this is not a lockout of a
  particular agent. `oauth/token.rs` calls it after the assertion's signature and
  freshness verify, on both the `client_credentials` and the refresh grant,
  keeping each nonce until the signed timestamp + 360 s (the 300 s window
  plus a 60 s skew margin). Registered in `tenancy_backfill.rs`
  (`DEFERRED_DEFINER_FUNCTIONS` and the grant register). Pinned by
  `epigraph-db/tests/app_role_table_lockdown.rs` (`CLOSED`, `NO_WRITE`,
  `assertion_nonces_are_consumed_once_through_the_definer`,
  `assertion_nonce_prune_removes_only_rows_past_their_window`) and
  `epigraph-api/tests/agent_assertion_replay.rs`. The signed message is
  unchanged (no domain or audience tag; that is step 2, a wire-format
  change). Undo: `docs/runbooks/213-undo.sql` (tested: run twice on a
  database at 213, it drops the definer, the table and its index, and the
  second run is a no-op; a captured assertion then replays for its window
  again). Slot 213
  was assigned by the 2026-11-14 backlog batch; 210 to 212 are held by other
  branches. **Deploy order:** migrate before rolling out a binary that calls
  the definer (such a binary on a database without it refuses every agent
  mint, 500); undo only after rolling every such binary back. **Validated on a
  throwaway database when written.**
- **214**: public `compromised_revoke_read_committed` (backlog c77931a7,
  2deb56fa). Re-states 200's `epigraph_revoke_passkey_compromised(uuid,
  text)` (same signature, result columns, walk, UPDATE and audit mode) with
  two changes. (a) It refuses, before any lock or read, a call outside READ
  COMMITTED (`25000`, nothing revoked): under REPEATABLE READ or
  SERIALIZABLE its walk read the snapshot taken before its lock wait and
  missed a passkey enrolled during the wait, which then stayed live. (b) It
  repeats the person-wide `FOR NO KEY UPDATE` and the walk until every
  walked passkey is locked: a passkey enrolled during the wait was walked
  but not locked, so a completion under it could commit between the walk
  and the UPDATE and stay live (attested). After 32 passes it refuses
  `40001`, nothing revoked. A precondition checks the md5 of 200's
  body (`0dfedeb8a0dc722a743fe2299baae704`) and RAISEs `55000` (changing
  nothing) over any other. `CREATE OR REPLACE` keeps 200's owner and
  grants; it stays registered at 200 in `tenancy_backfill.rs`. Pinned by
  `epigraph-db/tests/pending_admin_acts.rs`
  (`the_compromised_revoke_runs_only_under_read_committed`,
  `a_passkey_enrolled_during_the_lock_wait_is_locked_before_the_walk_ends`,
  `the_214_undo_restores_200s_compromised_revoke`). Undo:
  `docs/runbooks/214-undo.sql` (tested: run twice, it returns the `public`
  catalog to 213's; it refuses `55000` over any body but 214's or 200's);
  run it BEFORE `200-undo.sql`. Checked before claiming: no migration on
  main or an origin branch carries a `214`. **Deploy order:** no binary
  depends on it; apply whenever. If the maintenance DSN's isolation is not
  READ COMMITTED, `revoke-passkey --compromised` is refused from then on.
  **Validated on a throwaway database when written.**
- **215**: public `share_publicize_cascade` (backlog 3b505b5c and the
  scoped half of 31285392; `docs/tenancy/share-with-team.md` section 4.6).
  Re-states 206's `epigraph_publicize_claims(uuid[], text)` and
  `epigraph_share_claims_with_team(uuid[], uuid, text)` with the same
  signatures, classification, refusals and outcomes, and three more cascade
  steps in both: an edge whose endpoint is a moved claim's EVIDENCE row is
  re-met from its endpoints when its tuple was its meet (arm (d) and 206 only
  re-met claim-endpoint edges; publicize may widen it with 206's writer-scope
  rule, share never needs to); a `harvester_sources` row whose fragments all
  agree after the move takes their pair by 173's derivation rule, and one
  whose fragments disagree is left and counted (`harvester_sources_held`;
  the spec's open question 10); and every `ds_combined_beliefs` and
  `ds_bayesian_divergence` row of a moved claim is deleted as stale, as 184's
  retraction does. Grants `epigraph_maintenance` DELETE on
  `ds_bayesian_divergence` for that. The audit rows gain
  `evidence_edges_rewritten`, `harvester_sources_moved`,
  `harvester_sources_held`, `scoped_beliefs_cleared` and
  `divergence_rows_cleared`, and say `migration` 215. The claim's own cached
  belief is refolded in Rust by `epigraph_engine::visibility_act`, the one
  caller of both acts, in the same transaction. When the claim's cache-owner
  frame keeps no input the new audience may read, the cache is set to full
  ignorance even if another frame has an admissible input (an ordinary
  recompute vacates only when no frame has one). It refuses the act when the
  session cannot write a moved claim. Pinned by
  `epigraph-mcp/tests/claim_visibility_cascade_app_role.rs`,
  `epigraph-api/tests/claim_visibility_http.rs`
  (`publicize_over_http_refolds_the_belief_for_the_public`),
  `epigraph-db/tests/writer_owned_edges.rs` (the writer scope is still read
  twice by publicize and not by share) and
  `epigraph-db/tests/share_publicize_cascade_undo.rs`. Undo:
  `docs/runbooks/215-undo.sql` (tested: run twice, it returns the `public`
  catalog to below 215, restoring both 206 bodies byte for byte, and revokes
  the DELETE); it leaves the rows as 215 moved them. Checked before claiming:
  slot 215 assigned to this batch; no migration on main or an origin branch
  carries a `215`. **Deploy order:** migrate and roll out the 215 binary
  together (a 206..214 binary leaves the cached belief folded for the old
  audience; a 215 binary on a 206 body leaves the edges, sources and scoped
  folds behind). **Validated on a throwaway database when written.**
- **216**: `seed_escape_explicit_membership` (backlog 0512ca33). Migration
  074's seed escape hatch asked `pg_has_role(session_user, 'epigraph_seed',
  'MEMBER')`, which is true of EVERY superuser, so every superuser-DSN
  session stamped its undeclared rows `('public', <memberless seed group>)`
  instead of raising 23502. Adds `epigraph_session_is_seed()` (plain invoker
  SQL function, `pg_catalog, pg_temp`, PUBLIC EXECUTE kept: true only for an
  explicit `pg_auth_members` chain to `epigraph_seed` whose every edge confers
  the role, `inherit_option OR set_option`; never reads `rolsuper`; an
  ADMIN-only edge does not count; needs PostgreSQL 16) and re-states 074's
  `epigraph_claims_require_tenancy`, `epigraph_derived_require_tenancy` and
  `epigraph_root_require_tenancy` byte for byte except the seed condition (and
  the claims body's arm-4 comment). A superuser with no grant now gets 23502 on
  an undeclared claim, root row or parentless derived row. `CREATE OR REPLACE`
  keeps the bodies' owner (`epigraph_maintenance`), ACL and 074 search_path. The
  API boot probes ask the same question (`epigraph_db::repos::seed_posture`).
  **Test harness:** the `#[sqlx::test]` superuser now needs the grant;
  `epigraph-migrate` issues `GRANT epigraph_seed TO <session user>` after a
  successful run when `EPIGRAPH_MIGRATE_GRANT_SEED_TO_SELF` is set, which CI's
  `test` and `python` job env set (gates that copy the job env inherit it).
  Pinned by `epigraph-db/tests/seed_escape_explicit_membership.rs`,
  `tenancy_required.rs::the_harness_role_can_take_the_seed_escape_hatch`,
  `locked_decisions.rs::d1_the_stamping_trigger_is_the_final_form` and
  `epigraph-api/tests/seed_grant_and_boot_probes.rs`. Undo:
  `docs/runbooks/216-undo.sql` (tested: run twice, it returns every `public`
  function to its definition below 216); it RE-OPENS the defect. **Deploy
  precondition:** applying 216 turns a superuser-DSN writer's undeclared write
  from a silent seed stamp into a 23502 write failure. Before applying, measure
  `owner_group_id = '00000000-0000-0000-0000-00000000dead'` rows by
  `created_at` on EVERY table that carries one of the three triggers, not only
  074's lists (183's `workflows` and 173's `harvester_sources` carry them too,
  and later migrations may add more); build the list from the catalog with
  `SELECT DISTINCT t.tgrelid::regclass FROM pg_trigger t JOIN pg_proc p ON
  p.oid = t.tgfoid WHERE p.proname IN ('epigraph_claims_require_tenancy',
  'epigraph_derived_require_tenancy', 'epigraph_root_require_tenancy') AND
  NOT t.tgisinternal`. Recent rows name the writers still relying on the
  hatch; move those writers onto a role that declares tenancy, and confirm no
  deployed login holds a grant of `epigraph_seed` (`SELECT member::regrole FROM
  pg_auth_members WHERE roleid = 'epigraph_seed'::regrole` returns no rows).
  Never set `EPIGRAPH_MIGRATE_GRANT_SEED_TO_SELF` on a deployed migrator.
  Re-owning the rows already stamped onto the seed group is separate operator
  data work. Checked before claiming: slot 216 assigned to this batch; no
  migration on main carries a `216`. **Validated on a throwaway database when
  written.**
- **217**: public `factors_definer_writes` (backlog a2c5f714). Belief-
  propagation factors are written only by the database's own triggers and
  the maintenance cascades, never by an application statement. Re-states the
  two factor trigger functions, `auto_create_factor_from_edge()` (038's mint
  behind `edges_auto_factor`) and `deactivate_superseded_factors()` (001's
  clear behind `claims_deactivate_factors`), unchanged in meaning, as
  SECURITY DEFINER on 172's form (`search_path = pg_catalog, pg_temp`, every
  public object qualified), owned by `epigraph_maintenance`, each refusing to
  run on any table but its own (`FCT01`, 42501), with EXECUTE revoked from
  PUBLIC and `epigraph_app` (so no session can attach one to a temporary
  table of its own). Revokes INSERT, UPDATE, DELETE and TRUNCATE on
  `public.factors` from `epigraph_app` and grants back UPDATE on `frame_id`
  only (the hypothesis promote route); `factors` leaves 118's app-role table
  allowlist. Refuses (`FCT02`, 55000, nothing applied) when the database
  carries any other trigger whose function writes `factors` as a role this
  migration leaves without that write (an invoker, or a definer whose owner
  lacks INSERT/UPDATE/DELETE on it): a trigger attached outside these
  migrations, such as a legacy hand-applied one on `public.edges`, would
  otherwise abort the application's edge writes with 42501. No table,
  column, policy or index. Registered in
  `tenancy_backfill.rs` (`DEFERRED_DEFINER_FUNCTIONS`). Pinned by
  `epigraph-db/tests/factors_write_posture.rs`,
  `epigraph-db/tests/app_role_table_lockdown.rs` and
  `epigraph-db/tests/factors_definer_writes_undo.rs`. Undo:
  `docs/runbooks/217-undo.sql` (tested: run twice, it returns the functions,
  triggers and `factors` grants to below 217, both bodies byte for byte).
  Checked before claiming: no migration on main, open PR or origin branch
  carries a `217` (slot assigned by the batch orchestrator). **Deploy
  order:** none against the binary; no shipped request path writes `factors`
  except through the two triggers and the promote route's `frame_id` move.
  If it stops with `FCT02`, drop each trigger it names (or make its function
  a maintenance-owned SECURITY DEFINER) and re-run. Run
  `epigraph-tenancy-backfill verify` after migrating (it checks both
  definers' owner). **Validated on a throwaway database when written.**
- **218**: `fragment_tenancy_most_restrictive` (backlog 73ea4d4d, 77fbf3f9,
  0bf301fd; ledger F-089-A, F-089-E, F-089-F). A harvester fragment cited by
  several claims takes the MOST RESTRICTIVE of them (operator decision
  2026-09-22) instead of whichever joined row an `UPDATE … FROM` applied.
  Re-states 115's `epigraph_inherit_fragment_tenancy_stmt()` (the provenance
  stamp; same 115 gate, same sentinel-only target and world-excluded source)
  and 168's `epigraph_propagate_tenancy()` byte for byte except the
  `harvester_fragments` statement: both rank their CANDIDATE citing claims
  `group` before `public`, a real owner before a sentinel, then the lowest
  `owner_group_id`. Only a claim the firing act names is a candidate: the
  stamp ranks its own statement's rows (`newprov`, as 115 did, so an earlier
  unstamped application-session link never decides a fragment), and arm (d)
  ranks the claims its statement changed and never moves a fragment to a claim
  it did not change. Arm (d) adds one guard: when every changed citer ends
  `public`, a `group` fragment that another group-private claim still cites is
  left as it is, so publicizing one citer no longer makes the fragment public
  and does not hand it to the other citer's group. `epigraph-tenancy-backfill`'s fragment arm
  and its `verify` residual use the same order (one shared SQL fragment). Also
  REVOKEs UPDATE on `harvester_claim_provenance` from `epigraph_app` (no writer
  uses it; a re-pointed link ran no stamp), keeping INSERT, SELECT and DELETE.
  `CREATE OR REPLACE` keeps both bodies' owner and ACL; the owner is re-asserted.
  The `CASE WHEN` count, the `derived text[] := ARRAY[` literal and the
  `public.harvester_fragments` arm the operator tools parse are unchanged. The
  header records the harvester trust model (accepted 2026-09-22). Pinned by
  `epigraph-db/tests/fragment_tenancy_most_restrictive.rs` and
  `epigraph-cli/tests/backfill_idempotence.rs::a_multi_citer_fragment_takes_its_most_restrictive_claim`.
  Undo: `docs/runbooks/218-undo.sql` (tested: run twice, it returns every
  `public` function and the provenance table's ACL to below 218); it RE-OPENS
  the defects. **Not done:** a fragment already owned by a real group and
  `public` is not narrowed by the stamp or the backfill when a group-private
  claim cites it; the operator tools' node rule keeps that shape, and which
  rule wins there is an operator question (F-089-A). **Deploy:** no order
  constraint with any binary; 218 moves no row, and no tool re-stamps a
  fragment the old rule already gave a real owner (it is no longer
  sentinel-owned, so neither the stamp nor `epigraph-tenancy-backfill run
  --entity harvester-fragments` reaches it; only a move of one of its claims
  does). A `public` fragment of a real group with a group-private citer is
  still produced by a later private link, so that shape is ongoing until the
  node-rule question is ruled. Strict `verify` does not change for any row:
  its fragment residual is equivalent to the old one on sentinel-owned rows,
  the only ones it counts. Before deploying, confirm which role the external
  harvester connects as, and that it never UPDATEs `harvester_claim_provenance`.
  The trust model is not yet enforced on every path: `epigraph_app` keeps
  INSERT on that table, and arm (d) follows a linked claim whoever wrote the
  link (pre-existing; ledger F-218-A, an operator decision on revoking that
  INSERT). Checked before claiming: slot 218 assigned to this batch;
  no migration on main carries a `218`. **Validated on a throwaway database
  when written.**
- **219**: public `workflow_endpoint_tenancy` (backlog 630af617, item 3).
  A `workflow` edge endpoint contributes its own row's tenancy (183's
  `workflows.owner_group_id`, `visibility`) to the edge's meet. Re-states
  070's `epigraph_node_tenancy(uuid, text)` with a `workflow` arm and 168's
  `epigraph_propagate_tenancy()` with a `workflows` LEFT JOIN per endpoint
  (nothing else in either body changes; CREATE OR REPLACE keeps owner and
  ACL, and the owner is re-set). Re-meets, once, every edge with a
  group-private workflow endpoint under the propagation's rules (group meet
  only, never widening) and RAISEs a NOTICE with the counts by relationship
  and transition. So a group plan's `variant_of`, `AUTHORED` and `executes`
  edges (onto a public step or atom too) are the plan's group's, and an edge
  from a group plan onto another group's claim is co-owned. Adds the
  SECURITY DEFINER `epigraph_step_lineage_executors(uuid)` on 172's form
  (owned by `epigraph_maintenance`, EXECUTE revoked from PUBLIC and granted
  to `epigraph_app`): every workflow executing a step's lineage, read
  unfiltered, for the `evolve_step` authority gates, which could no longer
  see a hidden plan's `executes` edge; they check every workflow it returns
  and answer a refusal over one the caller did not find as a missing parent.
  A GUARD refuses to apply 219 unless `epigraph_node_tenancy` and
  `epigraph_propagate_tenancy` still hold 070's and 168's bodies (md5 of
  `prosrc`), so 219 never silently reverts another re-statement; the undo
  carries the same guard against 219's bodies. Registered in
  `tenancy_backfill.rs` (`DEFERRED_DEFINER_FUNCTIONS` and the grant register).
  Pinned by `epigraph-db/tests/workflow_endpoint_tenancy.rs`,
  `epigraph-db/tests/workflow_endpoint_tenancy_undo.rs`,
  `epigraph-api/tests/workflow_ingest_group_tenancy.rs` (HTTP and MCP, on the
  application role), `epigraph-api/tests/privatization_workflow_rows.rs` and
  `epigraph-cli/tests/operator_reown_workflows.rs`. Must run as the
  maintenance role or a superuser (it refuses otherwise). Undo:
  `docs/runbooks/219-undo.sql` (tested: run twice, it returns the `public`
  catalog to below 219, both bodies byte for byte); edges 219 narrowed stay
  narrowed. Checked before claiming: no migration on main re-states either
  function after 070 / 168; one change in flight also re-states the
  propagation, and the guard makes whichever lands second re-state the merged
  body. The slot was assigned to this batch. **Deploy order:** migrate
  before rolling out the 219 binary (its `evolve_step` gates call the definer); undo only after
  rolling every 219 binary back. **Validated on a throwaway database when
  written.**
- **220**: public `jobs_redelivery_count` (backlog 1320b4e3). Adds
  `jobs.redelivery_count integer NOT NULL DEFAULT 0` with the CHECK
  `jobs_redelivery_count_non_negative`. The drain's stale-job reaper
  (`PostgresJobQueue::reap_stale_jobs_counting_attempts`) resets a
  one-attempt row (`max_retries <= 1`: the privatization apply, revert and
  reseal jobs) WITHOUT counting the attempt, so it is re-delivered to its
  handler; it now bumps this counter on each such reset and fails the row with
  `REAPED_REDELIVERIES_SPENT_MESSAGE` on the reap past
  `MAX_CRASH_REDELIVERIES` (3). Before it, a one-attempt job that crashed on
  every run was re-delivered for ever. A multi-attempt row's reap still
  counts `retry_count` and leaves this column alone. No grant, policy,
  function or trigger. Pinned by
  `epigraph-jobs/tests/recover_stale_jobs_test.rs`,
  `epigraph-api/tests/drain_jobs.rs` and
  `epigraph-db/tests/jobs_redelivery_count_undo.rs`. Undo:
  `docs/runbooks/220-undo.sql` (tested: run twice, it returns the `public`
  catalog to below 220); it loses the counts and leaves rows a bounded reap
  already failed. Slot 220 was assigned to this batch; checked before
  claiming: no migration on main, open PR or origin branch carries a `220`.
  **Deploy order:** migrate before rolling out the 220 `drain_jobs` (it names
  the column; on an older schema every run fails with 42703); an older
  `drain_jobs` ignores it; undo only after rolling every 220 `drain_jobs`
  back. **Validated on a throwaway database when written.**
- **221**: public `workflow_outcome_reports` (backlog 9928b61f). One row per
  hierarchical outcome report (`report_hierarchical_outcome`, the hierarchical
  branch of `report_workflow_outcome`, `POST
  /api/v1/workflows/hierarchical/:id/outcome`), written on the report's
  caller-stamped transaction with its counters and step rows: what it said
  (`success`, `quality`, `run_label`, `outcome_details`, which used to be
  dropped), an optional `idempotency_key` (unique per workflow, reporter and
  key, `NULLS NOT DISTINCT`, partial on keyed rows) and the transport-neutral
  `result` a retry with that key is answered with. FK to `workflows` (`ON
  DELETE CASCADE`). Row security ENABLEd and FORCEd, inherited from the
  workflow row: the read and insert policies are `EXISTS` over `workflows`,
  which `workflows_read` filters; the application role holds SELECT and
  INSERT only; 126's three elevated refusals as on `workflows` (census class
  T-PLAN); 166's `role_agent_write_check` statement trigger on the table, so
  `tenancy_backfill verify` finds no app-writable table without it. Pinned by
  `epigraph-db/tests/workflow_outcome_reports_tenancy.rs`
  (on the application role), `epigraph-db/tests/elevation_arms_census.rs`,
  and the idempotency tests in `epigraph-mcp`'s `tools::workflow_hierarchical`
  and `epigraph-api`'s `routes::workflows`. Undo:
  `docs/runbooks/221-undo.sql` (drops the table and every stored report).
  **Deploy order:** migrate before rolling out a 221 binary (it writes the
  table on every hierarchical report); undo only after rolling every 221
  binary back. **Validated on a throwaway database when written.**
- **222**: public `cluster_centroids_umap_centroid` (backlog 58452334; slot
  assigned to backlog batch B38). `scripts/cluster_claims.py` stored its 32-d
  UMAP k-means centroids zero-padded into `cluster_centroids.centroid
  vector(1536)`. Adds `umap_centroid vector(32)`, backfills it from every row
  whose elements 33..1536 are zero (a row with a non-zero tail is left NULL,
  not truncated; the script refuses to load its run), drops NOT NULL on the
  legacy `centroid` (no writer after this change; kept for the undo and a later
  drop) and adds CHECK `cluster_centroids_has_a_centroid`. No index, policy,
  grant or tenancy change (not tier-A; 118's table-level grants cover the
  column). Idempotent. The header carries a read-only census. Pinned by
  `epigraph-db/tests/cluster_centroids_umap_undo.rs` and
  `tests/theme/test_cluster_centroids_umap.py`. Undo:
  `docs/runbooks/222-undo.sql` (tested: run twice, it returns the
  `cluster_centroids` catalog to below 222 and re-pads rows written after 222
  so `centroid` can be NOT NULL again); it leaves the `_sqlx_migrations` row.
  **Deploy order:** migrate before running the 222 `cluster_claims.py` (it
  writes and reads only `umap_centroid`); undo only after rolling the script
  back. **Validated on a throwaway database when written.**
- **224**: public `oauth_definers_pg_catalog_path` (backlog 368ce622, the
  family after 190's). Re-states 118's six OAuth definers
  (`epigraph_oauth_code_consume`, `_session_to_consent`, `_session_take`,
  `_client_lock_for_link`, `_client_link_agent`, `_client_approve`) on 172's
  form: `SET search_path = pg_catalog, pg_temp` (from 190's
  `pg_catalog, public, pg_temp`), with `now()`, `jsonb_build_object(` and
  `to_jsonb(` qualified `pg_catalog.` and no other byte of the 118 bodies
  changed (`_client_lock_for_link` calls no function: only its path moves).
  On the old path a `public.to_jsonb(text[])` decided the scopes the
  approval's `oauth.client_approved` audit row records, running as the
  definer's owner. Signatures, owner (`epigraph_maintenance`) and ACL
  unchanged (188's revoke on the approve definer stands); they stay
  registered at 118 in `tenancy_backfill.rs`. A precondition checks the md5
  of each 118 body and RAISEs `55000` (changing nothing) over any other.
  `PUBLIC_PATH_REGISTER` shrinks from 198 to 192. Pinned by
  `epigraph-db/tests/definer_search_path_ratchet.rs`
  (`the_oauth_family_resolves_in_pg_catalog_only`,
  `the_oauth_client_approval_ignores_a_public_overload_of_to_jsonb`,
  `migration_224_changes_only_the_oauth_family_paths_and_qualifiers`,
  `migration_224_refuses_to_apply_over_another_body`,
  `the_224_undo_restores_the_oauth_family_on_190s_path`). Undo:
  `docs/runbooks/224-undo.sql` (tested: run twice, it returns every definer
  to its state below 224; it refuses `55000` over any body but 224's or
  118's). Checked before claiming: slot 224 is this batch's assignment and no
  migration on main or an origin branch carries a `224`. **Deploy order:** no
  binary depends on it; apply whenever. **Applied to throwaway databases
- **226**: public `paper_licence` (backlog 8709d128). Adds the nullable
  `papers.licence text` (an SPDX-style identifier; NULL = unknown) with the
  CHECK `papers_licence_nonblank` (refuses an empty or padded value). The
  document ingest writers (`do_ingest_document`, `do_ingest_document_spine`)
  READ it to decide whether an evidence row may keep the verbatim source
  passage (`passage_retention_permitted`: an exact allowlist of public
  domain, CC0, CC BY and CC BY-SA SPDX ids; never NC/ND, and free text fails
  closed); otherwise the row carries the citation, a locator and the
  passage's BLAKE3 hash only. Ingest never writes the column; an operator
  sets it (a convention at 226: the application role kept UPDATE on the
  REGISTRY table `papers`; enforced since 255, which also audits each set
  through `epigraph_set_paper_licence`). `papers` carries no tenancy, so no policy
  changes. Sets `lock_timeout = '3s'`. **Scope:** evidence rows only; a
  level-2 paragraph claim's `content` still holds the paragraph text. The
  locator's byte span (a reproducible hash check) exists for Tier-1
  extractions only.
  Pinned by `epigraph-mcp/tests/ingest_evidence_passage_retention.rs`. Undo:
  `docs/runbooks/226-undo.sql` (loses every recorded licence; roll back every
  226 binary first). **Deploy order:** migrate before rolling out the 226
  binary (it reads the column on every document ingest). Stripping passages
  already stored is a separate operator data repair. **Validated on a
  throwaway database when written.**
- **227**: public `sealed_public_race_lock` (backlog e8f9c07e). Re-states
  176's `epigraph_no_public_sealed()` (the PRV01 trigger body on
  `claim_encryption`) so its read of `claims.visibility` is `FOR NO KEY UPDATE OF c`
  (the lock the seal's own `UPDATE claims` and 206's publicize pre-lock
  already take; `FOR SHARE` would deadlock two concurrent raw writers of one
  seal, which the privatization route's advisory lock otherwise serializes),
  falling back to 176's unlocked read when the locked read finds no row (so
  it never refuses less than 176). Before it, a seal and a publicize of the
  same claim could both commit under READ COMMITTED, leaving a public claim
  whose content is the seal sentinel: neither the PRV01 trigger nor 074's
  `claims_block_widening` waited on the other's uncommitted write. Now the
  seal waits on a publicize's row lock and re-reads the public row, and a
  publicize waits on the seal's row lock and 074's unchanged EXISTS then
  sees the committed ciphertext row. Guarded: refuses (55000) unless the
  live body is 176's (md5 of `prosrc`). Same owner, ACL, SECURITY INVOKER and
  PRV01 text and SQLSTATE; no table, trigger or policy changes. Pinned by
  `epigraph-db/tests/sealed_public_race.rs` (both orderings commit a public
  sealed claim at 226 and are refused at 227, for a raw `UPDATE claims` and
  for 206's `epigraph_publicize_claims`, which seal-first answers
  `refused_sealed`; every role that may write
  `claim_encryption` holds UPDATE on `claims`, which a locking read needs; a redelivered seal is still a no-op;
  a public claim hidden from the locking read is still refused; the
  app role's PRV01 refusals are the same at 226 and 227). Undo:
  `docs/runbooks/227-undo.sql` (tested: run twice, it returns the `public`
  catalog to below 227); it brings the race back. A seal's row-lock wait (and
  a 55P03 under the route's `lock_timeout`) now happens at its INSERT rather
  than its `UPDATE claims`; the pre-existing multi-claim seal/publicize
  lock-order deadlock (40P01, nothing half-written) is unchanged. Checked before claiming:
  no migration on main or on an origin branch carries a `227`. **Deploy
  order:** none; no binary depends on it. **Validated on a throwaway database
  when written.**
- **228**: public `mass_functions_locality_tag_width` (backlog 01807a57).
  Widens 045's `mass_functions.locality_tag` from `varchar(20)` to
  `varchar(64)`: the engine-named `intra_methodological_overlap` (28
  characters) failed the INSERT with 22001, which `submit_ds_evidence`
  reported as an internal error. Bounded, not `text`; the MCP surface refuses
  a longer stored tag as `invalid_params` before the write
  (`epigraph_mcp::tools::ds::LOCALITY_TAG_MAX_CHARS`, the same number).
  The widening is binary-coercible, so neither the table nor
  `idx_mass_functions_locality_tag` is rewritten. PostgreSQL refuses ALTER
  COLUMN TYPE on a column a trigger's WHEN reads, so 184's
  `mass_functions_retracted_rewrite_guard` is dropped and re-created around
  the ALTER with 184's definition verbatim. No function, grant, policy or
  index changes. Pinned by
  `epigraph-db/tests/mass_function_locality_tag_width.rs` (the 28-character
  tag stores at 228 and fails below it, 65 characters still fails, the
  trigger definition is identical to 184's and still refuses RT07, and the
  undo) and `epigraph-mcp/tests/locality_tag_width.rs`. Undo:
  `docs/runbooks/228-undo.sql` (tested: run twice, it returns the column to
  `varchar(20)` with the trigger intact; it refuses, writing nothing, while a
  row holds a tag over 20 characters). A retracted row cannot be re-tagged
  (184) and is removed only by 194's purge, so once a retracted row holds a
  tag over 20 characters 228 is forward-only. Checked before claiming: slot 228 is
  this batch's assignment, and no migration on main or any origin branch
  carries a `228`. **Deploy order:** migrate first; a 228 binary running on an
  unmigrated database still gets 22001 (an internal error) for a 21-64
  character tag, as today, and nothing else changes. Undo only after rolling
  the 228 binary back. **Validated on a throwaway database when written.**
- **229**: public `evidence_type_dataset` (backlog c8beb101). Re-creates
  `evidence_type_valid` on `evidence` with migration 001's seven values plus
  `dataset`, the stored name of `epigraph_core::EvidenceType::Dataset`
  (evidence committing to a multi-file dataset by its manifest digest; its
  fields live in `properties`, as every variant's do). One `ALTER TABLE` (drop
  and add), under `lock_timeout = 5s`; the re-validation scans `evidence`
  under the ALTER's ACCESS EXCLUSIVE lock. No table, column, function,
  trigger, policy, index or grant; no tenancy surface. The vocabulary's one
  Rust copy is `epigraph_core::STORED_EVIDENCE_TYPES`. Pinned by
  `epigraph-db/tests/evidence_type_dataset.rs` (the CHECK's names equal
  `STORED_EVIDENCE_TYPES`; the repository round trip; the undo).
  Undo: `docs/runbooks/229-undo.sql` (tested: run twice, it returns the
  constraint to 001's definition byte for byte; it refuses, changing
  nothing, while any `dataset` row exists). Slot 229 was assigned by the
  2026-11-14 backlog wave; checked before claiming: no origin branch carries
  a `229`. **Deploy order:** migrate before rolling out a binary that writes
  dataset evidence (each such write is refused 23514 on an unmigrated
  database); a pre-229 binary reads a `dataset` row as an
  `application/octet-stream` Document. Undo only after rolling every 229
  binary back. **Validated on a throwaway database when written.**
- **230**: public `agents_key_kind_seed_derived` (backlog bfc2eff8). Re-creates
  061's `agents_key_kind_check` with `ed25519`, `derived` and a third value,
  `seed-derived`: an agent whose `public_key` is the Ed25519 key of
  `BLAKE3(<public seed>)` (a `did_key_for_author` name or ORCID, an `org:`
  affiliation name, the legacy `workflow-ingest-system` constant, an unkeyed
  LLM identity), whose private half anyone can compute. Such a key names the
  agent and is not a signature verifier: `AgentRepository::public_key_if_signer`
  filters `key_kind = 'ed25519'`, so it already excludes the new value. Not
  `derived`: 077's `agents_provision` refuses that to the application role,
  which creates author nodes, and 161 / 180 / 195 read `derived` as an LLM or
  OAuth identity. One `ALTER TABLE` (drop and add), under `lock_timeout = 3s`;
  the re-validation scans `agents` under the ALTER's lock. The column comment
  names all three. Rows are marked AT INSERT
  (`AgentRepository::create_seed_derived_conn`); existing rows are NOT
  backfilled (PostgreSQL has no BLAKE3, and 118 bars the application role from
  updating `key_kind`), so marking them is an operator task on the maintenance
  role. One function changes: 161's re-runnable
  `epigraph_backfill_legacy_agent_keys()` (SECURITY DEFINER, maintenance-owned)
  now skips `key_kind = 'seed-derived'`, so a cut-over or `tenancy_backfill`
  run after 230 never gives a publicly computable key an attested
  `identity-legacy` row; otherwise 161's body verbatim, and CREATE OR REPLACE
  keeps its owner, grants and search_path. No table, column, trigger, policy,
  index or grant. Pinned by `epigraph-db/tests/agents_key_kind_seed_derived.rs`
  (the CHECK admits the kind and still refuses a fourth, the verifier refuses
  it, the repository insert on the application role, the backfill skips it
  while still keying an ed25519 agent, the undo),
  `epigraph-db/tests/schema_contract.rs`, and the write paths' own tests
  (`epigraph-mcp/tests/seed_derived_author_key_kind.rs`,
  `epigraph-ingest-executor/tests/seed_derived_agents.rs`). Undo:
  `docs/runbooks/230-undo.sql` (tested: run twice, it returns the constraint
  and the column comment to 061's and the backfill to 161's definition; it
  refuses, changing nothing, while any `seed-derived` row exists). Checked before claiming: no migration on main or
  any origin branch carries a `230`. **Deploy order:** migrate before rolling
  out a 230 binary (its author, org, system-agent and `epigraph-operator link
  --agent-model` inserts are refused 23514 on an unmigrated database); a
  pre-230 binary reads a `seed-derived` row like any other. Undo only after
  rolling every 230 binary back. **Validated on a throwaway database when
  written.**
- **231**: public `epigraph_app_nologin` (backlog bb200b7b). Asserts the end
  state `epigraph_app` NOLOGIN. 060 creates the role NOLOGIN only `IF NOT
  EXISTS` and never alters an existing one, so on a cluster where the role
  could already log in (armed by the old docs/deploy.md step 4, or created
  before 060 ran) it kept LOGIN; CI's empty Postgres never shows that.
  No role: NOTICE, nothing changes. Already NOLOGIN: nothing changes. LOGIN
  and a session logged in as `epigraph_app` (`pg_stat_activity.usename`,
  cluster-wide, own backend excluded): RAISEs `55000` naming the count and the
  sessions' `application_name`s, changing nothing, so a deploy with the API
  still on that login stops at the migration instead of locking the API out.
  A session that only switched to the role (a member login whose default is
  `SET role = 'epigraph_app'`, or `SET SESSION AUTHORIZATION`) is not
  counted. Otherwise `ALTER ROLE epigraph_app NOLOGIN`; a migration login
  without the privilege fails it with `42501` and the fix in the message. No
  password is touched and no login is granted
  (`schema_contract.rs::no_migration_grants_a_role_login` still passes).
  Pinned by `epigraph-db/tests/app_role_nologin.rs` (a pre-existing LOGIN role
  is NOLOGIN after migrating; the refusal while a real `epigraph_app` login is
  open, with the operator-visible message, nothing recorded, and a clean
  re-run once it closes; a member login with the role default keeps working,
  does not block, and still connects after 231 while a direct `epigraph_app`
  login is refused). All three fail on the series without 231. Undo:
  `ALTER ROLE epigraph_app LOGIN;` as a superuser. Slot 231 was assigned by the
  2026-11-17 security wave (230 belongs to another change in the same wave,
  `agents_key_kind_seed_derived`); checked before claiming: no migration on main,
  on an open PR or on an origin `security/*` branch carries a `231`. 231 does not
  depend on 230, and either may be applied first. **Deploy order (binding):** move every service that logs in as
  `epigraph_app` to a login of its own first (docs/deploy.md, section 2, step
  4); the check sees open sessions only, so a stopped unit or an occasional
  timer still on that login passes it and is refused at its next connect.
  **Validated on a throwaway database when written.**
- **232**: public `claim_encryption_owner_scope` (backlog candidate
  B90-claim-encryption-write-scope, to be filed). 077's
  `claim_encryption_tenancy` WITH CHECK named only the sealing `group_id`
  (`= ANY (epigraph_writable_groups())`) and never the claim, so an
  application session writing group A could seal, under A, a claim group B
  owns: one it cannot read (the PRV01 trigger reads no row and admits), one
  it reads but cannot write, or, writing both, one sealed under the wrong
  group's key; and it could UPDATE an own seal row's `claim_id` or
  `group_id` onto such a pair. Keyed by `claim_id`, such a row squats on the
  claim: the owner's redeliverable seal (`ON CONFLICT DO NOTHING`) then
  writes nothing. Adds two RESTRICTIVE policies `TO PUBLIC` with 077's two
  bypass disjuncts (115 section 8's shape):
  `claim_encryption_owner_scope_insert` (FOR INSERT, WITH CHECK) and
  `claim_encryption_owner_scope_update` (FOR UPDATE, USING and WITH CHECK),
  each requiring the claim to exist with `owner_group_id = group_id`, read
  under the caller's own row security (no definer helper, so no owner
  oracle). With 077's permissive check that is: the claim's owner group is
  writable to the session AND the seal is under that group. `POST /claims`
  (`fully_private`) already stamps the owner from the sealing group, and the
  privatization seal runs on a maintenance connection (bypassed), so no
  shipped writer changes. No function body re-stated (no md5 guard); no
  table, column, trigger, index or grant. `claim_version_encryption`,
  `evidence_encryption` and `edge_encryption` keep the `group_id`-only check
  (follow-ups). Pinned by `epigraph-db/tests/claim_encryption_write_scope.rs`
  (as `epigraph_app`: every cross-group INSERT and UPDATE is admitted at 229
  and refused 42501 at 232, the own-group seal and ciphertext rewrite are
  admitted at both; the undo). Undo: `docs/runbooks/232-undo.sql` (tested:
  run twice, it returns the table's policies to below 232). Slot 232 was
  assigned by the 2026-11-14 backlog wave; checked before claiming: no
  origin branch carries a `232`. **Deploy order:** none; no binary depends
  on it. Before migrating, count existing rows in the refused state (they
  are not repaired, and an UPDATE of one is refused after 232):
  `SELECT count(*) FROM claim_encryption ce JOIN claims c ON c.id = ce.claim_id
  WHERE ce.group_id IS DISTINCT FROM c.owner_group_id`. **Validated on a
  throwaway database when written.**
- **233**: public `sealed_row_encryption_owner_scope` (backlog candidate
  B102-other-encryption-tables, to be filed). 077's `<table>_tenancy` WITH
  CHECK on `claim_version_encryption`, `evidence_encryption` and
  `edge_encryption` named only the sealing `group_id`
  (`= ANY (epigraph_writable_groups())`) and never the sealed row, so an
  application session writing group A could seal, under A, a claim version,
  evidence row or edge group B owns: one it cannot read, one it reads but
  cannot write, or, writing both, one sealed under the wrong group's key;
  and it could UPDATE an own seal row's key column or `group_id` onto such a
  pair. Keyed by the sealed row's id, such a row squats on it: the owner's
  privatization seal (`seal_claims_conn`, `ON CONFLICT DO NOTHING`, then
  blank the plaintext) writes no ciphertext under the owner's key. A
  version's seal row could also name another group's claim in its
  `claim_id`. 232 closes the same shape for `claim_encryption`; 233 does
  not depend on it and applies with or without it. Adds, per table, two
  RESTRICTIVE policies `TO PUBLIC` with 077's two bypass disjuncts:
  `<table>_owner_scope_insert` (FOR INSERT, WITH CHECK) and
  `<table>_owner_scope_update` (FOR UPDATE, USING and WITH CHECK), each
  requiring the sealed row to exist with `owner_group_id = group_id`
  (`claim_versions` by `claim_version_id`, which must also carry the seal
  row's `claim_id`; `evidence` by `evidence_id`; `edges` by `edge_id`, owner
  only, so a co-owned edge is sealable under its owner and not its
  co-owner), read under the caller's own row security (no definer helper,
  so no owner oracle). With 077's permissive check that is: the sealed row's
  owner group is writable to the session AND the seal is under that group.
  The privatization seal and unseal run on a maintenance connection
  (bypassed; measured for the seal: a non-superuser maintenance member runs
  the real `seal_claims_conn` through 233), `EvidenceEncryptionRepository::insert` and
  `EdgeEncryptionRepository::insert` have no caller, and no shipped code
  UPDATEs these tables, so no shipped writer changes. No function body
  re-stated (no md5 guard); no table, column, trigger, index or grant.
  Pinned by `epigraph-db/tests/sealed_row_encryption_write_scope.rs` (as
  `epigraph_app`, per table: every cross-group INSERT and UPDATE is admitted
  below 233 and refused 42501 at 233, the own-group seal and ciphertext
  rewrite are admitted at both, and below 233 a squatted row makes the
  owner's seal insert nothing; a pre-existing invalid seal row filtered
  from an in-place UPDATE at 233; the shipped seal on a non-superuser
  maintenance member; a co-owned edge sealable under its owner only; the
  undo) and by
  `rls_enforcement.rs::no_policy_arm_is_session_independent` (six
  `ROW_ONLY_BY_DESIGN` entries). Undo: `docs/runbooks/233-undo.sql`
  (tested: run twice, it returns the three tables' policies to below 233).
  Slot 233 was assigned by the 2026-11-19 backlog wave; checked before
  claiming: no origin branch carries a `233`. **Deploy order:** none; no
  binary depends on it, and it may be applied before or after 232. Before
  migrating, count existing rows in the refused state per table (they are
  not repaired, and after 233 an application-role UPDATE of one matches no
  row: the USING half filters it out, 0 rows and no error; expected 0 each):
  `SELECT count(*) FROM claim_version_encryption cve LEFT JOIN claim_versions v
  ON v.id = cve.claim_version_id WHERE v.claim_id IS DISTINCT FROM
  cve.claim_id OR v.owner_group_id IS DISTINCT FROM cve.group_id`;
  `SELECT count(*) FROM evidence_encryption ee JOIN evidence e ON e.id =
  ee.evidence_id WHERE ee.group_id IS DISTINCT FROM e.owner_group_id`;
  `SELECT count(*) FROM edge_encryption ge JOIN edges e ON e.id = ge.edge_id
  WHERE ge.group_id IS DISTINCT FROM e.owner_group_id`. **Validated on a
  throwaway database when written.**
- **234**: public `operated_agent_reads_human_teams` (owner decision 2026-11-21, the read
  counterpart of D-V3). Adds the SECURITY DEFINER `epigraph_readable_teams(agent)`, which
  answers the active `team`/`community` groups an agent may READ: `own` (its own live
  membership, any role) or `operator` (its LIVE human's live DIRECT membership, any role, reader
  included, and only while the human is a registered human operator; a group the human reaches
  only through a role binding is left to that binding's 179 `agent_mode`), mirroring 206's `epigraph_writable_teams`. Owned by `epigraph_maintenance`,
  EXECUTE granted to `epigraph_app` (guarded, as in 206). `Viewer::resolve` now adds the
  `operator` rows to the READ set only, never the writable set, so an operated stdio signer
  reads back what D-V3 lets it write into its human's team (measured on prod 2026-11-21:
  before this, `get_claim` answered not-found for the claim the same process had just
  written). Nothing for an unlinked agent, a retired link, a membership the human lost, an
  inactive team or a non-team group. Pinned by
  `epigraph-db/tests/operated_agent_reads_human_teams.rs` (the viewer's read and write sets,
  the row policy admitting the team's claim on an `epigraph_app` stamp, the four refusals,
  `own`/`operator`, the app grant). The binary treats SQLSTATE 42883 (function absent) as
  "no team", so a binary ahead of the migration reads exactly as before. Undo:
  `docs/runbooks/234-undo.sql`. **Deploy order:** none required; migrate first for the new
  reads to take effect.
- **235**: `personal_group_allowlisted_writer` (security ruling SR-3, gap GAP-4; backlog
  e694b36e). Re-states 164's `epigraph_team_group_add_member` and
  `epigraph_team_group_remove_member` and 165's `epigraph_live_memberships` (an md5
  precondition refuses to apply over any other body). `group-member add` admits ONE
  personal-group member: a `writer` that is the client-allowlisted agent (149,
  `epigraph_author_binding = 'client_allowlist'`) whose live human is the group's owner, on
  the maintenance DSN; every other personal-group add is still `GRP05`. `remove` revokes such
  a row (allowance live or revoked); `set-role` is unchanged. The viewer's group set
  (`epigraph_live_memberships`) counts a personal-group row of an agent that has an allowance
  row naming the owner only while that agent's live human is the owner, so the row lapses
  with the allowance (it also reaches a pre-existing row of that shape). Audit rows carry
  `arm` and `kind`. Owner and grants unchanged. Pinned by
  `epigraph-db/tests/personal_group_allowlisted_writer.rs` (each refusal mutation-tested,
  the RLS write on an armed database, the run-token delegation, the undo) and
  `schema_contract.rs::migration_165_derived_arms_survive_at_head`. Undo:
  `docs/runbooks/235-undo.sql`. **Deploy order:** none required; the CLI needs no new binary.
- **236**: `live_memberships_principal_bound` (backlog fad5a6c4). `epigraph_live_memberships(agent)`
  answers only for the session principal (`epigraph_principal_id()`), a maintenance session
  (`epigraph_bypass()`) or a superuser session, and no rows for anyone else: an application
  session no longer lists another agent's memberships (direct and role-derived) by naming its
  id. 235's body moves verbatim into the NEW `epigraph_live_memberships_unbound(agent)`, owned
  by `epigraph_maintenance`, EXECUTE revoked from PUBLIC and never granted to `epigraph_app`;
  206's `epigraph_writable_teams` and 234's `epigraph_readable_teams` are re-stated with their
  one call re-pointed at it (they answer exactly as before). An md5 precondition refuses to
  apply over any other body of the three. Both definers are on 172's `pg_catalog, pg_temp`
  path (the register of definers resolving through `public` shrinks by one). The binaries stamp
  the principal they ask about for the one statement (`list_live_for_agent`: the agent;
  `delegated_principal_pool`: the delegator). The stamp is a transport, not an authority
  boundary: the change removes the ambient answer, not what a holder of the application DSN
  can stamp. Pinned by `epigraph-db/tests/live_memberships_principal_bound.rs` (the unstamped
  and the stamped-as-another refusals, the maintenance answer, the viewer resolve on an
  unstamped app pool and that its stamp ends with the statement, the team lists, the catalog
  and the caller list, the undo) and `schema_contract.rs::migration_165_derived_arms_survive_at_head`.
  Undo: `docs/runbooks/236-undo.sql`. **Deploy order: BINARIES FIRST.** A binary that
  predates 236 resolves every viewer to public-only and refuses every delegated run token on a
  database with 236. That includes every service linking an older `epigraph-db` (bump its
  pin first). `EPIGRAPH_MIGRATE_ON_BOOT` applies every embedded migration too, so the first
  restarted server of a 236-embedding build would apply 236 before the other binaries are
  upgraded: unset it on every unit for this rollout and apply 236 with `epigraph-migrate`
  only once every viewer-resolving binary is upgraded (or ship the binary change in a
  release before the one that embeds 236). The team lists `epigraph_writable_teams(agent)` /
  `epigraph_readable_teams(agent)` still answer for any agent on the application role (a
  residual 236 left open; 346 binds both to the principal). **Validated on a
  throwaway database when written.**
- **237**: public `workflows_update_owner_scope` (backlog 524f89c1). 183's
  `workflows_update` admitted an UPDATE of any row the session READS (public rows, and
  group rows to readers), so any application-role session could rewrite a public
  workflow's `truth_value`, counters or `metadata.epigraph_submitted_by` (the key the
  workflow authority gate's submitter arm trusts) by a direct statement. Three parts:
  (1) two SECURITY DEFINER functions for the hierarchical outcome report, which any
  reader of the plan may make: `epigraph_workflow_lock_readable(uuid)` locks a row the
  session reads (183's read predicate restated) and `epigraph_workflow_record_outcome(uuid,
  boolean, double precision)` computes the four counters in SQL
  (`HierarchicalOutcomeCounters::after_report`'s rule) and writes only those keys; both
  refuse an elevated session, sit on 172's pinned path, are owned by
  `epigraph_maintenance` and granted to `epigraph_app` only, and are registered in
  `epigraph-tenancy-backfill`. `WorkflowRepository::record_hierarchical_outcome` now calls
  them. (2) A RESTRICTIVE `workflows_update_owner` FOR UPDATE policy (117's shape): 077's
  bypass arms OR `owner_group_id = ANY (epigraph_writable_groups())`, so a direct UPDATE or
  row lock reaches a row only for a writer of its owner group (public rows included), a
  maintenance session or a maintenance-owned body. (3) `workflows_submitter_immutable`, a
  BEFORE UPDATE OF metadata trigger: an ordinary session may not change or remove a
  recorded submitter (recording a first one is unchanged). (4) The audited admin path:
  `epigraph_admin_deprecate_workflow_row(uuid, uuid, uuid, jsonb)` (111's shape) re-checks
  the session principal's live `claims:admin` grant through the token's client, refuses an
  elevated session, sets `truth_value = 0.05` and nothing else, and writes the
  `workflows.admin_write` audit row itself. No request path calls it since operator ruling
  99bf36ee: a workflow retirement has no admin arm.
  NOT backed by the database: the entry points' submitter, operator and delegate arms for a
  caller that does not write the row's owner group; such a caller's `truth_value` UPDATE
  matches no row, so both `deprecate_workflow` entry points (MCP hierarchical and flat, REST
  flat mirror) now refuse the call, nothing written, unless the row already reads 0.05. The
  plan lock (`add_step`) and a deprecation's lineage lock go through
  `epigraph_workflow_lock_readable`, so they still hold every row the caller reads. The
  admin's retirement of a plan's CLAIMS in a group it does not write was refused by
  `claims_tenancy` before 237 and still is. Pinned by
  `epigraph-db/tests/workflows_update_owner_scope.rs` (as `epigraph_app`: counter parity
  on odd stored shapes, unreadable rows, the variance bound, non-writer UPDATEs and locks
  refused, writer and maintenance admitted, the submitter guard, the lineage lock across
  owner groups, the admin definer's grant check and audit, the undo; each part mutation-
  or removal-tested), `epigraph-mcp/tests/deprecate_workflow_owner_scope_app_role.rs`,
  `workflows_tenancy.rs` and `epigraph-api/tests/workflow_pin_read_contract.rs` (h). Undo:
  `docs/runbooks/237-undo.sql` (tested: run twice). Slot 237 was assigned by the
  2026-11-22 backlog triage. **Deploy order (binding): migrate and roll out the binary
  TOGETHER.** A pre-237 binary on a 237 database answers every outcome report from a caller
  that does not write the plan's owner group 404 (its `FOR UPDATE` sees no row), runs such a
  caller's `add_step` without its plan lock, and commits such a caller's deprecation with
  the row left live; a 237 binary on a pre-237 database fails every outcome report, every
  `add_step` and every hierarchical deprecation 42883 (no definer). `embed_backfill` writes
  `goal_embedding` on its maintenance connection (`MaintenancePool` refuses an
  unprivileged one), so 237 does not narrow it. Before migrating,
  measure the rows whose recorded submitter does not write the owner group (they lose the
  identity arms' database writes): `SELECT w.visibility, count(*) FROM workflows w WHERE
  w.metadata ? 'epigraph_submitted_by' AND NOT EXISTS (SELECT 1 FROM
  epigraph_live_memberships((w.metadata->>'epigraph_submitted_by')::uuid) m WHERE
  m.group_id = w.owner_group_id AND m.role IN ('writer','admin')) GROUP BY 1`, and the
  rows with no recorded submitter. **Validated on a throwaway database when
  written.**
- **238**: public `claims_block_widening_definer` (backlog b5f6883b). Re-states 074's
  `epigraph_claims_block_widening()` (the body of the `claims_block_widening` trigger) as
  SECURITY DEFINER, owned by `epigraph_maintenance`, on 172's form (`SET search_path =
  pg_catalog, pg_temp`, `public.claim_encryption` and `pg_catalog.current_setting`
  qualified). Before it, the SEALED arm's `EXISTS` on `claim_encryption` ran under the
  caller's row security, so an application session that writes a sealed claim's owner group
  but is not in the group its ciphertext is keyed to (a seal row written before 232, or by a
  role 232's policies do not reach) saw no row and could make the claim public with a raw
  `UPDATE` and the self-settable declassify GUC. A definer trigger body rather than a
  callable `claim_is_sealed(uuid)` helper: the helper would need EXECUTE for `epigraph_app`
  and be a seal-existence oracle; a trigger body cannot be called and needs no EXECUTE.
  Same arms, RAISE texts, SQLSTATE (42501) and trigger; EXECUTE stays revoked from PUBLIC.
  Guarded: refuses (55000) unless the live body is 074's (md5 of `prosrc`). Registered in
  `tenancy_backfill.rs` `DEFERRED_DEFINER_FUNCTIONS` (fails OPEN under a non-member owner).
  Pinned by `epigraph-db/tests/sealed_claim_widening_definer.rs` (the publicize commits a
  public sealed claim below 238 and is refused at 238; a member of the ciphertext group, an
  unsealed claim with and without the GUC answer as before at both; the catalog shape; the
  md5 guard; the undo). Undo: `docs/runbooks/238-undo.sql` (tested: run twice, it returns the
  `public` catalog to below 238; run it as the migration runner, which gets the function
  back). It repairs no existing row: measure claims that are public with a
  `claim_encryption` row, and seal rows whose `group_id` differs from the claim's
  `owner_group_id`, before and after. At 238 a caller outside the ciphertext's group that
  tries the make-public without the declassify GUC gets the SEALED text instead of the
  declassify text: one bit about a claim it can already update. **Pre-deploy check:** the
  live body must be 074's, or the guard refuses (55000) and 238 does not apply:
  `SELECT md5(prosrc) FROM pg_proc WHERE oid =
  'public.epigraph_claims_block_widening()'::regprocedure` must be
  `7d9079127fe7ad6c7195047421e87c0e`. **Deploy order:** none; no binary depends on it.
  **Validated on a throwaway database when written.**
- **239**: public `agent_keys_app_role_writes` (backlog 54018ca1). 118 kept the
  application role's INSERT on `agent_keys` and granted it
  `epigraph_agent_key_set_status` with no caller check; 161 closed only the attested types
  (`signing`, `identity-legacy`). So an application session could still plant a key of any
  other type for any agent, and rotate or revoke any agent's non-attested key, which the
  HTTP routes refuse unless the caller is the agent or an admin. 239: (a) REVOKE INSERT on
  `agent_keys` from `epigraph_app` (it now holds SELECT only); (b) re-states
  `epigraph_agent_key_set_status` from 163's body on 172's path form (`pg_catalog,
  pg_temp`) with one new gate for every key type: a privileged session, the key's own
  agent (`epigraph_principal_id()`), or an admin (armed: elevated; unarmed: live instance
  admin), else `AK03` / 42501; (c) adds `epigraph_agent_key_rotate(old key, new public
  key)`, SECURITY DEFINER owned by `epigraph_maintenance`, EXECUTE to `epigraph_maintenance`
  ONLY (an application grant would admit no legitimate call, since the one caller rotates a
  `signing` key, and would let a DSN holder that stamps itself as the victim record a key
  through the definer): under the same AK02 and AK03 gates it retires the active old key
  (closing its window) and inserts the new 32-byte key with the old row's agent and type,
  valid from where the old window closed, in one statement (`AK01` for a key no longer
  active, `AK04` for a wrong-length key). The HTTP rotate and revoke routes now run on a
  transaction stamped with the caller's viewer, and rotation is the one definer call; on the
  application role the rotation is refused 42501 (no EXECUTE), as AK02 refused it before.
  The status definer's AK03 gate reads the session principal GUC, which a holder of the
  application DSN can set itself (so it can still retire or revoke a victim's non-attested
  key); the INSERT revoke and the AK02 gates do not depend on it. The database cannot see
  `claims:admin`: an unarmed admin token whose principal is not a live instance admin is now
  refused AK03 at the database. Pinned by `epigraph-db/tests/agent_keys_app_role_writes.rs`
  (insert refused for every type; another agent and an unstamped session refused, the agent,
  an unarmed instance admin, an armed elevated custodian and a maintenance session admitted,
  an armed non-elevated admin refused; no application EXECUTE on the rotation definer, and,
  under a test-local grant standing in for a future grantee, its refusals, its admin arms
  and its atomic success; the route's repository calls on
  an application-role `ScopedPool`; the undo, run twice). The insert, status and rotation
  tests were measured red on the series without 239; removing the REVOKE or forcing either
  caller gate open each fails at least one of them. Also pinned by
  `app_role_table_lockdown.rs` (`agent_keys` joins `NO_WRITE`). Undo:
  `docs/runbooks/239-undo.sql`. Slot 239 was assigned by the 2026-11-22 backlog triage;
  checked before claiming: no origin branch carries a `239`. **Deploy order:** migrate
  before rolling out the 239 binary (its rotation calls the new definer). A pre-239 binary
  on a migrated database still revokes through the status definer, unstamped, so it is
  refused AK03 for every key: migrate and roll the binary out together. **Validated
  on a throwaway database when written.**
- **240**: `behavioral_executions_tenancy` (backlog 88cf603b). A workflow's recorded runs had
  no tenancy and no row security (069 ledgered the table in `tenancy_exempt`), so every
  application session read every run (goal text and embedding, step beliefs, tool pattern) of
  every workflow, group-private plans included. Adds `owner_group_id` and `visibility` (062's
  shape and constraints, NOT NULL, no default), backfilled from each run's workflow (the
  `workflows` row, else the flat workflow claim; an orphan run refuses the migration, `BEX01`),
  a BEFORE INSERT stamp from the workflow over any declaration (a run of no workflow is
  `23503`), and two follow triggers that re-stamp a workflow's runs when its `workflows` row or
  flat workflow claim changes its pair. Row security ENABLEd and FORCEd: read is public or a
  session group; INSERT uses the same READ predicate (a reader of a public plan records a run
  of it, a non-reader is refused `42501`); UPDATE only by the maintenance session and its
  definers; 115's `_delete_owner` and owner guard; 126's three refusal-only elevated policies
  (T-PLAN). The `tenancy_exempt` row goes. Pinned by
  `epigraph-db/tests/behavioral_executions_tenancy.rs` (the app-role leak test, the follow on
  narrowing and restore, the stamp, the orphan refusal, the write rule, the undo) and the
  tenancy ratchets. Undo: `docs/runbooks/240-undo.sql`. **Deploy order:** migrate before, or
  with, the binary built with it (see `docs/deploy.md`).
- **241**: `unauthenticated_reader_reserved` (backlogs 37844e1d, 14a38166). Creates the
  `--allow-unauthenticated-http` reader agent's row (`mcp-unauthenticated-reader`, public key
  the ASCII bytes `epigraph-mcp:unauthenticated-rdr`) if no row holds the key, adopting an
  existing one as it is. Two INVOKER triggers with no bypass or definer escape:
  `agents_reserve_unauthenticated_reader_key` refuses the key to every other INSERT and key
  UPDATE (42501 `RDR01`), and `group_memberships_refuse_unauthenticated_reader` refuses every
  INSERT of a live row of the reader and every revival of a revoked one (42501 `RDR02`), so a
  `groups:admin` holder can no longer close the read-only listeners by adding the reader to a
  group. Revoking a legacy live row, and updating one that is already live (key rotation),
  stay open. The listener now only looks the row up, and refuses a row that holds a live
  membership or is the principal of an un-revoked OAuth client (only a row from before 241
  can). Pinned by `epigraph-db/tests/unauthenticated_reader_reserved.rs` (the app-role admin
  refusal with calibration, the superuser and definer refusals, the key reservation, the
  adoption of a pre-existing row, the undo) and
  `epigraph-mcp/tests/unauthenticated_listener_public_only.rs`. Undo:
  `docs/runbooks/241-undo.sql`. **Before deploying**, measure the reader row on the target
  (241's header section 3 has the query); expected no row, or one with no live membership and
  no un-revoked client. **Deploy order (binding):** migrate before rolling out a 241
  `epigraph-mcp` binary: it no longer creates the reader, so on an unmigrated database the
  read-only listener refuses every content call. **Validated on a throwaway
  database when written.**
- **242**: `share_publicize_operated_agent_and_fragment_hold` (backlog ecd842bf, fc33ef1a;
  share-with-team spec ruling R1 and section 4.6). Re-states 215's
  `epigraph_publicize_claims` and `epigraph_share_claims_with_team` (an md5 precondition
  refuses to apply over any other body, 55000). (1) An operated agent, one whose
  `epigraph_human_of(principal, false)` is another agent (an operator link of any state, or a
  client allowance), is refused by both acts with the new outcome `refused_not_human`
  (the spec's name for R1's refusal)
  (403 / INVALID_REQUEST), whatever memberships it holds itself; before, an operated agent that
  was itself a writer of the target team (share) or an admin of the owning team (publicize)
  acted on its own authority. Share's target test names `via = 'own'` only. Not R1's whole
  human gate: an agent with no operator link and no client allowance (for example a
  role-attached agent that has neither) is still judged by its own memberships.
  (2) Share holds a harvester fragment that a moved claim cites and a claim outside the call
  also cites, unless that claim is already in the target team: the fragment keeps its pair
  (its audit reports with it, 173) and 215's source rule then runs on the post-hold
  fragments. A co-citer already in the team does not hold it, so co-citing claims shared in
  separate calls end with the fragment and source in the team. Publicize adds no hold of its
  own (218's arm (d) guard already keeps a group fragment another group claim cites; a
  fragment whose other citers are all public goes public). Both audit rows count the held
  fragments as `harvester_fragments_held`. 218's arm (d) is unchanged. Audit rows carry
  `migration` 242. Pinned by
  `epigraph-mcp/tests/claim_visibility_cascade_app_role.rs` (the operated agent with its own
  writer / admin membership, a retired link, the human's control call; the share hold, the
  share and publicize of co-citing claims in two calls, publicize with a group and with a
  PUBLIC other citer) and
  `epigraph-db/tests/share_publicize_operated_fragment_undo.rs` (the undo, run twice; the md5
  precondition). Undo: `docs/runbooks/242-undo.sql` (re-states 215's two bodies). Slot 242
  was assigned by the 2026-11-22 backlog triage (T21). **Deploy order:** none required; a
  binary without the new refusal text answers the generic "refused". Operated agents that
  share or publicize today start being refused. Before migrating, measure (on a role that
  may execute `epigraph_live_memberships`, so role-derived memberships, 165, count; link and
  membership state is read NOW, not as of each act; the client-allowance arm is not
  counted): shares by an agent with a live operator link that is itself a member of the
  target team, `SELECT count(*) FROM security_events s WHERE s.event_type =
  'claim.shared_with_team' AND EXISTS (SELECT 1 FROM operator_links l WHERE l.agent_id =
  s.agent_id AND NOT l.retired) AND EXISTS (SELECT 1 FROM epigraph_live_memberships(s.agent_id)
  m WHERE m.group_id = (s.details->>'to_group_id')::uuid)`; publicizes by such an agent that
  is itself an admin of an owning group, `SELECT count(*) FROM security_events s WHERE
  s.event_type = 'claim.publicized' AND EXISTS (SELECT 1 FROM operator_links l WHERE
  l.agent_id = s.agent_id AND NOT l.retired) AND EXISTS (SELECT 1 FROM
  epigraph_live_memberships(s.agent_id) m JOIN jsonb_array_elements_text(s.details->
  'owner_group_ids') g(id) ON m.group_id = g.id::uuid WHERE m.role = 'admin')`; and every act
  242 would now refuse, `SELECT s.event_type, count(*) FROM security_events s WHERE
  s.event_type IN ('claim.shared_with_team', 'claim.publicized') AND EXISTS (SELECT 1 FROM
  operator_links l WHERE l.agent_id = s.agent_id) GROUP BY 1`. **Validated on
  a throwaway database when written.**
- **243**: `foreign_cache_repoint_off_inadmissible_frame` (backlog 0296077b). Re-states 114's
  `epigraph_foreign_belief_cache` (an md5 precondition refuses to apply over any other body;
  path stays 190's `pg_catalog, public, pg_temp`, owner and grants unchanged) with ONE new
  arm: a non-owner's write may re-point a public claim's cache off the frame it records (R)
  to frame P when, read with definer rights, the claim is not a compound, R holds no
  cache-admissible combine input, and P is `binary_truth` with an admissible input or
  `claim_validity` with one while `binary_truth` has none (the frame the cache-owner rule
  elects). Before it, after evidence on a public claim was narrowed, a request-path
  recompute by anyone but the owner was declined and every reader kept being served a fold
  of the hidden evidence until a privileged recompute ran. An accepted re-point also clears
  `claims.classification` (the verdict on the hidden fold; the engine computes no verdict
  off `binary_truth`, so nothing would overwrite it), and is audited as
  `claims.foreign_aggregate_write` with `action = 'belief_cache_repoint'`, the cleared
  classification in its before/after. Every other re-point is still a no-op, as in 114. The
  three owner-rule predicates are inlined verbatim; `epigraph-db/tests/foreign_cache_repoint.rs`
  pins the arm, the verdict clear, each refusal (mutation-tested), that verbatim copy, and
  the undo. Undo: `docs/runbooks/243-undo.sql`. Shipped with an engine change in the same PR:
  `edge_factor::recompute_combined_belief` now clears `classification` whenever it writes
  the cache on a frame with no verdict, so an owner or maintenance recompute also drops a
  stale label. **Deploy order:** migration and binary in either order. **Recommended after
  both:** a one-time `recompute_beliefs` on the maintenance DSN, run by the NEW binary (the
  old one leaves the stale verdict). Claims that already hold a fold of narrowed evidence
  are otherwise cleared only at their next owner-rule recompute on a stamped or maintenance
  session; nothing runs at the narrowing act itself.
- **246**: `papers_tenancy` (backlog 34864fb5, option 2 of
  `docs/tenancy/papers-tenancy-followup.md`). A `papers` row carries the tenancy of the ingest
  that wrote it: `visibility` and `owner_group_id` in 183's tier-A shape (no default,
  `papers_require_tenancy`, 115's owner guard plus `epigraph_papers_visibility_guard`), every
  existing row backfilled to `('public', world)`, ENABLEd and FORCEd row security (read public
  or a group in the read set, insert a written group, update a readable row, no application
  delete, 126-style elevated write refusals). 001's `UNIQUE (doi)` constraints are replaced by
  the unique index `papers_document_key_scope_key` on `(doi, scope)` (a public row's scope is
  the world group, a group row's its owner): one public row per document, one row per group
  for private copies. Re-states 219's `epigraph_node_tenancy` (a `paper` arm) and
  `epigraph_propagate_tenancy` (paper joins), behind an md5 precondition on 219's bodies.
  Pinned by `epigraph-db/tests/papers_tenancy.rs` (backfill, shape, app-role scope and
  refusals, edge meet and re-meet, the undo) and
  `epigraph-mcp/tests/paper_tenancy_app_role.rs`. Undo: `docs/runbooks/246-undo.sql`
  (refuses while a paper is private or a key has two rows). **Deploy order:** migrate and
  roll the binary out together: a pre-246 binary's paper writes are refused by
  `papers_require_tenancy` (document ingest and `POST /api/v1/papers` fail), and a 246 binary
  names columns and an index a pre-246 database lacks (its boot posture check also lists
  `papers` as FORCEd).
- **247**: public `maintenance_delete_claim_frames` (backlog 8ca08222) — `GRANT DELETE ON public.claim_frames TO epigraph_maintenance`, role-guarded
  like 158, and nothing else. An un-mark's reversal deletes the frame bindings its mark's
  repair copied onto the canonical (`copied_frames`); 070 gives the maintenance role no
  DELETE, so on a NOSUPERUSER maintenance login that statement failed with "permission
  denied for table claim_frames" and the whole un-mark rolled back, leaving the duplicate
  marked. A grant, not a definer: every definer here is owned by `epigraph_maintenance`, so
  a definer would need the same privilege (restricting its callers, as 161 does, does not
  help when the caller is the maintenance role itself). **Effective reach:** while 158
  stands, none new over bindings: the role already UPDATEs and INSERTs `claim_frames` (070)
  and can delete a whole frame, with its bindings, through 158's cascade. If 158's frame
  deletion is ever revoked, this grant becomes the role's one way to remove a binding, so
  weigh it in that decision; it deletes no frame and no BBA, so the un-mark stays correct
  either way. Also unblocks `scripts/migrate_provenance_bba.py --rollback` on a maintenance
  login. Pinned by
  `epigraph-engine/tests/unmark_unbinds_frame_on_maintenance.rs` (red without 247). Undo:
  `docs/runbooks/247-undo.sql`. **Deploy order:** none required; no binary change. The
  grant is skipped when `epigraph_maintenance` does not exist yet (as in 158); after
  migrating, or after creating the role later, check
  `has_table_privilege('epigraph_maintenance', 'public.claim_frames', 'DELETE')`.

- **248**: `role_attach_register_first_and_may_run_self` (backlog 30ec8d72, 1afdc93d).
  Re-states 166's `epigraph_attach_agent_to_role` and `epigraph_role_agent_may_run` (an
  md5 precondition refuses to apply over any other body; owners and grants unchanged).
  The attach verb now refuses `ROL03` (nothing written) an identity the host's
  registration would still ADOPT (never registered, no authored claim, and fresh by 161's
  own freshness scan, copied verbatim), because the attachment would make that first
  registration abort `AID09` for good; an identity the registration refuses anyway is
  attached as before. A direct maintenance INSERT into `role_agents` is unchanged.
  `epigraph_role_agent_may_run` answers a privileged session and an
  `epigraph_identity_attestor` login about any agent, and any other session only about
  its own stamped principal (`42501` otherwise), so an application session can no longer
  enumerate the role roster; `AgentRepository::role_agent_may_run` stamps the agent it
  asks about, transaction-local. This NARROWS 1afdc93d, it does not close it: the stamp is
  a session setting, and a session holding the application DSN can re-stamp per row inside
  one statement and still enumerate the whole roster; it stops enumeration only by code
  that stamps its own principal honestly (166 disclosed no less). Pinned by
  `epigraph-db/tests/role_attached_agents.rs`
  (`attaching_an_identity_the_host_has_not_registered_is_refused`, replacing the pinned
  AID09 case, and `may_run_answers_an_app_session_only_about_its_own_principal`). Undo:
  `docs/runbooks/248-undo.sql`. **Deploy order:** `epigraph-mcp-full` built with this
  file's repository change first (or together), for every copy on an application login,
  including the binary the host mounts into agent containers: an older binary asks
  unstamped and refuses to boot after the migration. Rolling that binary back after 248
  needs `248-undo.sql` first. The host asks on its attestor login, exempt by membership
  only: check `pg_has_role('<host attestor login>', 'epigraph_identity_attestor',
  'MEMBER')` before migrating. The attach refusal is decided at attach time: a binding
  that let the attach through and is removed before the first registration still leaves
  that registration to abort `AID09`.
- **249**: public `role_derivation_time_aware` (backlog 2b54c270, part 2). Re-states 195's
  `epigraph_role_derived_memberships(uuid, timestamptz)` so that it answers an instant T from
  what was recorded by T: an attachment counts from its `created_at`, a detach from its
  `detached_at` (the row asked about, every hop of a copy chain, the row made by name that
  ends the lineage walk, and the sticky detached-row read), a succession from its
  `attested_at`. A later detach, revert, edit or dated-back attach no longer changes the
  answer (or the roster's `--at`) for an earlier instant. An instant at or after the asking
  transaction's start (`p_at >= now()`) is the present: every record the snapshot sees
  counts, so every live gate (they ask at `now()` or `clock_timestamp()`) answers exactly as
  under 195, a detach committed after the transaction began included. Adds the plain index
  `idx_role_agents_agent_role (agent_id, role)`: the time-aware read of the row asked about
  cannot use 166's partial index, and without it every call paid a JIT compile (0.55 to
  0.8 s measured; 3 to 4 ms with it). Limits kept: the folder test still reads snapshots at
  any time, and the operator link, the client allowance and the group's status are read as
  they stand now (suspending a group later empties every earlier instant's answer). An md5
  precondition refuses (`55000`, nothing changed) over any body but 195's
  (`1c5c6925547d6aa0d0a54e718ce6bd47`); a later re-statement starts from 249's
  (`58caa9ae65e89485b4fac1bb26959fdd`). Signature, owner, ACL and `search_path` unchanged;
  no grant. Pinned by `epigraph-db/tests/group_role_membership.rs` (the 249 section: one
  test per kind of record, each failing on 195's body or on its conjunct reverted alone; one
  present-instant test per site that reads a record's time, each failing with that site's
  present clause reverted alone; the planner-estimate test that fails without the index; and
  two pins of the cross-folder limits of 195, part 1 of the item),
  `schema_contract.rs::migration_179_attached_arm_survives_at_head` (249's fragments) and
  `legacy_fleet_parent.rs` (`migration_249_refuses_to_restate_a_body_it_was_not_written_from`,
  `the_249_undo_restores_the_catalog_below_249`). Undo: `docs/runbooks/249-undo.sql`
  (restores 195's body byte for byte and drops the index; run it BEFORE `195-undo.sql`).
  **Deploy order:** after 195; no binary depends on it. The index is built inside the
  migration's transaction (writers of `role_agents` wait for it; the table is small).
- **250**: public `events_write_guards` (two guards on the provenance record).
  **Section 1** (backlog 062d7767): the maintenance role prunes `events` only
  through the SECURITY DEFINER `epigraph_prune_telemetry_events(retention_days)`,
  which deletes rows whose `event_type` is exactly one of
  `epigraph_prunable_event_types()` (`{tool.invoked}`, equal to
  `epigraph_db::PRUNABLE_EVENT_TYPES`) older than the window, and
  `REVOKE DELETE, UPDATE, TRUNCATE ON public.events FROM epigraph_maintenance`
  (it keeps SELECT and INSERT). Before this any maintenance session could
  delete or rewrite any `events` row, provenance included, and UPDATE alone
  could re-type a provenance row so the prune deleted it. The definer is owned
  by the owner of `events` (read from `pg_class`), never by the maintenance
  role, whose DELETE the revoke removes; the migration refuses (42501) if that
  owner is or is a member of `epigraph_maintenance`. EXECUTE to
  `epigraph_maintenance` only; the body also requires `epigraph_bypass()`. Its
  path is `pg_catalog, public, pg_temp` because each delete fires 001's
  INVOKER `cascade_delete_edges` (unqualified `DELETE FROM edges`); registered
  in `definer_search_path_ratchet.rs`. `RecallEventRepository::
  prune_telemetry_events` calls the definer and `count_prunable_events` reads
  the same list. `AgentRepository::delete`'s `actor_id` detach now needs the
  owner DSN (its callers are superuser test fixtures). Pinned by
  `epigraph-db/tests/events_telemetry_prune_definer.rs` (a maintenance
  session's DELETE / UPDATE / TRUNCATE of a `claim.created` row refused 42501;
  the prune on a maintenance session deletes only the expired telemetry row and
  its cascade still runs; the app role cannot execute it; the owner and
  grants; the type list; the undo),
  `app_role_table_lockdown.rs::neither_role_deletes_a_provenance_event_directly`
  and `epigraph-cli/tests/prune_recall_events_maintenance.rs` (the real binary
  on a non-superuser maintenance login). Undo: `docs/runbooks/250-undo.sql`.
  **Deploy order (coupled):** apply 250 and deploy the binary that calls the
  definer together, before the next `prune_recall_events` run; out of order
  the job exits non-zero having deleted nothing from `events` (no data loss).
  Before migrating, measure who owns `public.events` and whether that role is
  a member of `epigraph_maintenance` (the migration refuses if so).
  **Section 2** (backlog a278f16d): `claim.assessed` is reserved in the
  database, not only at the REST and MCP publish surfaces. New table
  `mass_function_masses_writes (mass_function_id PK, written_xact xid8)`: the
  top-level transaction that last wrote each mass function's masses, upserted
  by the maintenance-owned definer `epigraph_mass_function_masses_written()`
  from two AFTER row triggers on `mass_functions` (`..._ins` on INSERT,
  `..._upd` WHEN `OLD.masses IS DISTINCT FROM NEW.masses`). The application
  role holds no privilege on it; maintenance holds SELECT, INSERT, UPDATE. A
  side table rather than a column so `mass_functions` row images (stored and
  compared byte for byte by the K10 undo and other restore tools) keep their
  shape. The BEFORE INSERT
  OR UPDATE row trigger `events_assessment_guard` (WHEN the lower-cased type
  contains `claim.assessed`) runs the maintenance-owned definer
  `epigraph_events_assessment_guard()` (172's path, EXECUTE revoked from
  PUBLIC): a maintenance or superuser session (`epigraph_bypass()`) is
  admitted; any other session is refused 42501 for a padded (Unicode
  whitespace included, `epigraph_event_type_norm(text)` mirrors Rust's
  `str::trim`) or re-cased spelling, and for the exact type unless the
  payload's `mass_function_id`, `claim_id`, `frame_id`, `owner_agent_id` name a
  `mass_functions` row for that claim, frame and `source_agent_id` whose
  `mass_function_masses_writes.written_xact = pg_current_xact_id()`, and
  `actor_id = assessed_by`.
  So a record needs a masses write in the same transaction: a stranger's
  self-stamped no-op UPDATE (`SET masses = masses`), a caller-written stamp, a
  tenancy-only update, a savepoint rolled back, or a 32-bit xid match from
  another epoch is refused; a write under a savepoint is admitted. A validating
  trigger rather than a route-called definer: a definer the application role
  calls with its own payload would admit the same forgery. `assess_claim` asks
  `MassFunctionRepository::slot_holds_masses` (row locked) before its upsert
  and files no record when the slot already holds those masses (that upsert
  writes no masses, so its record would be refused). Residual: the tenancy
  GUCs are session-settable, so any application-DSN holder can genuinely
  rewrite a slot row's masses (or write them away and back) and hold a true
  record of that write; the database binds the record to a masses write, not
  to an authenticated identity. Pinned by
  `epigraph-db/tests/assessment_event_reservation.rs` (forgeries, spellings
  and malformed ids refused on a stamped `epigraph_app` session; the route's
  shape admitted and each binding field mutated; the stranger's touch and
  stamp write refused, a real rewrite admitted; savepoint and nested
  writes admitted, a rolled-back one refused; the epoch-aware bind; identical
  masses not recordable and detected; maintenance admitted, a pin) and
  `epigraph-api/tests/assess_writer_recorded.rs` (the route; an identical
  re-assessment on an application-role pool answers 200 with no second
  record). Undo: `docs/runbooks/250-undo.sql` (drops the table and its
  triggers too). Every masses write now costs one side-table upsert; rows of
  deleted mass functions are not removed (they name finished transactions).
  **Deploy order for section 2 (one way):** deploy the binary whose
  `assess_claim` skips the record for identical masses before or with 250;
  it runs on either side of it. The older binary on top of 250 answers 500 to
  an identical re-assessment (rolled back, nothing changes).
  **Operator data repair (not done by the migration):** rows of the type
  written before 250 are unchecked. `events.created_at` and
  `events.graph_version` are both caller-supplied, so neither is a trustworthy
  cut-off: IMMEDIATELY BEFORE applying 250, snapshot the ids, on the owner
  DSN, e.g. `CREATE TABLE ops_pre250_assessed AS SELECT id FROM events WHERE
  strpos(lower(event_type), 'claim.assessed') > 0` (deliberately broad: the
  guard's own WHEN test), then after migrating classify
  exactly those ids with `SELECT e.id, e.event_type, e.created_at, e.actor_id,
  CASE WHEN epigraph_event_type_norm(e.event_type) <> 'claim.assessed' THEN
  'other_type' WHEN mf.id IS NULL THEN 'no_slot_row' WHEN
  mf.claim_id::text IS DISTINCT FROM e.payload->>'claim_id' OR
  mf.frame_id::text IS DISTINCT FROM e.payload->>'frame_id' OR
  mf.source_agent_id::text IS DISTINCT FROM e.payload->>'owner_agent_id' THEN
  'fields_mismatch' WHEN e.actor_id::text IS DISTINCT FROM
  e.payload->>'assessed_by' THEN 'actor_not_assessed_by' ELSE 'consistent'
  END FROM events e JOIN ops_pre250_assessed p ON p.id = e.id LEFT JOIN
  mass_functions mf ON mf.id::text = e.payload->>'mass_function_id'`
  (`consistent` is necessary, not sufficient, for a genuine record). Rows
  outside the snapshot passed the guard, so the procedure can only
  over-classify. Drop the snapshot table afterwards.
- **251**: public `retracted_bba_guard_owner` (backlog 6bdac68f). Closes the residual 184
  and 194 recorded: a maintenance login could write a row of `mass_function_purge_grants`
  itself (the maintenance role held INSERT on it because its definers needed it) and then
  delete a retracted BBA with no audit row, and could set `epigraph.mf_unretract_id` and
  clear a retraction with no audit row (184's clear guard admitted any statement run as the
  maintenance role). Moving the definers to a NOLOGIN owner is not enough on its own: the
  definers write tables whose policies and triggers call maintenance-owned functions, which
  any maintenance login may `ALTER` (to SECURITY INVOKER, or onto a path that searches the
  session's `pg_temp` first for type names), and 184's INVOKER guard did not list `pg_temp`,
  so a session's own type in `pg_temp` could run its code as the owner. 251 therefore keeps
  the privileged frame tiny: `mass_function_purge_grants` becomes an append-only LEDGER
  (`kind` purge/unretract, `grant_login` = `session_user`, `granted_at`, and the consumption
  `consumed_at`, `consumed_login`, `consumed_row`; an identity key replaces (mf_id, xact_id);
  an index on (xact_id, mf_id, kind)), owned by the runner, with no trigger and no row
  security. `epigraph_bba_guard_owner` (NOLOGIN, no attribute, a member of no role, granted
  to none) holds only SELECT, INSERT and UPDATE of the three consumption columns on it, and
  owns exactly three SECURITY DEFINER functions on `pg_catalog, pg_temp` that touch nothing
  but the ledger: `epigraph_mf_guard_grant(kind, ids, reason, granted_by)` (EXECUTE:
  maintenance), `epigraph_mf_guard_consume(kind, id, row)` (EXECUTE: maintenance,
  application, a non-superuser `mass_functions` owner) and 194's `epigraph_mf_purge_granted`
  (now: unconsumed purge grants). 194's delete guard and 184's clear arm admit only by
  consuming a grant with `to_jsonb(OLD)`; the retract guard's path now lists `pg_temp` last.
  The purge and un-retract definers stay maintenance-owned and write their grants through
  `epigraph_mf_guard_grant` (the purge keeps them instead of deleting them; the un-retract
  no longer sets the marker, whose `proconfig` entry stays, inert). `REVOKE ALL` on the
  ledger from the maintenance role. `epigraph_bba_guard_owner_faults()` (SECURITY INVOKER,
  runner-owned, EXECUTE to the maintenance role): every way the owner or the ledger could
  be reached, `{}` when sound (a member of it, ADMIN-only grants included; ADMIN OPTION on
  it; any non-superuser CREATEROLE role; any other role that can write the ledger,
  `pg_write_all_data` included; the owner's attributes, memberships, extra objects or ledger
  DELETE/TRUNCATE/UPDATE; a trigger or row security on the ledger); the migration refuses
  `55000` unless it is `{}` at the end, and `epigraph-tenancy-backfill verify` reports every
  fault. Preconditions (`55000`, nothing changed): the md5 and `proconfig` of the five bodies
  it re-states are those at 250 (retract guard, delete guard, helper, purge and un-retract
  definers; the retract guard may also be on `pg_catalog, public, pg_temp`, the interim
  mitigation of backlog eff4aaf5), and `epigraph_maintenance` exists. A login that may not create the role or
  re-own to it is refused `42501`. An existing owner role holding the maintenance role (an
  earlier draft of this change) has that membership revoked. What a maintenance login can
  still do: call `epigraph_mf_guard_grant` itself (the definers its role owns must) and then
  delete or un-retract, as it could through the definers; the ledger keeps a row it cannot
  remove, naming its login and the row's content. Not changed: 184's MARK arm still admits a
  maintenance session. Pinned by `epigraph-db/tests/bba_guard_owner.rs` (what runs as the
  owner at head, the fault check calibrated on every way to reach it, the bodies before,
  the refusals, the earlier draft's membership, the undo), `bba_retract.rs`
  (`no_session_runs_its_own_code_as_the_ledger_owner`: a `pg_temp` type trap through the
  un-retract definer, a flipped maintenance-owned definer, a flipped statement trigger and
  the ledger's own functions, on real maintenance and application logins; the forged clear
  and the ledger row of a real un-retract), `mass_function_purge_guard.rs` (d, d2, d3, d4,
  e, f, g), `schema_contract.rs`, `epigraph-cli`'s register test and
  `verify_reports_a_ledger_another_role_can_write`, and `operator_delete_frames.rs` (the
  census). Undo: `docs/runbooks/251-undo.sql` (restores the five bodies, the retract guard
  on `pg_catalog, public, pg_temp` rather than 184's path, and 194's table shape; keep the
  ledger first; leaves the role and names the statement that drops it).
  Slot assigned by the 2026-11-22 backlog triage; checked before claiming: no migration on
  main or any origin branch carries a `251`. **Deploy order:** install the `delete-frames`
  built with 251 together with it (an older one refuses its purge over 251, rolled back);
  the API and MCP binaries need no change. **Validated on a throwaway database
  when written.**
- **252**: `admin_audit_agent_key_events` (backlog 6492de67). Re-states 112's
  `epigraph_admin_audit_write` (an md5 precondition refuses to apply over any other body)
  to accept two more event types, `agent_keys.admin_rotate` and `agent_keys.admin_revoke`,
  beside `workflows.admin_write`; ADM01/ADM02/ADM03 and the row it writes are 112's. Path
  `pg_catalog, public, pg_temp` (190's); owner and grants unchanged. The API's
  `rotate_agent_key` / `revoke_agent_key` write one such row when a `claims:admin` caller
  changes ANOTHER agent's key, on the key change's own transaction; the override now also
  needs a live `claims:admin` grant on the token's client record (ADM02, 403). Pinned by
  `epigraph-db/tests/admin_audit_agent_key_events.rs` (the accepted and refused types, the
  grant re-check, the path, the precondition, the undo) and
  `epigraph-api/tests/agent_mutation_auth_test.rs`. `epigraph_agent_key_set_status` is not
  touched (a later re-statement starts from 163's body). Undo:
  `docs/runbooks/252-undo.sql` (roll the binary back first). **Deploy order:** migrate
  FIRST: a binary ahead of 252 is refused ADM03 on every admin rotation or revocation of
  another agent's key (self-rotation and self-revocation are unaffected).
- **253**: `reown_legacy_edges_excludes_server_signers` (backlog 2f39eee7). Re-states 120's
  `epigraph_reown_legacy_edges_to_signer` (an md5 precondition refuses to apply over any other
  body; the path stays 190's `pg_catalog, public, pg_temp`). The function now excludes every
  server signer itself, on every call, whatever `p_exclude_signers` says: (a) every agent named
  `epigraph-api-signer` (the API's registered edge signer), (b) every agent that signed a claim
  another agent authored (the MCP server signs its callers' claims), (c) every agent that signed
  an edge whose `writer_group_id` is neither world nor the group the function would re-own that
  signer to (an HTTP route's edge records its caller's group), (d) every agent with an attested
  `signing` key row (any status) that has signed an edge and authored no claim (a server agent
  provisioned with its own signing row). A wrong exclusion only leaves an
  edge world-owned (administrative), the safe direction. `p_exclude_signers` stays mandatory
  (RLE01) for the legacy bulk attestation keys, and for an API signing with another agent's bare
  public key that no arm names (boot warned about that shape; since backlog d03c7e78 it refuses
  it unless `EPIGRAPH_API_ALLOW_BORROWED_SIGNER=1`). The audit row gains
  `auto_excluded_signers` (count) and `auto_excluded` (the excluded ids per arm) and says
  `migration` 253. Arms (b) and (c) read `claims` and `edges` once per call. Owner and
  grant unchanged. Pinned by `epigraph-db/tests/writer_owned_edges.rs`
  (`the_legacy_reown_never_follows_a_server_signer_whatever_the_list`, each arm
  mutation-tested; `the_253_undo_restores_120s_body_on_190s_path`). Undo:
  `docs/runbooks/253-undo.sql`. **Deploy order:** none required; no binary calls the function.
- **254**: public `hierarchical_cycle_walk_definer` (backlog 7149132e). Adds the SECURITY
  DEFINER `epigraph_edges_reach(from, to, relationships)`, which answers whether `from`
  reaches `to` along in-force edges of the named relationships, read with definer rights
  (not row-security filtered). Only `invokes`, `executes` and `depends_on` may be walked
  (anything else, an empty set or a NULL is 22023). `EdgeRepository::reaches_in_force_conn`,
  the cycle guard of MCP `link_hierarchical`, now calls it instead of walking inline on the
  caller's stamped transaction, so a cycle closed through an edge the caller cannot read is
  refused (before, the walk skipped that edge and the cycle was written). The refusal names
  only the two endpoints the caller already read. The advisory lock stays a separate,
  earlier statement in the Rust caller (a STABLE function reads its calling statement's
  snapshot). Owned by `epigraph_maintenance`, EXECUTE revoked from PUBLIC and granted to
  `epigraph_app` and `epigraph_maintenance` (guarded, as in 193); registered in
  `tenancy_backfill.rs` `DEFERRED_DEFINER_FUNCTIONS` (a non-member owner fails OPEN).
  Pinned by `epigraph-db/tests/edge_reach_definer.rs` (the hidden-edge walk on an
  `epigraph_app` stamp, the relationship refusal, the catalog shape, the two-session
  advisory-lock race) and `epigraph-mcp/tests/link_hierarchical_hidden_cycle.rs` (the
  refusal end to end on the application role, nothing written, no hidden id named).
  Does not repair cycles that already exist. Undo: `docs/runbooks/254-undo.sql`.
  **Deploy order:** migrate BEFORE rolling out a 254 binary: without the function every
  cycle-checked `link_hierarchical` call fails 42883 and writes nothing. Undo only after
  rolling every 254 binary back.
- **255**: public `paper_licence_operator_only` (backlog 9ee6799d). Makes 226's
  "an operator sets `papers.licence`" an enforced rule. `epigraph_app` loses table-level
  INSERT and UPDATE on `papers`; it gets back INSERT on every column except `licence` (read
  from the catalog) and UPDATE on `title` and `journal` only (an allowlist). So an
  application session can neither UPDATE a paper's licence, nor INSERT a paper naming one
  (pre-registering a not-yet-ingested DOI as open), nor set it in an `ON CONFLICT DO
  UPDATE`, nor UPDATE `doi` or `id` to move an open-licensed row onto a paywalled DOI
  (ingest finds the paper by DOI, then reads that row's licence); SELECT and DELETE are
  unchanged, and the request path's writers (`PaperRepository::get_or_create`,
  `POST /api/v1/papers`) INSERT only `doi`, `title` and `journal` and UPDATE only `title`
  and `journal`. The operator path is the SECURITY DEFINER
  `epigraph_set_paper_licence(paper uuid, licence text, reason text)` on 172's form, owned by
  `epigraph_maintenance`, EXECUTE revoked from PUBLIC and `epigraph_app`: it refuses a blank
  reason or an unknown paper (`LIC01`..`LIC03`, 22023), sets or clears (NULL) the licence
  (226's CHECK still applies), writes one `security_events` row `paper.licence_set`
  (paper, DOI, previous, new, reason, session user) and returns the previous licence. A
  RESTRICTIVE insert policy `security_events_paper_licence_privileged` reserves the
  `paper.licence` event prefix (case- and blank-insensitive) for a privileged or definer
  frame stamped `now()`, as 123 does for `platform.`. Re-states the column comment. Refuses
  (`LIC09`, 55000, nothing applied) if `epigraph_app` can still INSERT `licence`, or UPDATE
  any column but `title` and `journal`, by any route afterwards. A later migration that adds
  a `papers` column the request path writes must grant it to `epigraph_app` column-level, and
  one the request path UPDATEs must also extend the allowlist in
  `paper_licence_operator_only.rs` (which fails until it does). **Not closed:** the maintenance DSN can still UPDATE `licence` directly, without
  the audit row (as in 123); the application role could still write publisher text into
  `evidence.raw_content` directly (closed for literature and figure rows by 349); licences set before 255 carry no audit row. Pinned by
  `epigraph-db/tests/paper_licence_operator_only.rs` (each refusal mutation-tested, the
  `doi`/`id` re-point refused, the application writers as controls, the column ratchet, the
  definer's audit) and
  `paper_licence_operator_only_undo.rs`; `epigraph-mcp/tests/ingest_evidence_passage_retention.rs`
  now sets licences through the definer. Undo: `docs/runbooks/255-undo.sql`. **Operator
  path:** on the maintenance DSN, `SELECT epigraph_set_paper_licence('<paper id>',
  'CC-BY-4.0', '<where the licence was read>');` (by id: DOI spellings are canonicalised in
  the application). **Deploy order:** none required; no binary depends on it.
- **256**: `derived_writer_scope_read_committed` (backlog a8cabb45). Re-states 166's
  `epigraph_require_writer_scope` (an md5 precondition refuses to apply over any other body)
  so that 165's role-DERIVED writer arm admits a write only under READ COMMITTED. Under
  REPEATABLE READ or SERIALIZABLE the derivation reads the transaction's first snapshot, so an
  assignment or binding ended by another session after it still read as live and the writer
  kept writing into the role's group (165's documented residual); 166 had closed that for
  agents only (ROL01), leaving a human role holder. Now, under any level other than READ
  COMMITTED, a write the derived arm would admit is refused OPL02 ("a write through a role
  binding is admitted only under READ COMMITTED"), after the privileged-session exemption;
  122's direct arm and both existing OPL02 refusals are unchanged. Same signature, STABLE,
  owner, grants and search path. The derivation (`epigraph_role_derived_memberships`, 195's
  body) and `epigraph_live_memberships` (235's body) are NOT touched. Residual: 122's direct
  arm reads `group_memberships` through the same snapshot. Pinned by
  `epigraph-db/tests/derived_writer_scope_read_committed.rs` (an assignment or binding ended
  from a second session mid-transaction: the REPEATABLE READ and SERIALIZABLE writer is
  refused, and lands on 166's body; READ COMMITTED, direct-arm, privileged and agent
  controls; the undo, twice, and both refusals over a foreign body) and
  `schema_contract.rs::migration_165_derived_arms_survive_at_head`. Undo:
  `docs/runbooks/256-undo.sql` (run it before `166-undo.sql`). **Deploy order:** none; no
  binary depends on it. Before applying, measure that no login writing as a human principal
  on the application role has a non-default `default_transaction_isolation`
  (`pg_db_role_setting`): such writes through a role binding are refused after 256.
  **Validated on a throwaway database when written.**
- **257**: `operator_link_retire_owner_role` (backlog 9cec11f7). After 191 a maintenance
  LOGIN inherited the maintenance role's UPDATE (retired) on `operator_links`, so it could
  retire a link with a direct UPDATE that took no `epigraph.operator_links` advisory lock
  (unserialised against the link writers and membership grants) and whose audit `via` /
  reason came from a session-settable setting. Creates `epigraph_operator_link_retirer`
  (NOLOGIN, a member of `epigraph_maintenance` only; an existing role with any elevated
  attribute, LOGIN, or another membership raises 55000, as does a non-superuser that is a
  MEMBER of it in any form (an ADMIN-only grant included), holds ADMIN OPTION on it, or is
  CREATEROLE; `tenancy_backfill verify` re-runs that isolation check later), re-owns
  `epigraph_retire_operator_link` to it (EXECUTE still the maintenance role's alone), and
  moves UPDATE (retired) from `epigraph_maintenance` to it: the verb is the only
  non-superuser path, and a direct UPDATE is refused 42501. Re-bodies 191's
  `epigraph_operator_links_retire_only` (md5 precondition): a non-superuser flip outside the
  verb is refused (OLR05, 42501; the arm holds if the column is ever re-granted), and every
  UPDATE outside the verb, a superuser's included, clears `epigraph.operator_link_retire`
  before the audit trigger reads it, so an audit row's `via` / reason are the verb's or
  `direct` with none. A superuser still retires directly (outside every guard), now always
  audited `via = direct`. Also re-bodies 191's verb and `epigraph_operator_links_audit` (md5
  preconditions; owners, ACLs and paths kept) so a `--revoke-membership` retire records each
  revoked membership's id and role in the audit row (`revoked_memberships`, `[]` when none;
  backlog 452a1330), not only the count. If the migrating login is not a superuser, or
  cannot create the role, grant it, or re-own the verb, the file NOTICEs and keeps 191's
  owner and grants; the guard's new arms stay off, and `tenancy_backfill verify` reports it
  as a FAIL (`DEDICATED_OWNER_DEFINERS`; a role that is not isolated is a FAIL too).
  Pinned by `epigraph-db/tests/operator_link_retire.rs`,
  `schema_contract.rs::migration_191_retire_operator_link_is_owned_and_granted` and
  `operator_link_retire_owner_undo.rs`. Undo: `docs/runbooks/257-undo.sql`. **Deploy order:**
  none against other migrations; apply as a superuser, on a cluster with no non-superuser
  CREATEROLE role (257 refuses otherwise). A cluster with no superuser (a managed service
  whose admin login is CREATEROLE) is an unsupported configuration for this control: 257
  takes the NOTICE path, and a hand-provisioned role fails `verify`'s isolation check
  because that admin login is CREATEROLE (and, on PG 16, holds ADMIN on a role it
  creates). **Validated on a throwaway database when written.**
- **258**: public `registry_endpoint_tenancy` (backlog a07c25c0). A `frame`,
  `context`, `perspective` or `community` edge endpoint contributes its own row's
  tenancy (062's `owner_group_id`, `visibility`) to the edge's meet. Re-states 246's
  `epigraph_node_tenancy(uuid, text)` with the four arms and 246's
  `epigraph_propagate_tenancy()` with a LEFT JOIN per table per endpoint (nothing else
  in either body changes; CREATE OR REPLACE keeps owner and ACL, and the owner is
  re-set). Re-meets, once, every edge with a non-public registry endpoint (group meet
  only, never widening; an already-private edge keeps every group it requires, so a
  legacy declaration becomes co-owned; an edge that would need three groups is held;
  an edge whose other endpoint no longer exists is skipped, since writing it would
  trip `edges_validate_refs` and abort the migration) and RAISEs a NOTICE with the
  counts. So an edge from a public claim onto a
  group-private registry row is that row's group's, and one onto another group's
  claim is co-owned. Not changed: re-tenanting a registry row does not re-meet its
  edges by itself (no trigger on the four tables, as on `workflows`);
  `epigraph-tenancy-backfill run --entity registry-edges` (with `--dry-run` first) is
  the repair, and `verify` fails while such an edge is off its meet or held. A GUARD
  refuses to apply 258 unless both functions still hold 246's bodies (md5 of
  `prosrc`; 258 was written against 219's and rebuilt over 246's, which re-stated
  both first, when the two were merged); the undo carries the same guard against
  258's bodies and restores 246's. Pinned by
  `epigraph-db/tests/registry_endpoint_tenancy.rs` (application role, per type),
  `epigraph-db/tests/registry_endpoint_tenancy_undo.rs` and
  `epigraph-cli/tests/backfill_idempotence.rs`. Must run as the maintenance role or a
  superuser (it refuses otherwise). Undo: `docs/runbooks/258-undo.sql` (tested: run
  twice, it returns the `public` catalog to below 258; the edges it narrowed stay
  narrowed). **Deploy order:** migrate, then run the `epigraph-tenancy-backfill` built
  with it (`verify`). Another open change re-stating the same two functions must be
  re-stated over the merged body (the guard of whichever applies second refuses).
- **259**: public `plan_step_skeleton` (backlog a1474e22). Adds the definer
  `epigraph_plan_step_skeleton(workflow uuid, visible uuid[])`: a plan's `executes` edges
  (every level, in the plan-order readers' key: ordinal, `created_at`, claim id) and the
  `step_follows` pairs among their targets, read UNFILTERED, with every claim not in
  `visible` masked to a per-result token. `WorkflowRepository::plan_step_claim_ids` (the
  outcome reports' `step_index` lookup) now orders the WHOLE plan through it and lists the
  caller's steps only up to the first one it cannot read, AND only on the slots where that
  order agrees with the order the caller's own rows give (the definer masks claims, not
  edges, so a hidden edge between visible steps may refuse a slot but never move one). A
  hidden unindexed step inside a plan's chain (an `add_step` insert another group owns) no
  longer shifts the visible steps after it onto its slot. Owned by `epigraph_maintenance` (registered in
  `epigraph-tenancy-backfill verify`: fails OPEN under another owner), EXECUTE revoked from
  PUBLIC, granted to `epigraph_app`. Pinned by
  `epigraph-mcp/tests/hierarchical_outcome_stamped_reads.rs` (app role: the hidden chain
  member, the member control, a hidden step of another plan, a hidden trailing ordinal, a
  hidden `step_follows` edge and a hidden second `executes` edge between visible steps) and
  `epigraph-db/tests/plan_step_skeleton_definer.rs` (owner, grants, masking, the undo). Undo:
  `docs/runbooks/259-undo.sql`. **Deploy order:** migrate BEFORE the binary; a 259 binary
  calls the definer on every outcome report that names a step.
- **260**: public `edge_declared_tenancy` (backlog 969f01f6). Adds
  `edges.declared_owner_group_id` and `edges.declared_co_owner_group_id` (nullable, no
  default, no foreign key) and the definer trigger `edges_tenancy_declared`
  (`epigraph_edges_record_declaration()`, 172's search-path form, owned by
  `epigraph_maintenance`), BEFORE INSERT OR UPDATE OF source_id, target_id, firing right after
  `edges_tenancy`: a `group` row whose endpoints are both public (the tuple 072's no-widening
  arm kept) records its (owner, co-owner) as the declaration; every other INSERT records none,
  whatever the caller bound; a re-point carries the row's record unchanged (never creates
  or discards one). Records the existing
  declarations once (every `group` edge whose endpoints are both public now, by the trigger's
  own oracle `epigraph_node_tenancy`: claim, evidence and workflow endpoints by a join on
  their tables, every other endpoint by one oracle call per distinct node, so from 258 on an
  edge onto a group-private frame, context, perspective or community records none; edges
  with a dangling endpoint are skipped and counted in a NOTICE). `edges_owner_immutable` also watches
  the two columns (a non-privileged change is 42501). `epigraph_edges_tenancy` and
  `epigraph_propagate_tenancy` are NOT re-stated. The privatization re-meet
  (`PrivatizationRepository::recompute_boundary_meet_conn`) reads the record: a declared edge
  is never readable outside its endpoints' meet; it keeps owner and visibility, narrowed to
  the intersection with its meet (co-owner) when that is expressible, otherwise (stacked
  states only) it takes the meet, keeping the declared owner where the meet allows; a revert
  restores the declaration exactly; each such edge is recorded in the plan's audit trail
  (`kind = 'edge'`, `edge.hold` / `edge.unmet`). Pinned by
  `epigraph-db/tests/privatization_declared_edges.rs` (record, forgery, immutability, re-point,
  apply/revert of claim and workflow edges with app-role reads, the inexpressible and stacked
  cases bounded by the meet, the backfill, the undo) and
  `epigraph-api/tests/privatization_declared_edges.rs` (the apply and revert jobs). Undo:
  `docs/runbooks/260-undo.sql`. **Deploy order:** migrate BEFORE rolling out the 260 binary
  (its re-meet reads the new columns; on an unmigrated database it fails with 42703, moot while
  the privatization lifecycle answers 501 under D9); undo only after rolling it back. The ADD
  COLUMN's ACCESS EXCLUSIVE lock on `edges` is held through the backfill's scan of the `group`
  edges: apply in a maintenance window after measuring
  `SELECT count(*) FROM edges WHERE visibility = 'group'`. **Order with #1022 (258):** merge
  after #1022; safe either way (260 first records a pre-existing `group` edge onto a
  group-private registry row as declared, as its trigger would until 258 applies; still
  bounded by the meet; measure the non-public rows of the four registries). **Validated
  on a throwaway database when written.**
- **261**: public `jobs_run_after` (backlog 6cf042a9). Adds `jobs.run_after
  timestamptz` (nullable, no default, no CHECK: a catalog change, no scan), the
  earliest time a pending row may be claimed; NULL means due now. The drain
  (`jobs_drain::drain`) used to put a retryable failure straight back to
  `pending`, so the next timer run re-ran it whatever `JobHandler::backoff`
  declared; it now writes `now() + handler.backoff(retry_count - 1)` on the
  database clock (`PostgresJobQueue::requeue_after`), and the claims
  (`dequeue_of_types`, `JobQueue::dequeue`) and `count_pending_of_types` skip a
  row whose time has not come. Enqueuers never write it. No grant, policy,
  function or trigger. Pinned by `epigraph-jobs/tests/requeue_after_test.rs`,
  `epigraph-api/tests/drain_jobs.rs` and
  `epigraph-db/tests/jobs_run_after_undo.rs`. Undo: `docs/runbooks/261-undo.sql`
  (tested: run twice, it returns the `public` catalog to below 261); a deferred
  row becomes due at once, as under the older drain. Slot 261 was assigned to
  this batch; checked before claiming: no migration on main or any origin
  branch carries a `261`. **Deploy order:** migrate before rolling out the 261
  `drain_jobs` (its claim names the column; on an older schema every run fails
  with 42703); an older `drain_jobs` ignores it; undo only after rolling every
  261 `drain_jobs` back. **Validated on a throwaway database when written.**
- **262**: `stop_decomposes_to_factor_mint` (backlog 444b1f4a: a decomposition is a query
  over its atoms, not a BP coupling). Re-states 217's `auto_create_factor_from_edge` (an md5 precondition refuses to apply
  over any other body) with one addition: an early `RETURN NEW` for a `decomposes_to` edge, so
  the edge trigger mints no BP factor for a decomposition. `edge_to_factor_type` is unchanged
  (graph views, clustering and the atlas flow read it for edge weights). The dedup / supersede
  cascades' set form of the body (`REGENERATE_EDGE_FACTORS_SQL`) skips `decomposes_to` in the
  same change. Existing rows are NOT deleted here: the operator runs
  `decomposes_to_factor_sweep` (epigraph-cli) on the maintenance DSN, which exports a manifest
  of every factor `bp_readable_factor_sql` hides (keyed and legacy) and, with `--apply`,
  deletes exactly those rows (`--restore <manifest>` re-inserts them). Owner and grants
  unchanged. Pinned by `epigraph-db/tests/factor_repo_bp_readable.rs::trigger_mints_no_decomposes_to_factor`,
  `unmark_duplicate.rs::mark_gives_the_canonical_a_factor_for_every_edge_it_inherits`,
  `epigraph-api/tests/bp_atom_level_retire_apply.rs::bp_parallel_supports_and_decomposes_to`
  and `epigraph-cli/tests/decomposes_to_factor_sweep.rs`. Undo: `docs/runbooks/262-undo.sql`
  (re-states 217's body; swept rows come back only through `--restore`). Undo 262 BEFORE
  217: `217-undo.sql` re-states 038's body with no precondition, so run first on a database
  at 262 it silently drops the skip too. **Deploy order:**
  migrate; deploy the binaries (the cascade change); then `decomposes_to_factor_sweep
  --manifest-out <file>` (dry run; EXPLAIN its selection and pass `--statement-timeout-ms`
  on a large corpus), review, `--manifest-out <new file> --apply --expect <file>` (refused
  unless the live selection is exactly the reviewed one), and `--remaining` must print 0.
- **263**: `person_team_groups_and_invitations` (backlog ee9e05b4). A Person (a registered
  human operator, signed in as themselves) creates a keyless team group in 164's
  `did:epigraph:group:` namespace and becomes its one admin
  (`epigraph_person_create_team_group(name, reason)`; one active group per name PER CREATOR,
  TGP06), recorded in the new `person_team_groups`; only those groups are invitable (an
  operator-made 164 team group has the same shape and its admins get TGP07, so its roster
  stays the operator's audited verbs'). A live admin invites another Person
  (`epigraph_invite_to_team_group(group, invitee, role, reason)`), which writes a `pending`
  row in the new `group_invitations` and NO membership; only the invitee accepts
  (`epigraph_accept_group_invitation`: one new roster
  row at the invited role, decided under the group row lock the 164 verbs take, refused
  TGP05 once answered or when its sender is no longer a live admin) or declines
  (`epigraph_decline_group_invitation`). Two reads: `epigraph_my_groups()` and
  `epigraph_my_group_invitations()`. All SECURITY DEFINER on 172's path, owned by
  `epigraph_maintenance`, EXECUTE to `epigraph_app` only; the caller is
  `epigraph_principal_id()`; operated agents and delegated run tokens are refused TGP01.
  **This reverses 164's boundary for Person-made groups:** 164 kept roster writes
  maintenance-only because a holder of the application credential can stamp any principal;
  263 keys them on that stamp, so such a holder can forge an invite and its acceptance (header
  section 2). Detection only: every audit row carries `session_user`. Accepting also gives
  the invitee's live-linked agents read access (234), and write access at writer/admin (206).
  Re-states 176's two team-group guards (md5 precondition; the undo has one too, accepting
  263's or 176's bodies) with one admission each, on
  INSERT only: a row of the new `team_group_roster_grants` (194's purge-grant shape, keyed
  on `pg_current_xact_id()`, no application privilege) that the definer writes for the one
  row it inserts and deletes before it returns; every other path keeps 176's GRM05 / GRM06
  text. One `group.` audit row per act (`team_created`, `invitation_created`,
  `member_added` with `arm = 'invitation'`, `invitation_declined`), attributed to the
  caller, without 164's caller-settable `actor`. `group_invitations` is FORCEd with
  privileged policies only (166's shape). Refusal codes TGP01..TGP09 (header section 6).
  Registered in `tenancy_backfill.rs` (both registers) and `elevation_arms_census.rs`.
  Pinned by `epigraph-db/tests/person_team_groups.rs`,
  `epigraph-db/tests/person_team_groups_undo.rs`, and the REST and MCP twins'
  app-role tests. Undo: `docs/runbooks/263-undo.sql` (tested: run twice, it returns the
  `public` catalog to below 263, restoring 176's guards byte for byte, and refuses 55000
  over a guard a later migration re-bodied; it LOSES every invitation row and the
  `person_team_groups` record, and keeps the groups and memberships). Checked before
  claiming: slot 263 was assigned to this change. **Deploy order:** migrate, then roll out
  the binary that
  serves the routes and tools (a binary ahead of the migration answers 42883 on them); human
  OAuth clients need `groups:write` / `groups:read` granted to reach them. **Validated
  on a throwaway database when written.**
- **264**: public `role_successor_restore` (backlog 9073f0a5). Adds the maintenance-only
  SECURITY DEFINER `epigraph_restore_role_successor(role, root, successor, valid_to, reason)`:
  after a role's root identity was detached, re-attaching it by name did not give the group back
  to its running successor, whose old succession copy (chained to the root's DETACHED row) still
  covered the window (166's follow copies into gaps only), so recovery was the manual
  detach-the-stale-copy-then-attach-by-name pair. The verb does that pair in ONE audited act,
  under 107's and 166's advisory locks: it attaches the root by name (or keeps its live row made
  by name; a root that never held a row made by name for the role is refused, so a middle
  identity cannot be named to undo its own detach), then, only where a copy written fresh from
  the root's row would admit the successor
  (179's folder rule against the root; 195's sticky detach on the successor; every row of its
  covering copies' chains below the root's row live; 195's walk up `agent_succession` reaching no
  other detached identity), detaches the successor's covering rows and attaches it by name until
  the root row's end (a finite end ends the successor with the root). The walk runs before the
  "nothing to do" answer, so `successor_unchanged` means admitted. Refusals are `ROL04`, nothing
  written. Writes one `platform.role_successor_restored` audit row (with its `outcome`, also when
  only the root was attached) beside 166's per-row events, and reports
  registered descendants still out. No body is re-stated: the derivation, the registration and
  the follow are unchanged (so it does not depend on any re-statement of
  `epigraph_role_derived_memberships`). `epigraph-operator restore-role-successor` drives it
  (dry run by rollback). Owned by `epigraph_maintenance`, EXECUTE for that role only (revoked
  from `epigraph_app`), `search_path = pg_catalog, pg_temp`. Pinned by
  `epigraph-db/tests/role_successor_restore.rs`. Undo: `docs/runbooks/264-undo.sql` (roll the
  CLI back first). **Deploy order:** migrate first, then the CLI.
- **266**: public `compromised_revoke_pass_cap` (backlog 51fe91bf; slot 266 assigned
  by the 2026-11-22 backlog triage). Re-states 214's `epigraph_revoke_passkey_compromised(uuid,
  text)` (same signature, result columns, isolation refusal, lock-and-walk fixpoint, UPDATE
  and audit mode) with one change: the pass cap is read once, before any lock, from the
  setting `epigraph.compromised_revoke_max_passes`, used only when it is one or two digits
  from 1 to 31; anything else (unset, empty, non-numeric, 0, negative, 32 or more) leaves
  214's 32. The setting can only LOWER the cap, so it can only turn a revoke whose lineage
  grew during its lock wait into the 40001 refusal with nothing revoked; it never revokes
  less or loops longer. It exists so that the refusal, which 32 passes made unreachable,
  is tested. The 40001 HINT now names the setting. A precondition checks the md5 of 214's
  body (`645f997359d64646702e3db2f86ed7ca`) and RAISEs `55000` (changing nothing) over any
  other. Owner and grants unchanged; it stays registered at 200 in `tenancy_backfill.rs`.
  Pinned by `epigraph-db/tests/pending_admin_acts.rs`
  (`the_compromised_revoke_refuses_40001_once_its_pass_cap_is_spent`,
  `the_pass_cap_setting_never_refuses_an_ordinary_revoke`,
  `the_266_undo_restores_214s_compromised_revoke`). Undo: `docs/runbooks/266-undo.sql`
  (tested: run twice, it returns the `public` catalog to 265's; it refuses `55000` over any
  body but 266's or 214's); run it BEFORE `214-undo.sql`. **Deploy order:** no binary
  depends on it and none sets the setting; apply whenever. Operator note: a value set on
  the role or database (`ALTER ROLE .. SET`) would apply to every revoke; clear it with
  `ALTER ROLE epigraph_maintenance RESET epigraph.compromised_revoke_max_passes`.
- **267**: `mass_functions_bba_slot` (backlog 1777638e, the residual of 63bb3d2e). Edge,
  evidence and assessment BBAs are keyed on `mass_functions`' own slot (`slot_kind` in
  `edge` / `evidence` / `assessment`, `slot_id`, both nullable, no foreign key) instead of a
  pseudo-row of `perspectives` (`perspective_type` `edge` / `evidence`), so `perspectives`
  holds viewpoints only. A slot row is one a slot writer wrote (typed `edge` named
  `edge_factor`, typed `evidence` named `evidence_grounded`). It moves every slot-keyed row
  (`perspective_id` to the slot: an edge's for an edge-typed row or an `edge_factor` row on
  an edge's id, an evidence row's for a key that is an evidence row's id whatever the label,
  otherwise an assessment for `discount`), FAILS CLOSED (55000, nothing changed) on a row it
  cannot classify (A1), on a slot-shaped row it would leave behind or an `edge_factor` row
  whose edge is gone (A3), on a
  `community_members` row naming a slot row (A2), on an edge naming a slot row as a
  `perspective` endpoint (A4: it would dangle; a past `dekg migrate` wrote CONTRIBUTES_TO
  edges from every BBA's perspective) and on a perspective typed `edge` / `evidence` under
  another name (A5: a viewpoint, `create_perspective` never validated the type); rebuilds the unique key as
  `mass_functions_unique_per_key UNIQUE NULLS NOT DISTINCT (claim_id, frame_id,
  source_agent_id, perspective_id, slot_kind, slot_id)` with `mass_functions_slot_shape`
  and `idx_mass_functions_slot`; deletes the slot rows (a perspective that is not a slot
  row is kept even when BBAs move off it: it is a viewpoint 267 has no copy of) and
  adds `perspectives_not_bba_slot` (a `create_perspective` with either type is then refused
  with 23514).
  Re-states 194's `epigraph_cascade_delete_edge_bbas`, 115's `epigraph_dedup_move_bbas`
  and 120's `epigraph_record_cascade_deferral` on the slot (an md5 precondition refuses to
  apply over any other body) and adds `epigraph_edge_bbas_keyed(uuid)` (SECURITY DEFINER,
  owner `epigraph_maintenance`, EXECUTE to `epigraph_app` and `epigraph_maintenance`):
  whether any writer's BBA is keyed on an edge's slot, answered only to the edge's writer,
  which the edge-withdraw path asks before it records an `edge_retract` deferral. It also
  re-states 243's `epigraph_foreign_belief_cache` (md5 precondition on 243's body; added
  when the 2026-11-23 staging integration merged 267 over 243): only its inlined owner-rule
  predicates change, to read the slot, so a moved edge-factor row is admissible through its
  edge slot alone and never through a NULL `perspective_id`; the undo re-states 243's body.
  Pinned by `epigraph-db/tests/foreign_cache_repoint.rs` (the body carries the Rust predicates
  verbatim) and by
  `epigraph-db/tests/bba_slot_migration_267.rs` (the legacy shapes, each refusal, the
  undo), `perspective_list_internal_types.rs`, `perspective_evidence_fk_tests.rs`, and the
  writer tests `epigraph-mcp/tests/bba_slot_writers.rs` and
  `epigraph-api/tests/assess_canonical_frame.rs::the_assessment_slot_is_a_column_and_writes_no_perspective`.
  Before migrating, measure on the deployed database. Below, SLOT stands for the slot-row
  test `((p.perspective_type = 'edge' AND p.name = 'edge_factor') OR (p.perspective_type =
  'evidence' AND p.name = 'evidence_grounded'))`, the exact set 267 deletes; each query
  computes what the migration computes:
  - what 267 deletes and moves: `SELECT p.perspective_type, p.name, count(*) FROM
    perspectives p WHERE p.perspective_type IN ('edge','evidence') GROUP BY 1, 2` and
    `SELECT p.perspective_type, mf.combination_method, count(*) FROM mass_functions mf JOIN
    perspectives p ON p.id = mf.perspective_id WHERE SLOT GROUP BY 1, 2` (A1 refuses an
    `evidence`-typed row whose label is neither `auto_wire` nor `discount`);
  - A3, expected no rows: `SELECT mf.combination_method, count(*) FROM mass_functions mf
    JOIN perspectives p ON p.id = mf.perspective_id WHERE NOT (SLOT OR
    (mf.combination_method = 'edge_factor' AND EXISTS (SELECT 1 FROM edges e WHERE e.id =
    mf.perspective_id)) OR (mf.combination_method = 'auto_wire' AND EXISTS (SELECT 1 FROM
    evidence v WHERE v.id = mf.perspective_id))) AND (p.name IN ('edge_factor',
    'evidence_grounded') OR EXISTS (SELECT 1 FROM edges e WHERE e.id = mf.perspective_id) OR
    mf.combination_method = 'edge_factor') GROUP BY 1`. A row here is a slot-shaped row 267
    would leave behind, or an `edge_factor` row whose edge is gone, keyed on a perspective
    that is not a slot row (before 267 the cache's edge arm kept it out; decide it by hand,
    for example delete it, since no edge vouches for it);
  - A2, expected 0: `SELECT count(*) FROM community_members cm JOIN perspectives p ON p.id =
    cm.perspective_id WHERE SLOT`;
  - A4, expected 0 (an operator decision otherwise: delete or re-point those edges first):
    `SELECT count(*) FROM edges e JOIN perspectives p ON (e.source_type = 'perspective' AND
    p.id = e.source_id) OR (e.target_type = 'perspective' AND p.id = e.target_id) WHERE
    SLOT`;
  - A5, expected 0 (retype them first): `SELECT count(*) FROM perspectives p WHERE
    p.perspective_type IN ('edge','evidence') AND NOT SLOT`;
  - viewpoints 267 KEEPS although it moves their BBAs to a slot (for information):
    `SELECT count(DISTINCT p.id) FROM mass_functions mf JOIN perspectives p ON p.id =
    mf.perspective_id WHERE NOT SLOT AND ((mf.combination_method = 'edge_factor' AND
    EXISTS (SELECT 1 FROM edges e WHERE e.id = mf.perspective_id)) OR
    (mf.combination_method = 'auto_wire' AND EXISTS (SELECT 1 FROM evidence v WHERE v.id =
    mf.perspective_id)))`;
  - `pg_total_relation_size('mass_functions')`: the key rebuild holds ACCESS EXCLUSIVE on
    the table for one index build.

  Undo: `docs/runbooks/267-undo.sql` (re-creates the slot rows from each slot's earliest
  BBA; a kept viewpoint takes its BBAs back unchanged).

  **Deploy order:** every binary that writes a BBA and the migration go TOGETHER, writers
  stopped between them. On a database at 267, a binary built before 267 fails on EVERY BBA
  write, not only the slot writes: `MassFunctionRepository::store_keyed` upserts with
  `ON CONFLICT (claim_id, frame_id, source_agent_id, perspective_id)`, which no unique index
  matches once 267 drops `mass_functions_unique_per_perspective`, so genuine-perspective and
  unscoped writes fail with 42P10 too. Its slot writers are also refused by
  `perspectives_not_bba_slot` (23514). In the other direction, a 267 binary on a database
  before 267 writes slot columns that do not exist. Swap together, from one build:
  - the API (`server`, `drain_jobs`);
  - the MCP server (`epigraph-mcp-full`), including every agent container image that
    bundles it. Restart every stdio MCP client too: each keeps the old binary open until it
    is restarted;
  - the `epigraph-cli` binaries the timers and operators run that store, move or restore
    BBAs: among them `backfill_factors`, `recompute_claim_belief`, `recompute_betp`,
    `replay_deferred_cascades`, `restore_edge_factors`, `sweep_retired_source_bbas`,
    `sweep_semantic_duplicates`, `unmark_duplicate` and `operator`. The read paths changed
    too (an edge's BBAs are found on the slot), so the safe rule is every binary of the
    workspace.

  Rolling back means the undo with the binaries rolled back first (see its header).
  **Validated on a throwaway database when written.**
- **268**: public `agent_prompt_history_meta` (backlog bedd59b7, 24a9f4fa). Adds the
  SECURITY DEFINER `epigraph_agent_prompt_history_meta(agent, after_depth, after_agent,
  after_first_seen, after_snapshot, limit)`: 161's prompt-history gate (its admin assignment
  token for token, AID06 for a refused caller) and walk, returning 161's rows WITHOUT the four
  file-content columns (each file by its key only; `agent_prompt_blobs` is never read) plus the
  whole walk's `lineage_min_depth` / `lineage_max_depth`, one keyset page at a time in the order
  `(abs(depth), depth, agent_id, first_seen, snapshot_id)` (limit NULL/below 1 = 100, clamped
  to 1000; a half position is 22023). Owned by `epigraph_maintenance` on 172's
  `pg_catalog, pg_temp` path, EXECUTE granted to `epigraph_app` and `epigraph_maintenance`
  (guarded). GET /api/v1/agents/:id/prompt-history lists through it with `?limit=` /
  `?after=` and a per-page byte budget, answering `truncated` and `next_cursor`; the blob
  route still reads one file through 161. Pinned by
  `epigraph-db/tests/prompt_history_meta_definer.rs` (catalog shape and content-free result,
  the listing with the owner's blob SELECT revoked, gate text and caller parity with 161,
  paging at every page size) and `epigraph-api/tests/agent_prompt_history_route.rs`. Undo:
  `docs/runbooks/268-undo.sql`. **Deploy order:** migrate BEFORE the binary that lists
  through it (without it every listing is a 500, 42883); an older binary ignores it.
- **269**: public `agent_card_disclosure_readers` (backlog 0e419970, the agent-lookup card
  follow-ups of PR #774). Adds two SECURITY DEFINER reads. `epigraph_agents_linked_to_operator(operator)`:
  the agents whose 107 operator link names an agent (retired links included), the inverse of
  `epigraph_operator_of_author`. It decides nothing: the card feeds each such agent, and each agent
  a 149 allowance names, to the same forward binding rule that fills `operator_human`, and shows
  the operator as `kind = human` (`operator_of_bound_agent`) when some agent is currently bound to
  it. No registration or client status is read. Second, `epigraph_disclosed_role_attachments(agents[])`:
  the 166 `role_agents` attachments of up to 200 agents that are not detached and inside their
  window now (a roster, not the set 179 admits: a succession copy of a detached root still lists,
  a future-dated row does not), one per (agent, role), shown only when the session principal IS
  the agent, is its LIVE human (`epigraph_human_of(agent, true)`, the binding the card's
  `operator_human` shows), or the session is privileged (`epigraph_bypass()`; an elevated
  application-role viewer is not); no outsider arm (166 writes no public projection of an
  attachment, so wider disclosure is left to a ruling). The principal arms trust the stamped
  `epigraph.principal_id`, which any application-DSN login can set: before 269 only a
  maintenance session read `role_agents` (same trust class as 198's own-assignments arm). Both
  on 172's form (`pg_catalog, pg_temp`), owned by `epigraph_maintenance`, EXECUTE granted to `epigraph_app` (guarded;
  `tenancy_backfill` registers both). Pinned by `epigraph-db/tests/agent_lookup.rs`
  (`a_human_some_agent_is_bound_to_reads_as_human_to_every_reader`,
  `role_attachments_are_shown_to_the_agent_its_live_human_and_maintenance_sessions_only`, the
  catalog and 200-cap tests). Undo:
  `docs/runbooks/269-undo.sql`. **Deploy order:** migrate BEFORE the binary: a binary built
  against 269 calls it on every `find_agent` / `get_agent` card and answers 42883 without it.
- **271**: `function_search_path_pg_temp_last` (backlog eff4aaf5). 190 put `pg_temp` last on
  every SECURITY DEFINER path; 271 does the same for every other function that pins one,
  and pins every trigger function. A catalog sweep over every function and procedure
  outside the system schemas and extensions: a pinned path without `pg_temp` gets
  `, pg_temp` appended, an empty path becomes `pg_catalog, pg_temp`, an unpinned trigger
  function (returns `trigger` or is attached to one; not `c`/`internal`) gets
  `pg_catalog, <its schema>, pg_temp`, and a path listing `pg_temp` before another schema,
  or one to rebuild whose items are not plain lower-case names or `"$user"`, is refused
  (55000, nothing changed; a stored path is owner-controlled text, so 271 rebuilds it from
  validated items with `quote_ident` and never splices it into a statement). Items are read
  as PostgreSQL reads them (unquoted: ASCII lower-cased; quoted: quotes stripped), so a
  stored `PG_TEMP` is `pg_temp`. A postcondition refuses (55000) if either rule is
  still broken. `ALTER ROUTINE .. SET search_path` only: no body, owner, ACL or other
  config entry moves, so md5-of-`prosrc` preconditions still hold. At 235 it changes 19
  functions: nine SECURITY INVOKER bodies on a path without `pg_temp` (six triggers, on
  `mass_functions`, `edges`, `claims`, `agents`, `agent_keys` and `match_candidates`, plus
  `epigraph_lockdown_privileged`, `epigraph_identity_attestor_faults` and
  `epigraph_edge_writer_scope`), and ten unpinned trigger functions. Why: an INVOKER body
  runs as its caller, which inside a definer is the definer's owner, and a path without
  `pg_temp` resolves the caller's temporary types and relations first; 184's retract
  guard, fired by the application-executable un-retract definer, did exactly that as the
  maintenance role. Pinned by `epigraph-db/tests/function_search_path_pg_temp_ratchet.rs`
  (both catalog rules, calibrated with probes; the behavioural proof on a real
  NOSUPERUSER application login, which fails below 271; what 271 changes, its refusal,
  its empty-path / other-schema / procedure branches, its letter-case reading, the
  precheck and the undo). `TEMP` on the database is NOT revoked here (the application role
  holds it through PUBLIC; see the header). Precheck: `docs/runbooks/271-precheck.sql`
  lists every function 271 would refuse. Undo: `docs/runbooks/271-undo.sql` (reverts each
  function only while its body is still the 235 body and its path is 271's, so it also
  reverts an identical out-of-band fix). **Deploy order:** none against the binaries. A
  lower-numbered migration applied after 271 is not swept by it and must state `pg_temp`
  last itself. A test database applies migrations in version order, where 271 would mask
  one; `a_lower_migration_applied_after_271_keeps_both_rules` applies everything up to
  235, then 271, then the rest (production's order) and fails on one that breaks either
  rule.
- **272**: public `bug_report_intake_marker` (backlog e690866c). Adds
  `bug_report_intake_marks` (claim id PK, reporter, the intake group the report was filed
  into, `submitted_at`, the filed title and labels; no row security, no foreign keys; the
  application role holds NOTHING on it, the maintenance role SELECT and INSERT; a
  `tenancy_exempt` row declares it, since its `claim_id` puts it in 069's generated
  protected set, with `reviewed_by` 'PENDING'), written by
  `epigraph_submit_bug_report` in the report's own statement sequence. Redefines that
  SECURITY DEFINER from 211's body (one added INSERT; and an invisible-only repro or evidence,
  `c_invisible`, is now absent as an invisible-only title is refused, backlog 64584278, with
  the server's `bug_report::present` changed to match) and 207's `epigraph_my_bug_reports`,
  which now lists the caller's markers joined to their claims (author still the caller)
  instead of the claims owned by the CURRENT intake group: a report triage moved out of the
  intake group, or one filed under an intake group the operator replaced, stays listed.
  What a listed row shows: the live title, labels, `resolved` and `is_current` only while the
  claim is owned by the CURRENT intake group (as 207), otherwise only the marker's filed
  title and labels with NULL `resolved` and `is_current`, never a label, title, resolution or
  supersession a later owner wrote.
  `scripts/theme_lib.py::not_intake_owned` keys on the same marker. Backfills one marker per
  existing `bug_report.submitted` audit row whose claim is still authored by its agent and
  carries the write's `properties.bug_report` (filed labels rebuilt from the audit row's
  severity and component; the title from the claim only while it is still owned by the
  intake group its audit row names, so a report another group owned before 272 gets a NULL
  title rather than one its new owner may have written), with `row_security` off (fails closed on a filtered migration login),
  after an ACCESS EXCLUSIVE lock on `bug_report_intake_settings` (every write definer call
  reads it first, so a call already past that read commits before the backfill). A call that
  STARTS while 272 holds the lock has loaded 211's body and files its report with no marker
  once 272 commits, and the list reads markers only, so that report is not listed at all
  until `docs/runbooks/272-marker-backfill.sql` (272's backfill, idempotent; a REQUIRED
  deploy step) marks it. Accepted (e690866c part 2, operator ruling 9ce55230;
  `docs/conventions/bug-report-intake.md`): the list still shows the labels
  intake triage writes while a report is in the current intake group, and whether a report
  another group owns still exists (a deleted claim drops out of the list). Owners and grants re-asserted as 211 does. Pinned by
  `epigraph-db/tests/bug_report_intake.rs` (`moved_and_earlier_intake_reports_stay_in_the_list`,
  `a_report_owned_outside_the_current_intake_shows_only_what_was_filed`,
  `the_application_role_cannot_read_or_forge_an_intake_marker`) and
  `bug_report_intake_marker.rs` (the backfill across an upgrade from 271, the rerun runbook,
  the undo, including the `tenancy_exempt` row) and `tenancy_coverage.rs` (the registry
  constants); the intake's edge stays registered `Unsigned` in `edge_writer_signing_ratchet.rs`, now against
  this file. Undo: `docs/runbooks/272-undo.sql` (tested: run twice, it returns the `public`
  catalog to below 272). Checked before claiming: no migration on main or an origin branch
  carries a `272`. **Deploy order:** the MCP binary of this change ships with or BEFORE the
  migration (an older binary's invisible-only repro is refused BUG05 by 272's body; the new
  binary on 211's body composes what 211 does; an older binary's invisible-only EVIDENCE is
  not refused but stored as the description under the digest of the invisible text, silently,
  so the binary must not trail the migration); migrate before running the theme scripts of
  this change (they read the table: 42P01 below 272), and while NO theme run is in progress (a
  maintenance-DSN theme transaction holds a lock on `bug_report_intake_settings` for up to its
  600 s statement timeout, so 272's ACCESS EXCLUSIVE lock times out after 3 s and the migration
  fails, safely: re-run it); a minute or more after 272 commits, and before triage moves
  anything, run `docs/runbooks/272-marker-backfill.sql` once on the migration DSN (REQUIRED).
  An older binary on 272 fails the whole `list_my_bug_reports` call for a reporter with a
  report owned outside the current intake group (it decodes the now-NULL `resolved` and
  `is_current` as booleans): one more reason the binary ships first. The backfill reads
  `security_events` through `idx_security_events_type` and probes `claims` by index (EXPLAIN on a throwaway); its cost
  on a deployed database is a measurement still to make. A
  login that runs the theme scripts (every scheduled theme job's login, not only a read-only
  one) needs SELECT on the table, or the job fails with 42501 (docs/deploy.md).
  **Validated on a throwaway database when written.**
- **273**: `group_live_roster` (backlogs 93ed2ec3, f712db53). Adds
  `epigraph_group_live_roster(group) -> (agent_id, role)`: the unrevoked `group_memberships` rows
  of ONE group that still count under 164's rule (a verb-made team group's row counts while its
  human is a live human operator) and 235's (a personal-group row of an allowlisted agent lapses
  with the allowance), one per member, `role` as stored. It answers only when the group is in the
  session's stamped group set (`epigraph_session_groups()`), or on a maintenance or superuser
  session; otherwise no row. That is the authority 077's `group_memberships_tenancy` already
  accepts for reading those rows, so the result is a subset of a plain `SELECT` on the same
  connection: the function adds only the lapse filter, whose reads the application role lacks.
  A member derived from a role binding (165) has no row and is NOT listed (165's "no roster
  oracle"; readers that ask about the caller use 236's bound `epigraph_live_memberships` on a
  connection stamped with the caller). Why: since 236 that read answers only for the session
  principal, so asking it about each member of a roster answered every other member "not
  live" on the application role. The direct arm is a copy of 236's
  `epigraph_live_memberships_unbound`; the file refuses (55000) over any other twin body (md5 of
  `prosrc`), and `epigraph-db/tests/group_live_roster.rs` pins the same md5 at head and checks
  both answer alike. `ROWS 20 COST 50` (backlog 8377cf18). 172's form (`pg_catalog, pg_temp`),
  owned by `epigraph_maintenance`, EXECUTE granted to `epigraph_app` (guarded; `tenancy_backfill`
  registers it). Pinned by `epigraph-db/tests/group_live_roster.rs` (every gate arm on the
  application role through `Viewer::resolve` + `read_as`; the subset; the parity; the catalog).
  Undo: `docs/runbooks/273-undo.sql`. **Deploy order:** migrate BEFORE the API and MCP
  binaries: a binary built with 273 calls it from `GET /api/v1/groups/:id`, `GET
  /api/v1/agents`, `GET /api/v1/agents/:id`, `GET /api/v1/agents/search` and MCP `find_agent` /
  `get_agent`, and answers 42883 there without it. (Since the human-identity branch merged,
  the agent routes, the agent search and `find_agent` / `get_agent` decide profile details
  through 309's `epigraph_agent_disclosure`, whose 343 body applies the same 164 / 235 lapse
  rules; `GET /api/v1/groups/:id` still calls 273.)
- **274**: public `retract_mark_grant` (backlog 03d444a9). Closes the residual 251 recorded:
  184's retract guard MARK arm (an UPDATE that sets or changes the retract columns to a
  retracted state, or an INSERT of a row that arrives retracted) admitted any privileged
  session (`epigraph_bypass() OR epigraph_definer_bypass()`), so a maintenance login could
  mark a live BBA retracted directly, with no audit row and a `retracted_by` of its choosing.
  251's ledger takes a third kind, `retract`; `epigraph_mf_guard_grant` accepts it and
  `epigraph_mf_guard_consume` consumes a `retract` grant only for a row whose
  `retracted_by` is the grant's (non-NULL) `granted_by`, whose `retract_reason` is the
  grant's `reason` and whose `retracted_at` is the transaction's `now()` (both stay `epigraph_bba_guard_owner`'s, SECURITY DEFINER on
  `pg_catalog, pg_temp`, naming no public object but the ledger). The mark arm admits only
  by consuming a `retract` grant with `to_jsonb(NEW)`, or on a SUPERUSER session
  (`session_user` a superuser, who may disable the trigger anyway; test harnesses mark rows
  directly that way). 184's `epigraph_retract_mass_function` writes that grant (its
  principal, its trimmed reason) just before its UPDATE; every other line is 184's, on 190's
  path. What is closed is the UNAUDITED mark. Residual (as 251's; backlog 03d444a9 stays
  open for it): a maintenance login may call the grant function itself and then mark with a
  direct UPDATE, naming any retractor in its own grant, with no `security_events` row and no
  clearing of the stored folds; the ledger keeps a row it cannot remove naming its login, the
  retractor, the reason and the row as stored. Binding the mark to the definer needs the
  definer's privileged frame isolated first (251 section 0).
  Preconditions (`55000`, nothing changed): the md5 and `proconfig` of the four bodies it
  re-states are those at 271, and `epigraph_bba_guard_owner_faults()` is `{}` before and
  after; a non-superuser runner is refused `42501`. Pinned by
  `epigraph-db/tests/bba_retract.rs` (a real maintenance login and the maintenance role
  refused RT06 on UPDATE and INSERT while the definer on the same login still retracts,
  audits once and leaves one consumed `retract` grant; a self-granted mark admitted only
  with the grant's retractor and reason; the superuser admission) and
  `retract_mark_grant_migration.rs` (the bodies before 274, what is at head, the refusal
  over another body, the undo and re-apply); `mass_function_purge_guard.rs`,
  `bba_retract.rs` and `epigraph-cli`'s `operator_delete_frames.rs` now discount the
  fixture retraction's `retract` grant where they count ledger rows. Undo:
  `docs/runbooks/274-undo.sql` (restores the four bodies; keeps the widened CHECK and every
  `retract` row; undo 274 BEFORE 251 or 194, whose undos drop what 274's definer writes;
  `251-undo.sql` and `194-undo.sql` refuse, 55000, while 274's definer is in place).
  Slot assigned by the 2026-11-24 backlog triage; checked before claiming: no migration on
  main or any origin branch carries a `274`. **Deploy order:** none against the binaries
  (same definer signature and answer). A tool that marked rows directly on the maintenance
  DSN is refused after it; none in this repository does. **Validated on a
  throwaway database when written.**
- **275**: public `membership_helper_row_estimates` (backlog 8377cf18). `ALTER FUNCTION
  public.epigraph_operator_actor(uuid) ROWS 1`, nothing else. The function reads
  `operator_links` by its primary key (`agent_id`), so one row is exact; with the default
  1000, `epigraph_role_derived_memberships`' `candidates` CTE was estimated at 1,002 rows
  instead of 3 and its body planned above `jit_above_cost`, so every
  `epigraph_live_memberships` call JIT-compiled (about 1 s per call). On a production-sized
  test shape the body's generic plan costs 334 times less (8.9M before, 26.7k after at 40 live
  role bindings). `epigraph_allowlisted_operator` is scalar (already one row) and is not
  touched; the three membership set-returning functions keep 1000 (see the header). Only
  `prorows` moves: no body, owner, ACL or path. A later `CREATE OR REPLACE` of
  `epigraph_operator_actor` must restate `ROWS 1`. Pinned by
  `epigraph-db/tests/membership_planner_estimates.rs` (the body's generic-plan cost on the
  seeded shape is under 100000; the catalog estimate is 1 and `operator_links` is still keyed
  on `agent_id`); both fail below 275. Undo: `docs/runbooks/275-undo.sql`. **Deploy order:**
  none against the binaries; apply whenever. 275 lowers the estimate but does not by itself
  clear a database-wide `jit = off` mitigation: the body's cost after 275 still grows linearly
  with the live role bindings (315k at 300 bindings on the test shape), and the calling query
  or another body in the chain can still cross the threshold. Before turning JIT back on, in
  order: (1) `EXPLAIN (GENERIC_PLAN)` the role-derived body on the target database, as the
  test does (independent of the `jit` setting); (2) in one maintenance or superuser session
  (236 answers `epigraph_live_memberships` only for the session principal, maintenance or a
  superuser), time `SELECT * FROM public.epigraph_live_memberships('<agent>')` once with
  `SET jit = on` and once with `SET jit = off`; (3) reset the database-wide `jit = off` only
  when the call with JIT on takes under 50 ms.
- **276**: public `agent_prompt_history_blob` (backlog aaaf3cad). Adds the SECURITY DEFINER
  `epigraph_agent_prompt_history_blob(agent, blob_hash) RETURNS TABLE(content bytea)`:
  161's prompt-history gate (its admin assignment and refusal token for token, AID06 for a
  refused caller, checked BEFORE the key is looked at; 22004 for a NULL agent or key), 161's
  64-generation walk reduced to its members, and 161's per-member `readable` mark; it returns
  the one stored zstd frame for the key when a readable member's snapshot names it (fetched
  by primary key, no other blob read), else no row. Owned by `epigraph_maintenance` on
  `pg_catalog, pg_temp`, EXECUTE granted to `epigraph_app` and `epigraph_maintenance`
  (guarded). GET /api/v1/agents/:id/prompt-history/blobs/:hash reads through it instead of
  161's whole-lineage `epigraph_agent_prompt_history`, which fetched every file of the
  lineage for one (six blob rows for one file of a four-file, three-generation lineage; now
  one). 161's definer is unchanged. Pinned by `epigraph-db/tests/prompt_history_blob_definer.rs`
  (blob rows fetched per read, counted in `pg_stat_xact_user_tables` and calibrated against
  161; catalog shape; gate, mark and walk-bound text and caller parity with 161; every key
  answered as 161 answers it; NULL refusals; the undo) and
  `epigraph-api/tests/agent_prompt_history_route.rs`. Undo: `docs/runbooks/276-undo.sql`.
  **Deploy order:** migrate BEFORE the binary that reads files through it (without it every
  file read is a 500, 42883); an older binary ignores it.
- **284**: `declared_edge_remeets_only_narrow` (backlog 49044d29). 260 recorded an edge's
  declared tenancy and taught only the privatization re-meet to honour it; the propagation
  trigger, 206's publicize and share re-meets (242's bodies) and a re-point (120's
  `epigraph_edges_tenancy` on `UPDATE OF source_id, target_id`) still treated a declared edge
  as derived: a claim re-tenanted into G outside the privatization re-owned a declared
  `('group', H)` edge to G, publicize widened one to the world, share re-owned one on a moved
  claim's evidence to the team, and a re-point onto a private endpoint dropped the declared
  owner. Adds `epigraph_edge_declared_meet(dg, dco, mv, mg, mco)`, the privatization re-meet's
  rule as one IMMUTABLE SQL function (SECURITY INVOKER, 172's path, owned by
  `epigraph_maintenance`, no PUBLIC EXECUTE; `tenancy_backfill`'s `INVOKER_EXEMPT` lists it),
  and re-states the four bodies so each passes a declared edge through it: the intersection of
  the declaration and the endpoints' meet where one owner plus one co-owner expresses it, the
  meet (declared owner kept where it can be) where not, the exact declaration when the meet is
  public. The re-point reads the declaration from OLD (a bound value never counts); the
  propagation still writes only where the meet is `group`; publicize and share also re-meet
  every declared edge incident to the moved claims (publicize) or their evidence (both), on or
  off its meet, and their audit rows add `declared_edges_held` /
  `declared_evidence_edges_held` and say `migration: 284`. A one-time repair gives every
  declared edge whose tuple is not the rule's the rule's owner plus, as co-owner, the one other
  group the rule's tuple and its current tuple require together (no session gains an edge),
  and leaves and counts one that would need three groups (NOTICE). Refuses (55000) unless the
  four bodies are exactly 120's, 258's and 242's two (md5 of `prosrc`), and (42501) unless run
  as the maintenance role or a superuser. Not changed: the Rust privatization re-meet (same
  rule; pinned to agree), 260's recording trigger, the operator CLI's cascade models. Those
  models still predict a moved claim's edge as its plain meet, so in one stacked case (a
  declared `('group', H)` edge whose other endpoint is already in H, its first endpoint
  restricted into G) the trigger writes `(H, co G)` where the model expects `(G, co H)`: the
  same readers, but owner and co-owner differ in write rights, so `restrict-claims` (and
  likely `regroup-claims`) now rolls such a batch back where it used to succeed (fail-closed;
  nothing is exposed; making the models read the declaration is a follow-up). The repair's
  NOTICE counts `unmet` among the edges it changed only. Pinned by
  `epigraph-db/tests/declared_edge_remeet.rs` (re-tenant, publicize and share on the
  application role, re-point, agreement with the privatization re-meet, the rule's cases, the
  repair across an upgrade from 283, the refusal, the undo). Undo: `docs/runbooks/284-undo.sql`
  (re-states the four predecessor bodies, drops the rule; tested twice-run to the catalog below
  284; repaired edges stay narrowed). Run it BEFORE `258-undo.sql` (refuses over 284's
  propagation body), `242-undo.sql` (unguarded: it would silently put 242's publicize and share
  back) or `260-undo.sql` (drops the columns the four bodies read). **Deploy order:** none
  against the binaries. Measure first:
  `SELECT count(*) FROM edges WHERE declared_owner_group_id IS NOT NULL`.
  **Validated on a throwaway database when written.**
- **285**: `passkey_anchor_standing` (backlog 09ca9ab0). An anchored (`none`) passkey's row
  records the passkey that ADMITTED it, the ceremony readers serve it, and every refusal of an
  assertion on attestation standing is audited. Adds `person_authenticators.anchor_authenticator_id`
  (FK to the same table, ON DELETE RESTRICT; CHECKs: only a `none` row carries one, never itself),
  set by a BEFORE INSERT trigger (`person_authenticators_record_anchor`, after 124's and 200's
  insert guards) to the confirming passkey of the enrollment's act for a `none` passkey enrolled on
  an act, NULL otherwise, overwriting any inserted value; a BEFORE UPDATE trigger
  (`person_authenticators_keep_anchor`) refuses changing it (ELV03). BACKFILLED from 200's
  enrollment -> act -> confirming-passkey step for every existing `none` act-enrolled row, revoked
  ones included, with row security OFF and 124's update guard disabled for that one statement (the
  same transaction; the ADD COLUMN's ACCESS EXCLUSIVE lock leaves no gap for an in-flight
  completion). Re-creates 125's `epigraph_passkeys_for_ticket` and 130's
  `epigraph_passkeys_for_act` with the extra column (same rows, gate, owner and grants; now 172's
  form). Adds `epigraph_record_passkey_standing_refusal(ceremony, id, authenticator, code, reason)
  -> uuid` (app-callable, 172's form): one `platform.passkey_standing_refused` `security_events`
  row (success false) for a LIVE ticket (`elevation`, else ELV06) or act (`admin_act`, else ELV08),
  naming a LIVE passkey of its person (else ELV02), one of the two API codes (else 22023), reason
  at most 2000 characters (else 22001); person, credential, format and anchor come from the rows.
  WHY `security_events`, not a new table: it is already the append-only audit of every other
  elevation refusal. The API (`routes/elevate.rs`) finds a `none` passkey's anchor among the same
  ceremony's served live passkeys and holds it to that anchor's standing at every assertion
  (`epigraph_passkey::Passkeys::assertion_standing`: an anchor whose Android certificate is listed
  on a fresh status list refuses the anchored passkey, a stale list refuses it 503, no live anchor
  refuses it; only the anchor's own certificate, not the lineage above it), and audits each
  standing refusal before answering it (unless the ticket or act ends, or the passkey is revoked,
  in between: then the definer refuses the row and the API answers 500, unaudited). Registered in
  `tenancy_backfill` (deferred definers at 285, the grant register, the exempt trigger) and
  `definer_search_path_ratchet` (the two readers leave the `public` path register). Pinned by
  `epigraph-db/tests/passkey_anchor_standing.rs` (the trigger, the backfill from below 285, the
  audit definer's gates, the undo) and `epigraph-api/tests/elevation_ceremony.rs`. Undo:
  `docs/runbooks/285-undo.sql` (restores 125's and 130's readers verbatim, drops the column and
  every recorded anchor; audit rows stay). **Deploy order:** migrate BEFORE the API binary of this
  change (it selects the readers' new column, 42703, and calls the definer, 42883); an older API
  runs on 285 unchanged. **After applying 285 and before deploying the API binary, measure** live
  `none` passkeys with NO recorded anchor after the backfill (`SELECT count(*) FROM person_authenticators WHERE revoked_at IS NULL AND
  attestation_format = 'none' AND anchor_authenticator_id IS NULL`): under the attested policy each
  is refused at its next assertion (they hold through nothing; e.g. a passkey registered while the
  software policy served). If any is a person's only passkey, enroll an attested passkey for that
  person through a maintenance enrollment (`passkey-enroll`) first. Under the software policy
  nothing changes.
- **308**: `ds_combined_beliefs_global_unique` (backlog 3adc219b). 001's
  `ds_combined_beliefs_frame_id_claim_id_scope_type_scope_id_key` was NULLS DISTINCT, so a
  `global` row (`scope_id IS NULL`) never conflicted and every global write
  (`ScopedBeliefRepository::upsert`) inserted another row. The file counts the duplicates
  (NOTICE), deletes all but the newest row of each (frame, claim, scope_type, scope_id) key
  (latest `computed_at`, then larger `id`; the row `ScopedBeliefRepository::get` already served
  whenever the timestamps differ),
  and re-adds the constraint under the same name as `UNIQUE NULLS NOT DISTINCT`, 034's fix. The
  upsert's ON CONFLICT target is unchanged. No policy, grant, trigger or binary changes; migrate
  before or after any deploy. It takes SHARE ROW EXCLUSIVE first (writers wait, so no new
  duplicate lands between the delete and the key), and ADD CONSTRAINT builds the index under
  ACCESS EXCLUSIVE, both with `lock_timeout` 3 s; prefer `epigraph-migrate` over migrate-on-boot. Pinned by `epigraph-db/tests/ds_combined_beliefs_global_unique_308.rs` (the
  dedup on a database seeded at the head below 308, the key, the undo) and
  `epigraph-api/tests/frames_evidence_app_role.rs` (two global writes on the application role
  leave one row). Undo: `docs/runbooks/308-undo.sql` (the deleted duplicates are not restored).
  **Validated on a throwaway database when written.**
- **309**: `human_identity_disclosure` (spec
  `docs/superpowers/specs/2026-11-24-human-identity-visibility-design.md` sections 3, 4 and
  6.1). Adds the ONE predicate deciding whether a human principal's name is shown to a viewer;
  no surface calls it yet. `epigraph_is_human_principal(agent)`: the structural, status-free
  human evidence (a linked `client_type = 'human'` OAuth client, or a `human_operators` row;
  never `agents.agent_type`). `epigraph_agent_disclosure_for(target, principal, groups,
  privileged)`: THE rule, returning `(named, details)`. A non-human is always named and its
  details follow today's profile rule; a human is named when privileged, self, opted in
  (`profile_visibility = 'public'`), sharing an active team or community with the viewer
  (H's side through 236's `epigraph_live_memberships_unbound`), or when some agent ever bound
  to it (live or retired link, live or revoked 149 allowance) filed a public claim, or a
  group claim in a group the viewer reads; its details are `named AND` the profile rule. The
  claim arms are forced `LATERAL ... LIMIT 1` probes per bound agent. Session wrappers
  `epigraph_agent_disclosure(target)` and `epigraph_human_named_to_viewer(target)` read the
  stamped `epigraph.principal_id` / `epigraph.group_ids`, `epigraph_bypass()` and
  `epigraph_is_elevated()`. All four on 172's form, owned by `epigraph_maintenance`, PUBLIC
  revoked; only the two wrappers granted to `epigraph_app`; `COST 1000` on the core and both
  wrappers. Also `idx_author_binding_clients_operator`, and the trigger
  `epigraph_oauth_clients_human_evidence_guard` (HEV01, 55000): a linked human client is
  never deleted or retyped, because it is the evidence that fails OPEN if lost. Fails CLOSED
  under a non-member owner (no binding, membership or group claim is read). Pinned by
  `epigraph-db/tests/human_identity_visibility.rs`. Undo: `docs/runbooks/309-undo.sql`.
  **Deploy order:** migrate BEFORE a binary that calls the wrappers (42883 without them).
- **310**: `profile_visibility_setter` (spec section 8). `epigraph_set_profile_visibility(value)`:
  the session principal sets its OWN `agents.profile_visibility` ('public' | 'group'), which
  309's opt-in arm reads as consent. Self only, no operator or admin arm. Refusals change
  nothing: PVS01 (42501) no principal, PVS02 (22023) another value, PVS05 (42501) the
  principal is not a human principal (an operated agent or a service), PVS04 (55000) the row
  did not move. Returns `(previous, profile_visibility, named_to_everyone)`, the last from
  309's core with an empty audience, so opting out while a bound agent's public claim exists
  answers true. One `agent.profile_visibility_set` audit row per call. On 172's form with no
  write window (271 pinned every trigger's path), owned by `epigraph_maintenance`, EXECUTE to
  `epigraph_app` only. The column stays outside 118's app UPDATE grant
  (`app_role_table_lockdown.rs::agents_identity_columns_are_not_app_updatable`). Pinned by
  `epigraph-db/tests/human_identity_visibility.rs`. Undo: `docs/runbooks/310-undo.sql`.
  **Deploy order:** migrate BEFORE a binary with the MCP tool or the PUT field.
- **311**: `human_profile_visibility_group` (spec section 10, M3). 062 defaulted
  `agents.profile_visibility` to 'public' and nothing wrote it, so it was never consent; 309's
  opt-in arm reads it as consent. Precondition PVR01 (55000): `epigraph_provision_oauth_agent`'s
  body is still 077's (md5; 271 changed proconfig only). Re-states that definer to insert a
  `p_agent_type = 'human'` principal as 'group' and any other as 'public' (same upsert, same
  `key_kind = 'derived'` guard), moved to 172's form (it leaves `definer_search_path_ratchet`'s
  PUBLIC_PATH_REGISTER; HIGH_WATER 191 -> 190); owner and ACL kept. Resets every human
  principal (309's `epigraph_is_human_principal`) to 'group'; post-condition PVR02 (55000)
  refuses when any is left, because `agents` is FORCE RLS and a non-superuser, non-maintenance
  runner's UPDATE moves no row without an error. One `agent.profile_visibility_reset` row with
  `{before, rows, after}`. The column default stays 'public'; the functions that insert agents
  are pinned (`the_functions_that_insert_agents_are_exactly_the_register`). Pinned by
  `epigraph-db/tests/human_identity_visibility.rs` (production order, the zero-row refusal, the
  precondition). Undo: `docs/runbooks/311-undo.sql` restores 077's body; the reset stays.
  **Deploy order:** none against the binaries; the reset takes row locks under
  `lock_timeout = '3s'`.
- **312**, **313**: `idx_claims_public_by_agent (agent_id) WHERE visibility = 'public'` and
  `idx_claims_group_by_agent (agent_id, owner_group_id) WHERE visibility <> 'public'`, each a
  single-statement `-- no-transaction` `CREATE INDEX CONCURRENTLY IF NOT EXISTS`. The probes of
  309's public-claim and readable-claim arms, one per agent ever bound to a human. Registered
  in `tenancy_migration_shape.rs::INDEX_MIGRATIONS` (validity checked). A failed build leaves
  an INVALID index that IF NOT EXISTS skips: `DROP INDEX CONCURRENTLY`, then re-apply.
- **314**: `disclosure_team_arm_without_the_twin`. Re-states 309's
  `epigraph_agent_disclosure_for` (CREATE OR REPLACE: owner, ACL kept; COST 1000 and 172's
  path restated) with the SAME answers and a cheaper evaluation, after
  `epigraph-db/tests/human_identity_visibility_perf.rs` measured ~600 ms per human
  evaluation, almost all in 249's `epigraph_role_derived_memberships` reached through 236's
  twin: the team arm now probes the target's live rows in the viewer's own groups (236's
  verb-made-group condition kept) and calls the role derivation only when a viewer group
  carries a `group_role_bindings` row; the viewer-free public-claim arm runs before it.
  Pinned by `epigraph-db/tests/human_identity_visibility.rs` (every arm, unchanged). Undo:
  `docs/runbooks/314-undo.sql` restores 309's body.
- **315**: `role_edges_team_only` (spec section 7 row K1; operator ruling: the role edges are
  team-only). Precondition OCC01 (55000): `epigraph_role_assignments_audit`'s body is still
  130's (md5). NEW `epigraph_role_edge_owner(role, holder)`: the role's single live
  `group_role_bindings` group when it is an active team/community, else the holder's personal
  group, minted by 105's `epigraph_ensure_personal_group` when absent (RVK01 / RVK02 still
  refuse; never the world group). The audit trigger is re-stated to write each projection
  `('group', owner)` (path `public, pg_temp` kept, owner and ACL kept); NEW AFTER trigger
  `group_role_bindings_reown_role_edges` re-owns a role's projection edges on bind / unbind;
  every existing projection edge is backfilled (declaration columns written, as 260's recorder
  does on INSERT), one `edges.role_edges_team_only` summary `{before, rows, after}`, and
  post-condition OCC02 (55000) because `edges` is FORCE RLS. Both new functions on 172's form,
  maintenance-owned, not application-callable. Pinned by
  `epigraph-db/tests/role_edges_team_only.rs`. Undo: `docs/runbooks/315-undo.sql` (130's body;
  the backfill stays). **Deploy pre-check:** no role holder with only revoked personal rows.
- **316**: `disclosure_role_derived_arm_last`. Precondition DAO01 (55000): the core is still
  314's (md5). Re-states `epigraph_agent_disclosure_for` (same answers): the readable-claim arm
  now precedes the role-derived arm, and for a target linked as nobody's agent and holding no
  allowance the role-derived arm is one binding probe per viewer group (249's window and
  `epigraph_live_role_assignment`) instead of 249's call; otherwise 249's call as before.
  Measured 617 -> 28 ms p50 for a viewer in a role-bound group. Pinned by
  `human_identity_visibility.rs::the_cheap_role_probe_answers_as_249_does`. Undo:
  `docs/runbooks/316-undo.sql` restores 314's body.
- **317**: `human_evidence_guard_agent_id`. Re-states 309's HEV01 guard (INVOKER, 271's path)
  to also refuse re-pointing or unlinking a LINKED human client's `agent_id`, and the trigger
  watches `UPDATE OF client_type, agent_id`; the first link of an unlinked client stays
  allowed. Undo: `docs/runbooks/317-undo.sql`.
- **318**: `role_edges_genuine_projections_only` (security review of 315, finding 1).
  Precondition OCC03 (55000): the binding trigger's body is still 315's (md5). NEW
  `epigraph_reown_role_projection_edges(role)` (NULL: every role) re-owns by 315's rule only a
  GENUINE projection: the audit trigger's marker (`source = role_assignments`,
  `projection = true`) AND a `role_assignments` row with that `assignment_id`, the edge's
  source as holder and the edge's role. 315's binding trigger is re-stated to call it, so a
  forged edge of the projection's shape is never re-owned and never fails a bind / unbind
  (315 minted a personal group for its source, or raised RVK01 for one with only revoked rows).
  A reconcile pass over every role, one `edges.role_projection_edges_reconciled` summary
  `{before, rows, after}` counting genuine projections only, post-condition OCC04 (55000).
  On 172's form, maintenance-owned, not application-callable. Pinned by
  `epigraph-db/tests/role_edges_team_only.rs`. Undo: `docs/runbooks/318-undo.sql`. 315's own
  backfill and OCC02 still match the relationship alone (315 is not edited): **deploy
  pre-check** in the spec, section 17.
- **319**: `role_projection_edges_maintenance_only` (security review of 315, finding 2). NEW
  `epigraph_role_projection_edges_guard()` (SECURITY INVOKER on 271's path, maintenance-owned)
  and three BEFORE triggers on `edges` keyed by WHEN on the projection marker
  (`source = role_assignments`, `projection = true`): INSERT (NEW carries it), UPDATE (OLD or
  NEW carries it), DELETE (OLD carries it). Admitted only when `epigraph_bypass()` or
  `epigraph_definer_bypass()`; otherwise OCC05 (42501). So a writer of the owning team cannot
  widen, strip, re-time or delete a projection edge, and no application writer can write the
  marker. The grant / end / bind / unbind re-projection runs as maintenance and passes. Pinned
  by `epigraph-db/tests/role_edges_team_only.rs`. Undo: `docs/runbooks/319-undo.sql`.
- **320**: `profile_public_consent` (operator ruling C11). Precondition PCN01 (55000): the
  disclosure core is still 316's and the profile setter still 310's (md5). NEW column
  `agents.profile_public_consented_at timestamptz` (no backfill: no one has consented) and
  CHECK `agents_profile_public_consent_check` (a stamp only on a `'public'` profile). No
  column privilege for the application role. `epigraph_agent_disclosure_for` re-stated: for a
  HUMAN principal the profile term is `'public' AND consented`, in the opt-in arm and in the
  details rule; non-humans and every other arm unchanged. `epigraph_set_profile_visibility`
  re-stated to stamp `now()` on `'public'` and clear it on `'group'`. Pinned by
  `epigraph-db/tests/human_identity_visibility.rs`
  (`a_public_profile_without_recorded_consent_names_no_one`,
  `the_consent_stamp_is_the_setters_alone`, the PCN01 refusal). Undo:
  `docs/runbooks/320-undo.sql`.
- **321**: `team_invite_no_human_oracle` (operator ruling C10; spec R11). Precondition TIV01
  (55000): the invite is still 263's (md5). `epigraph_invite_to_team_group` re-stated without
  the `epigraph_is_human_operator(invitee)` refusal: TGP03 now refuses only an id naming no
  agent, a role's node or a registered system identity (each visible to every reader), so the
  invite answers alike for a person, a named or unnamed one, and a non-person. Accept is
  unchanged and already refuses any caller that is not a registered person (TGP01): the
  refusal moved there. Pinned by `epigraph-db/tests/person_team_groups.rs`
  (`an_invitation_answers_alike_whoever_the_invitee_is`), `epigraph-api/tests/team_groups_http.rs`,
  `epigraph-mcp/tests/team_groups_app_role.rs`. Undo: `docs/runbooks/321-undo.sql`.
- **322**: `unnamed_agent_placeholder_name` (operator ruling C7). NEW
  `epigraph_unnamed_agent_name(agent) -> text`: `'oauth:' || <id of the agent's earliest linked
  oauth_clients row>`, the provisioning client, so the name is the one a nameless OAuth service
  principal carries and its uuid derives the agent's key as a service principal's does; NULL
  with no client. SECURITY INVOKER `LANGUAGE sql STABLE`, every name qualified (reads only
  `oauth_clients`, which carries no row policy and both roles SELECT), maintenance-owned,
  EXECUTE for the application role. Every surface's name decision ends `ELSE
  public.epigraph_unnamed_agent_name(<alias>.id) END` instead of NULL, and the matchers find an
  unnamed human by that placeholder as they find a service principal. Pinned by
  `epigraph-db/tests/human_identity_visibility.rs` (placeholder search, provisioning-client
  derivation), `agent_name_disclosure_lint.rs::no_name_decision_falls_back_to_null`, and the
  H-vs-N tests across REST and MCP. Undo: `docs/runbooks/322-undo.sql` (after rolling back the
  binaries).
- **323**, **324**: `idx_claims_public_by_agent_since (agent_id, created_at) WHERE visibility =
  'public'` and `idx_claims_group_by_agent_since (agent_id, owner_group_id, created_at) WHERE
  visibility <> 'public'` (operator ruling C5), each a single-statement `-- no-transaction`
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS`: 325's windowed claim probes, one descent per bound
  agent to its first claim at or after its binding start. Registered in
  `tenancy_migration_shape.rs::INDEX_MIGRATIONS` (validity checked; the probes' plans are
  pinned there). A failed build leaves an INVALID index that IF NOT EXISTS skips: `DROP INDEX
  CONCURRENTLY`, then re-apply.
- **325**: `disclosure_binding_window_start` (operator ruling C5). Precondition BWS01 (55000):
  the core is still 320's (md5). Re-states `epigraph_agent_disclosure_for`: B(H) carries each
  agent's binding START (H itself `-infinity`; a bound agent the earliest of its link's
  `created_at` and its allowances' `added_at` for H), and the public-claim and readable-claim
  arms count only a claim with `created_at >= start`. No end bound: retiring or revoking never
  un-names. A link recorded retired (107 / 123's legacy links) does NOT reach back before its
  creation here, unlike 199's `epigraph_operator_bound_at`. Pinned by
  `human_identity_visibility.rs` (`an_assertion_from_before_the_binding_never_names_the_human`,
  `an_assertion_after_the_binding_names_the_human_after_the_binding_ends`, the BWS01 refusal).
  Undo: `docs/runbooks/325-undo.sql` (320's body; re-apply 312 and 313 first). **Deploy
  note:** a human named today only by public claims its agents filed before their binding
  (legacy-linked authors) becomes unnamed to outsiders (spec section 17).
- **326**, **327**: `DROP INDEX CONCURRENTLY IF EXISTS` of 312's and 313's indexes, each a
  single-statement `-- no-transaction` file; 323 and 324 supersede them (same predicates,
  `created_at` appended). Registered in `tenancy_migration_shape.rs::DROPPED_INDEX_MIGRATIONS`.
  Undo: re-run 312 / 313.
- **328**-**331**: the partial indexes of 332's arm (operator ruling C6), each a
  single-statement `-- no-transaction` `CREATE INDEX CONCURRENTLY IF NOT EXISTS`:
  `idx_evidence_public_by_signer (signer_id, created_at)`,
  `idx_challenges_public_by_challenger (challenger_id, created_at)` and
  `idx_mass_functions_public_by_source (source_agent_id, created_at)`, each `WHERE visibility =
  'public'`; `idx_edges_public_ingest_records_by_ingester ((properties ->> 'ingested_by'),
  created_at) WHERE relationship = 'ingested_claim' AND visibility = 'public'`. Registered in
  `tenancy_migration_shape.rs`, where each probe's plan is pinned. 331's index is superseded
  by 336 and dropped by 338: a bare `->>` is no index condition under the core's row security.
- **332**: `disclosure_every_public_assertion` (operator ruling C6). Precondition PAK01 (55000):
  the core is still 325's (md5). Re-states `epigraph_agent_disclosure_for` with one arm after the
  public-claim arm: a PUBLIC row by an agent of B(H), at or after its binding start (325), of
  evidence (`signer_id`: the table has no author column), a challenge (`challenger_id`), a BBA
  (`source_agent_id`; a retracted one still counts) or an ingest record (`edges`
  `paper -ingested_claim-> claim` whose `properties.ingested_by` is the agent and whose
  `ingest_written.by` marker names the same agent). Public rows only. Pinned by
  `human_identity_visibility.rs` (`a_public_assertion_of_every_kind_names_the_human`,
  `an_assertion_of_any_kind_from_before_the_binding_never_names_the_human`, the PAK01 refusal)
  and `claim_authored_by.rs::a_human_ingesters_public_record_names_it_to_every_reader`. Undo:
  `docs/runbooks/332-undo.sql` (325's body).
- **333**: `idx_security_events_countersigned (agent_id, created_at) WHERE event_type =
  'authorship.countersigned'` (operator ruling C2), a single-statement `-- no-transaction`
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS`: 334's probe of 208's countersign audit rows, one
  descent per bound agent. Registered in `tenancy_migration_shape.rs::INDEX_MIGRATIONS`.
- **334**: `disclosure_countersigned_authorship` (operator ruling C2; spec R3). Precondition
  CSN01 (55000): the core is still 332's (md5). Re-states `epigraph_agent_disclosure_for` with
  one arm after 332's: a 208 `authorship.countersigned` audit row whose caller is an agent of
  B(H), at or after its binding start (325), on a paper that is `'public'` or owned by one of the
  viewer's groups (246's `papers_read`). The audit row, not the edge's
  `epigraph:countersigned_by:` label, because only the row carries the act's time; 208's
  RESTRICTIVE policy reserves it to definer frames with `created_at = now()`. A pending naming,
  or a declined one, names no one. Pinned by `human_identity_visibility.rs`
  (`a_countersigned_authorship_of_a_readable_paper_names_the_human`,
  `a_countersign_from_before_the_binding_never_names_the_human`, the CSN01 refusal). Undo:
  `docs/runbooks/334-undo.sql` (332's body).
- **335**: `ingest_record_ingester_leakproof`. NEW `epigraph_ingest_record_ingester(jsonb) ->
  text` (`properties ->> 'ingested_by'`), `LANGUAGE sql IMMUTABLE LEAKPROOF PARALLEL SAFE`, path
  `pg_catalog, pg_temp` (so it is never inlined back into a bare `->>`), maintenance-owned,
  EXECUTE left with PUBLIC (pure; every edges writer evaluates 336's index expression).
  Precondition LKP01 (42501): the migration runner must be a superuser (LEAKPROOF needs one).
  Why: the disclosure core is a definer over FORCE RLS tables, so a non-leakproof qual is no
  index condition there; 332's `->>` probe measured 198 s. Registered in `tenancy_backfill`'s
  INVOKER_EXEMPT.
- **336**: `idx_edges_public_ingest_records_by_ingester_lp
  (epigraph_ingest_record_ingester(properties), created_at) WHERE relationship =
  'ingested_claim' AND visibility = 'public'`, single-statement `-- no-transaction`. Registered
  in `tenancy_migration_shape.rs::INDEX_MIGRATIONS`.
- **337**: `disclosure_probes_leakproof`. Precondition LPR01 (55000): the core is still 334's
  (md5). Re-states `epigraph_agent_disclosure_for` with the same arms and answers: B(H)'s ids
  are also materialised as text once, the ingest-record probe reads 335's accessor (336's
  index), and the countersign arm computes the paper id in a fenced subquery so its `papers`
  join is `uuid = Var`. Pinned by
  `tenancy_migration_shape.rs::the_disclosure_probes_reach_their_indexes_under_the_cores_row_security`
  (EXPLAIN under `SET ROLE epigraph_maintenance`; red before 335-338) and the LPR01 refusal.
  Undo: `docs/runbooks/337-undo.sql` (re-apply 331 first).
- **338**: `DROP INDEX CONCURRENTLY IF EXISTS` of 331's index (unusable under row security),
  single-statement `-- no-transaction`. Registered in `DROPPED_INDEX_MIGRATIONS`. Undo: re-run
  331.
- **339**: `disclosure_counts_own_assertions_only` (security review of 332, "Addendum 5").
  Precondition OWN01 (55000): the core is still 337's (md5). Re-states
  `epigraph_agent_disclosure_for` so the public-assertion arm counts only rows the agent itself
  made: the evidence probe is removed (`signer_id` is the server's agent on every MCP write; no
  column records the asserting agent) and the BBA probe counts only `slot_kind = 'assessment'`
  (an edge factor is attributed to the source claim's author whoever wrote the edge, and
  unscoped rows are copied under another identity). Every other arm and the order are 337's.
  Pinned by `human_identity_visibility.rs::only_an_agents_own_assertion_names_its_human` and
  the OWN01 refusal. Undo: `docs/runbooks/339-undo.sql` (re-apply 328 and 330 first).
- **340**: `idx_mass_functions_public_assessments_by_source (source_agent_id, created_at) WHERE
  visibility = 'public' AND slot_kind = 'assessment'`, single-statement `-- no-transaction`.
  Registered in `tenancy_migration_shape.rs::INDEX_MIGRATIONS`.
- **341**, **342**: `DROP INDEX CONCURRENTLY IF EXISTS` of 330's and 328's indexes, which no
  probe reads after 339, each single-statement `-- no-transaction`. Registered (with 328 and
  330) in `DROPPED_INDEX_MIGRATIONS`. Undo: re-run 330 / 328.
- **343**: `disclosure_details_live_rows_only` (review 2, correctness#3; backlog f712db53).
  Precondition LRD01 (55000): the core is still 339's (md5). Re-states
  `epigraph_agent_disclosure_for` so the profile details rule counts a shared group only
  through a membership row that still COUNTS: 164 (a verb-made group's row, while its agent's
  human is a live human operator) and 235 (a personal-group row of an agent allowlisted for the
  owner, while an allowance names the owner), 236's direct-arm rules. Main fixed the same rule
  in its hand-copied predicates through `epigraph_group_live_roster`; a merge of main must keep
  this core and may express the rule through that function. Pinned by
  `human_identity_visibility.rs::a_lapsed_membership_row_shares_no_details` (red before) and the
  LRD01 refusal. Undo: `docs/runbooks/343-undo.sql`.
- **344**: `agents_consent_stamp_insert_definer_only` (review 2, leaks#5). A RESTRICTIVE INSERT
  policy on `agents` refuses a non-NULL `profile_public_consented_at` unless the session is
  maintenance or a definer frame, so 320's "only the setter writes it" holds for INSERT as well
  as UPDATE (077's table-level INSERT grant reached the column). Pinned by
  `human_identity_visibility.rs::the_consent_stamp_is_the_setters_alone` (the INSERT case, red
  before). Undo: `DROP POLICY IF EXISTS agents_consent_stamp_definer_only ON public.agents`.
- **345**: `bp_messages_and_factor_frame_lockdown` (backlog 9a9d6850). 217 left the application
  role two writes on tables without row security: `UPDATE (frame_id)` on `factors` (re-granted
  for the hypothesis promote route) and INSERT / UPDATE / DELETE on `bp_messages` (118's
  derived-BP allowlist entry), so any request-DSN session could move any factor into any frame
  and write or clear any belief-propagation message. 345 revokes INSERT, UPDATE, DELETE and
  TRUNCATE on `bp_messages` from `epigraph_app` (SELECT kept; no definer replaces it: no
  application path writes a message, and the repository's `upsert_bp_message` /
  `clear_bp_messages` now need a maintenance connection), and revokes `UPDATE (frame_id)` on
  `factors`, so the application role holds no write on either table. Adds the SECURITY DEFINER
  `epigraph_promote_hypothesis_factors(claim) -> bigint` (owned by `epigraph_maintenance`, on
  `pg_catalog, pg_temp`, EXECUTE for `epigraph_app` and `epigraph_maintenance` only): it moves
  the factors over `claim` from `hypothesis_assessment` to `research_validity` (both frames
  resolved by name in the body) and nothing else, and refuses BPF01 (42501) unless the session
  is privileged or writes the claim's owner group, BPF02 (55000) unless the claim's
  `hypothesis_status` is `promoted`, BPF03 (P0002) when either frame is missing, 22004 for a
  NULL claim. `POST /api/v1/hypothesis/:id/promote` calls it through
  `FactorRepository::promote_hypothesis_factors` after its status write; the CLI promotion
  runs on the maintenance connection and is unchanged. Registered in `tenancy_backfill`
  (deferred definers at 345, the grant register). Pinned by
  `epigraph-db/tests/factor_frame_promote_definer.rs` (the move and its bounds, the refusals,
  the catalog, the undo), `app_role_table_lockdown.rs` (`bp_messages` in `NO_WRITE`,
  `the_app_role_writes_no_bp_message`), `factors_write_posture.rs` (no application column
  UPDATE) and `epigraph-api/tests/hypothesis_promote_standing_app_role.rs` (the route moves the
  factor on the application role). Undo: `docs/runbooks/345-undo.sql` (run it BEFORE
  `217-undo.sql`). **Deploy order:** migration and API binary TOGETHER: an older API's direct
  frame move is refused after 345 (every promotion answers 500 and rolls back), and this API's
  definer call is 42883 before 345. **Measure first** whether anything writes `bp_messages` on
  the application DSN (`pg_stat_user_tables` n_tup_ins / n_tup_upd / n_tup_del for
  `bp_messages`, and `max(updated_at)`); this tree has no such writer.
- **346**: `membership_definers_principal_bound` (backlogs 1c5edc26, a91d957d). Two decisions in
  one wave, both re-stating membership definers. (1) 236's `epigraph_writable_teams(agent)` and
  `epigraph_readable_teams(agent)` answer only for the session principal, a maintenance session
  or a superuser session, and no rows for anyone else: an application session no longer lists
  another agent's TEAM groups by naming its id (the residual 236 recorded). The writable list
  also answers the live human operator holding a live, not retired, operator link to the agent
  (exactly 209's 'operator' admission to `epigraph_set_agent_default_group`, whose VIS02 check
  asks the AGENT's list with the operator stamped; the set-default routes read the same list for
  their response). (2) 077's `epigraph_is_group_admin(group)` is re-bodied over 236's bound
  `epigraph_live_memberships(principal)` with `role = 'admin'`, so a lapsed admin (164's and
  235's rules) is no longer an admin for 077's `group_memberships_tenancy` WITH CHECK, the
  privatization plan policies or 181's re-key mark; derived memberships are never `admin`, so
  no one gains. On 172's path (the `public` path register shrinks by one); re-owned, so it moves
  to `tenancy_backfill`'s deferred register with its EXECUTE expectation. The privatization
  checks about an agent other than the principal (`privatization_authority`'s other-admin count
  and own-admin row, `is_live_group_admin_conn`) move onto 273's roster in the same change. An
  md5 precondition refuses to apply over any other body of the three (55000). The binaries stamp
  the principal they ask about: `list_operator_readable_teams` for its one statement,
  `resolve_visibility_choice` (the write's author) inside a savepoint it rolls back. Because
  that resolution answers for a write's AUTHOR, `POST /api/v1/submit/packet` (whose author is a
  body field) first refuses an author the caller may not name, with the claims trigger's own
  codes (`AgentRepository::author_naming`; `OPL02` for another human's agent, before any team is
  read), so the refusals cannot list another human's agent's teams on an armed database. Not
  changed: 081's privatization triggers (the API and job checks
  refuse a lapsed admin first; 541 moves the triggers onto the same roster). Pinned by `epigraph-db/tests/membership_definers_bound.rs` (the
  operator arm, 209 on the app role, the viewer resolve and the visibility resolution on the
  app role, the lapsed admin's predicate, re-key mark and privatization checks, the undo and
  the precondition), `live_memberships_principal_bound.rs` (the flipped residual test, the
  caller list) and `epigraph-api/tests/packet_author_team_oracle.rs` (the packet author gate). Undo: `docs/runbooks/346-undo.sql`. **Deploy order: BINARIES FIRST**, as 236: a
  binary that predates 346 asks both lists on an unstamped pool and gets no rows, so an
  operated agent stops reading its human's teams and a write that names no visibility lands
  private (silent, fail-closed). That includes every service linking an older `epigraph-db`
  (bump its pin first). Unset `EPIGRAPH_MIGRATE_ON_BOOT` for this rollout and apply 346 with
  `epigraph-migrate` once every such binary is upgraded. **Validated on a
  throwaway database when written.**
- **347**: public `harvester_enriched_concepts_tenancy` (backlog f214b84e). Brings
  `harvester_enriched_concepts`, the one harvester table 173 left out (no generator finds it:
  no `claim_id`, no FK to `claims`, no FK to or from `harvester_fragments`), under 173's
  posture. It has NO parent (no foreign key in or out), so there is nothing to derive a row's
  owner from or to follow: it takes `harvester_sources`'s half of 173, the parentless root.
  `owner_group_id` and `visibility` NOT NULL with no default; 062's three constraints,
  validated; 074's root `harvester_enriched_concepts_require_tenancy` (declare both columns, or
  the seed escape hatch, or 23502); ENABLE + FORCE row security; 077's `<t>_tenancy` (the
  same expressions as `harvester_fragments_tenancy`), 115's restrictive `<t>_delete_owner` and
  `<t>_owner_immutable`. Existing rows are stamped `('public', world)`: they had no owner to
  derive, and that is what every reader saw before (246's precedent for `papers`), so the
  upgrade hides nothing and publishes nothing. Removes any `tenancy_exempt` row (none was ever
  registered). No function is added, so no definer register entry; grants unchanged (the
  application role reads the table and writes none, 118 section 6); no elevated read arm
  (`elevation_arms_census.rs`'s excluded list, as 173's two). Registered in every FORCE list
  (`state.rs`'s `FORCE_PROTECTED_SET`, `locked_decisions.rs`, `rls_enforcement.rs`,
  `docs/runbooks/079-undo.sql`) and the tier-A, root-trigger and delete-policy counts. Pinned
  by `epigraph-db/tests/harvester_enriched_concepts_tenancy.rs` (a non-member `epigraph_app`
  session reads no private concept, a member reads its own, an undeclared INSERT is refused by
  the root body, the upgrade from below 347 stamps `('public', world)`, the undo) and
  `tenancy_coverage.rs::the_harvester_neighbours_carry_the_fragment_row_security`. Undo:
  `docs/runbooks/347-undo.sql` (refuses, 55000, while any concept is group-private).
  **Deploy order:** apply before, or with, the API binary that lists the table in
  `FORCE_PROTECTED_SET` (that binary refuses a database where the table is not FORCEd).
  Measure first: `SELECT count(*) FROM harvester_enriched_concepts` (every existing row becomes
  public, world-owned, as it is read today). Apply as the maintenance role or a superuser (the
  two triggers need EXECUTE on 074's and 115's bodies, revoked from PUBLIC).
  **Validated on a throwaway database when written.**
- **348**: `oauth_agent_owner_at_approval` (backlog be024524). `/oauth/register` stamped every
  self-registered agent client's `owner_id` with the OLDEST ACTIVE HUMAN client (001's
  `agents_must_have_owner` refused NULL), so the agent's token carried that human as its owner (and
  `suspend_by_owner` on that human, which nothing calls today, would have suspended every approved
  self-registered agent); with no active human every agent registration was a 500. Re-states
  `agents_must_have_owner` as "an ACTIVE agent has an
  owner" (a pending, suspended or revoked one may have none; precondition: 001's definition, else
  55000) and adds the overload `epigraph_oauth_client_approve(id, granted_scopes, approved_by,
  owner) -> boolean` (172's form, owned by `epigraph_maintenance`, no PUBLIC or application EXECUTE):
  224's body plus the owner. An agent approval must name its owner even when the row holds one (rows
  registered before 348 hold the oldest human; 22004 otherwise); a named owner is another (22023),
  existing (23503), active (22023) client of any type; any other client is refused an owner (22023)
  and keeps the one it was created with; the `oauth.client_approved` row records `owner_id` and
  `previous_owner_id`. 118's three-argument approval is unchanged (224's ratchet pins it) and now
  cannot activate an ownerless agent (23514). Data: every PENDING agent client with no `agent_id`
  (exactly the rows `/oauth/register` wrote; `POST /api/v1/agents` always links its agent, and a
  client is linked only at its first token mint) has its guessed owner cleared, one
  `oauth.client_owner_cleared` security event per row keeping `previous_owner_id`. An agent already
  ACTIVE with the guessed owner keeps it (the CHECK needs an owner; re-owning is an operator
  decision, with no verb yet). Registered in `tenancy_backfill` by name (the 118 entry covers every
  overload). Pinned by `epigraph-db/tests/oauth_agent_owner_at_approval.rs`,
  `epigraph-api/tests/agent_registration_owner.rs` and `epigraph-cli/tests/operator_approve_client.rs`
  (`approve-client --owner`). Undo: `docs/runbooks/348-undo.sql` (refuses while an agent client has no
  owner, including the rows 348 cleared). **Deploy order:** migrate BEFORE the API binary of this change (it registers an agent with
  no owner, which 001's CHECK refuses); an older API runs on 348 unchanged.
- **349**: `evidence_passage_licence_guard` (backlog b62ae3f2). Closes 255's residual: the
  licence rule for verbatim passages lived only in Rust, and `POST /api/v1/evidence`,
  `PUT /api/v1/evidence/:id` and `/api/v1/submit` (the `ingest_literature` CLI's path) store any
  body a caller sends. Adds `epigraph_passage_retention_permitted(text)` (IMMUTABLE, the SQL mirror
  of `epigraph_ingest::common::licence::passage_retention_permitted`; change both together) and the
  SECURITY INVOKER trigger function `epigraph_evidence_passage_licence_guard()` as two BEFORE ROW
  triggers on `evidence`: every INSERT of a row whose `properties->>'type'` is `literature` or
  `figure`, and every UPDATE of one that changes its body, type, DOI or caption. A literature body
  must be NULL or the locator-and-hash shape both writers emit (`Source: ... (DOI: ...). Locator:
  .... Passage BLAKE3: <hex>. Passage not retained (...).`, no `Passage: '`); a figure must carry no
  image and no caption; anything else is a passage and is admitted only when a `papers` row the
  writer can read under the row's DOI (as given, canonical, each resolver-prefixed spelling, then
  a legacy key with a case-variant resolver prefix, as `PaperRepository` finds papers) carries a
  permitting licence; `epigraph_app` is granted EXECUTE on the mirror by name (EVP09 checks it). Otherwise 23514 with constraint `evidence_passage_licence` (the API
  answers 400). An unseal (body was the `[sealed]` sentinel and a ciphertext row exists) is not
  re-judged. No row is read or changed: stored passages stay, a write that leaves body, type, DOI
  and caption alone does not fire, and the strip rewrite to the locator shape passes. **Not
  closed:** text in rows not typed literature or figure; free text in the admitted shape's title,
  locator and `licence: <licence>` group (the guard is shape-based: only the exact token
  `Passage: '` is screened, and a title or locator containing it is read as a passage, so it stops
  well-formed clients and bugs, not a determined application-DSN holder or API client); an unseal
  (the server cannot verify the plaintext it is handed, so a caller with the `instance:admin`
  scope and authority over the group can seal a locator-and-hash row and unseal it with a passage
  body under a paywalled DOI, not re-judged); the maintenance DSN. **Operator note:** the CLI's `--allow-verbatim` and its extraction-declared
  licence no longer override the paper's recorded licence; set it with
  `epigraph_set_paper_licence` (255) first. Pinned by
  `epigraph-mcp/tests/evidence_passage_licence_guard.rs` (refusals on the application role, the
  accepted bodies built by the production writer, the legacy, strip and unseal writes, and the
  SQL/Rust allowlist parity) and `epigraph-api/tests/submit_embedding_stamped.rs` (a figure of an
  unlicensed paper is a 400). Undo: `docs/runbooks/349-undo.sql`. No deploy order: no binary
  depends on it.
- **350**: `identity_attestor_isolation_admin_createrole` (backlog cfaa5065). 161's
  `epigraph_identity_attestor_faults()` named a non-superuser that can act as the attestor NOW
  (USAGE or SET), so it passed two roles that can make themselves the attestor and then register
  any agent identity under any parent: a holder of ADMIN OPTION alone (on PostgreSQL 16 `WITH
  ADMIN TRUE, INHERIT FALSE, SET FALSE` confers neither USAGE nor SET, but its holder can grant
  the role to itself) and any non-superuser CREATEROLE role. Re-states the function (161's
  signature, SECURITY INVOKER, owner and ACL; on 172's `pg_catalog, pg_temp` path, every name
  qualified) with the three arms 251 and 257 apply to their own roles: any non-superuser MEMBER
  in any form, any non-superuser ADMIN OPTION holder (named once per role), any non-superuser
  CREATEROLE role other than the attestor. No exemption for the migration runner: 251, which
  applies first, already refuses a non-superuser migrating login and any non-superuser
  CREATEROLE role, and every arm excludes superusers. Then refuses (55000, nothing changed)
  while the attestor exists and is not isolated; a cluster without the role (161 could not
  create it) is unchanged. Precondition: 161's body (md5 `31cac2063a345bfff500e75b4095c4fa`) on
  271's path, else 55000. `epigraph-tenancy-backfill verify` now runs the function (skipped
  with a NOTE before 161 or without the role) and reports each fault. Pinned by
  `epigraph-db/tests/identity_attestor_isolation.rs` (the ADMIN-only holder, the CREATEROLE
  role, the superuser and revoke controls, the migrate-time refusal, the undo),
  `schema_contract.rs::migration_350_attestor_isolation_check_is_complete` and
  `tenancy_backfill`'s `verify_reports_an_attestor_that_is_not_isolated`. Undo:
  `docs/runbooks/350-undo.sql` (161's body on 271's path, byte for byte). **Measure first**
  (350 refuses on any row): `SELECT r.rolname FROM pg_roles r WHERE NOT r.rolsuper AND
  r.rolname <> 'epigraph_identity_attestor' AND (r.rolcreaterole OR pg_has_role(r.oid,
  'epigraph_identity_attestor', 'MEMBER'));`. No binary depends on it.
  **Validated on a throwaway database when written.**
- **351**: `papers_document_key_fold_index` (backlog cc71759f). The `papers` document-key lookup
  (`repos::paper::document_key_rows_in_sql`, under every `get_or_create`) scanned `papers` on a
  bare-DOI miss (a new paper's first ingest): its case-variant arm folded with `lower`, which no
  index served. A plain `lower(doi)` index does not serve the application either: `papers` is FORCE
  RLS (246) and `pg_catalog.lower` is not LEAKPROOF, so under the policy the comparison is no index
  condition (measured; 335's trap). Adds `public.epigraph_document_key_fold(text)` (`SELECT
  pg_catalog.lower(p_key)`, `LANGUAGE sql IMMUTABLE STRICT LEAKPROOF PARALLEL SAFE SECURITY
  INVOKER`, `SET search_path = pg_catalog, pg_temp` so it is never inlined; EXECUTE stays with
  PUBLIC; owner `epigraph_maintenance` when present, registered in `tenancy_backfill`'s
  `INVOKER_EXEMPT`) and `papers_doi_fold_idx ON papers (epigraph_document_key_fold(doi))`.
  LEAKPROOF holds because `doi` is bounded: every value is already a btree key (246), so it sits
  far below `lower`'s value-dependent allocation errors; the function is for such bounded columns
  only (its COMMENT says so). The
  lookup's arm folds with the function (the per-row recall filter keeps `lower`). Transactional, not
  CONCURRENTLY (one slot for the function and the index): the build holds a SHARE lock on `papers`
  (writes wait) for one pass over `doi`, behind `SET LOCAL lock_timeout = '3s'`. Precondition LKP02
  (42501): the runner is a superuser (only a superuser may declare LEAKPROOF). Pinned by
  `epigraph-db/tests/papers_document_key_fold_index.rs` (the plan under `SET ROLE epigraph_app`,
  with a plain-`lower` calibration). Measure first: `SELECT count(*),
  pg_size_pretty(pg_relation_size('papers')) FROM papers` (bounds the lock) and `SELECT
  max(octet_length(doi)), max(octet_length(lower(doi))) FROM papers` (lowercasing can lengthen a
  key; one near the btree tuple limit would fail the build, or later an INSERT with 54000). Undo:
  `docs/runbooks/351-undo.sql` (roll the binary back first). **Deploy order:** migrate BEFORE the
  binary of this change (its lookup names the function); an older binary runs on 351 unchanged.
- **352**: `system_agent_definers_pg_catalog_path` (backlog 368ce622, the family after 190's
  and 224's). Re-states 148's seven system-agent registry definers
  (`epigraph_register_system_agent`, the registry triggers `epigraph_system_agents_guard_insert`,
  `_immutable` and `_audit`, and the reverse guards `epigraph_agents_refuse_registered_system_key`
  (176's body), `epigraph_human_operators_refuse_system_agent` and
  `epigraph_operator_links_refuse_retired_system_agent`) on 172's form: `SET search_path =
  pg_catalog, pg_temp` (from 148's `public, pg_temp`), with `current_setting(`,
  `pg_advisory_xact_lock(`, `hashtext(`, `length(`, `now()`, `lower(`, `encode(`,
  `jsonb_build_object(` and `format(` qualified `pg_catalog.` and no other byte of the 148 / 176
  bodies changed (`_immutable` calls no function: only its path moves). On the old path a
  `public.jsonb_build_object(text, text, text, text, text, name)` decided what a registration's
  `operator.system_agent_registered` audit row records, running as the definer's owner.
  Signatures, owner (`epigraph_maintenance`), ACL and triggers unchanged; they stay registered at
  148 in `tenancy_backfill.rs`. A precondition checks the md5 of each body in place (55000,
  nothing changed, over any other body). `PUBLIC_PATH_REGISTER` loses the seven (`HIGH_WATER`
  187 -> 180). Pinned by `epigraph-db/tests/definer_search_path_ratchet.rs`
  (`the_system_agent_family_resolves_in_pg_catalog_only`,
  `the_system_agent_audit_ignores_a_public_overload_of_jsonb_build_object`,
  `migration_352_changes_only_the_family_paths_and_qualifiers`,
  `migration_352_refuses_to_apply_over_another_body`,
  `the_352_undo_restores_the_family_on_its_public_path`) and, behaviourally,
  `system_agent_registry.rs`. Undo: `docs/runbooks/352-undo.sql` (148's and 176's bodies on
  `public, pg_temp`, byte for byte; md5-guarded, idempotent). No binary depends on it; no deploy
  order. Measure first (the precondition; seven rows, by signature, a missing function shows a
  NULL md5): `SELECT s.sig, md5(p.prosrc) FROM unnest(ARRAY[
  'public.epigraph_system_agents_guard_insert()', 'public.epigraph_system_agents_immutable()',
  'public.epigraph_system_agents_audit()', 'public.epigraph_agents_refuse_registered_system_key()',
  'public.epigraph_human_operators_refuse_system_agent()',
  'public.epigraph_operator_links_refuse_retired_system_agent()',
  'public.epigraph_register_system_agent(text, uuid, text)']) AS s(sig) LEFT JOIN pg_proc p ON
  p.oid = to_regprocedure(s.sig)` matches the seven md5s in the file (pinned by
  `the_352_measure_first_query_reads_the_whole_family`).
- **353**: `edges_related_to_symmetric_uniq` (backlog 41d7b27a). MCP `link_hierarchical` writes
  `related_to`, a loose symmetric see-also between two workflows, through the symmetric dedup
  (`EdgeRepository::create_symmetric_if_absent_returning_signed_conn`: `{W1, W2}` is one edge in
  either order). That dedup is a `WHERE NOT EXISTS` inside the INSERT, which two concurrent writers
  both pass (090's case 1); this partial unique index on `(LEAST(source_id, target_id),
  GREATEST(source_id, target_id)) WHERE relationship = 'related_to' AND source_type = 'workflow'
  AND target_type = 'workflow' AND valid_to IS NULL` is the backstop, as 042/091's
  `edges_alternative_of_symmetric_uniq` is for `alternative_of` (no type conjunct there, so a
  workflow `alternative_of` from `link_alternative` is already covered). No registry rows: `workflow`
  is an `entity_types` row and in `edges_entity_types_valid` (020). `-- no-transaction`, one
  `CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS` statement (registered in
  `tenancy_migration_shape.rs`'s `INDEX_MIGRATIONS`), so the scan of `edges` does not block edge
  writes; it waits for older transactions (see "Production window" below). Pinned by
  `epigraph-mcp/tests/workflow_references.rs` (a raw second row for the pair is refused by the
  index). **Measure first** (expected zero rows; a duplicate fails the build and leaves an INVALID
  index to drop): `SELECT LEAST(source_id, target_id), GREATEST(source_id, target_id), count(*)
  FROM edges WHERE relationship = 'related_to' AND source_type = 'workflow' AND target_type =
  'workflow' AND valid_to IS NULL GROUP BY 1, 2 HAVING count(*) > 1;`. Undo:
  `docs/runbooks/353-undo.sql`. **Deploy order:** either; a binary without the change runs on 353
  unchanged, and the change's binary runs without 353 (only the concurrent-write backstop is
  missing).
- **354**: `drop_harvester_tables` (backlog a6e3dba2, c7752f07). Drops `harvester_sources`,
  `harvester_fragments`, `harvester_audit_reports`, `harvester_claim_provenance` and
  `harvester_enriched_concepts` (001; kept under tenancy by 062-079, 089, 115, 173, 215, 218, 242,
  284 and 347). Their writer (the Python harvester; its crate and proto are gone) has no code in
  this repository, and the operator decided on 2026-11-27 to drop them after a read-only check of
  the deployed database found all five with no live row and no insert, update or delete since the
  statistics reset. Guards, each refusing with nothing changed: (a) 284's
  `epigraph_propagate_tenancy`, `epigraph_publicize_claims` and `epigraph_share_claims_with_team`
  and 127's `epigraph_record_elevated_access` still hold the bodies 354 re-states (md5 of
  `prosrc`, 55000); (b) the session reads every row (superuser, BYPASSRLS or the maintenance role;
  42501), since the tables are FORCEd; (c) all five tables are empty (55000; it archives nothing).
  Re-states those four bodies without their harvester arms (propagation: the provenance entry of
  `derived[]` and arm (d)'s fragment statement; publicize and share: 242's fragment hold and 215's
  source rule, and the audit keys `harvester_fragments_held`, `harvester_sources_moved`,
  `harvester_sources_held`; their audit rows now record `migration: 354`; the recorder: its
  `harvester_fragments` arm), then `DROP TABLE` (RESTRICT, foreign-key order) the five and
  `DROP FUNCTION` the three trigger functions only they ran
  (`epigraph_inherit_fragment_tenancy_stmt`, `epigraph_audit_report_inherit_tenancy`,
  `epigraph_fragment_audit_reports_follow`), and deletes the two `tenancy_backfill_progress`
  rows 062 seeded for the tier-A harvester tables (the ledger keeps one row per tier-A table).
  No surviving function body names a harvester table.
  The binary, operator CLI, tenancy backfill, ratchets and censuses drop the tables in the same
  change (`state.rs`'s FORCE list and the 070/074/089/173 trigger tiers, the seal, the operator's
  cascade model, `epigraph-tenancy-backfill`'s fragment entity and ownership register). Pinned by
  `epigraph-db/tests/harvester_tables_dropped.rs` (no harvester relation, function or body at
  head, with a calibration below 354; the three guards; the undo). Undo:
  `docs/runbooks/354-undo.sql` re-creates the five tables EMPTY in their 347 shape (columns,
  constraints, indexes, triggers, FORCEd row security, policies, grants, comments) and the
  replaced bodies and dropped functions byte for byte, and re-seeds the two ledger rows as 062
  did; it refuses (55000) over a body a later migration re-stated. Run it BEFORE any older
  runbook that re-states one of the four bodies or names a harvester table (284's, 258's,
  242's, 126's, ...): those refuse over 354's bodies or fail on the absent tables. **Measure first** (guard (c)): `SELECT count(*)` of each table as a
  superuser. **Deploy order:** MIGRATE FIRST, then the binary of this change
  (`epigraph-migrate` as ExecStartPre). That binary no longer blanks harvester fragment text in a
  seal nor checks the harvester tables at boot, so it must not serve a database below 354 that
  holds harvester rows (with the tables empty, as measured, nothing is lost). An OLDER binary
  still boots on a migrated database (its trigger check skips an absent table with a warning, and
  the 089/173 tiers are gated on functions 354 drops), but its seal fails (42P01 on
  `harvester_fragments`). The operator CLI of this change refuses a database below 354 (its
  cascade model no longer attributes the provenance table).
  Apply as a superuser. **Validated on a throwaway database when written.**
- **355**: `papers_declare_abstract_text_properties` (backlog 158b7ce4). A deployed database's
  `papers` carries two columns no earlier migration creates: `abstract_text text` (nullable, no
  default; read by `scripts/run_assessment_worker.py`) and `properties jsonb NOT NULL DEFAULT
  '{}'::jsonb` (read by no crate; it may hold data there, so it is declared, not dropped). 255
  grants `epigraph_app` INSERT on every `papers` column but `licence` from the live column list,
  so where the two columns predated 255 they gained INSERT, and a database migrated from empty
  differed in both columns and column ACLs. 355 adds each column only where `pg_attribute` shows
  it missing (so where both exist no ALTER TABLE runs and `papers` is not locked), with the
  deployed definition, then `GRANT INSERT (abstract_text, properties) ON papers TO epigraph_app`
  (no UPDATE: 255's UPDATE allowlist stays `title` and `journal`). **On a deployed database whose
  columns and grants predate it, 355 changes nothing, so it has nothing to reverse there.** A
  column that already exists with a different definition is left as it is, without a warning
  (the `ADD COLUMN IF NOT EXISTS` behaviour); only the end-state catalog check shows it. **No
  undo runbook ships**: an undo would have to DROP the two columns, nothing records which database
  355 created them on, and on a deployed database that would destroy data. Pinned by
  `epigraph-db/tests/paper_licence_operator_only.rs`
  (`papers_declares_abstract_text_and_properties_insert_only`,
  `the_app_role_inserts_the_declared_paper_columns_but_never_updates_them`,
  `migration_355_keeps_columns_that_predate_255`, and 255's
  `the_app_role_writes_only_the_allowlisted_paper_columns`). No binary depends on it; no deploy
  order. **Measure after deploy**: the deploy's end-state catalog check should show no `papers`
  column or column-ACL drift between a fresh migrate and the deployed database; this change did
  not measure parity with a deployed database.
- **356**: `agent_scopes` (backlog d7ee64a6, the first step of the declared agent scope model
  f8cde19f). Records, but does not yet enforce, a declared `(agent, group, action class)` write
  scope per agent identity. Adds `agent_scopes` (`action_class` CHECK in `claim_write`,
  `evidence_write`, `edge_write`, `label_write`, `share_publicize`, `group_admin`; a validity window
  `valid_from` / `valid_to`; `granted_by` recorded as `session_user`; a non-blank `reason`; an
  optional `role_attachment_id` referencing `role_agents`, which must be a live attachment of the
  SAME agent; a revoke recorded in `revoked_at` / `revoked_by` / `revoke_reason`, final). Append-only
  under the guard `epigraph_agent_scopes_guard` (`AGS02`, 55000: no supplied provenance, no
  back-dating, no human or role node as the agent, no edit but the revoke, no DELETE or TRUNCATE
  on any role); one un-revoked row per key (`agent_scopes_one_unrevoked`, 23505). Row security
  ENABLE + FORCE admits only `epigraph_bypass()` / `epigraph_definer_bypass()` (no DELETE policy);
  the application role holds no privilege on the table, not even SELECT. The maintenance verbs
  `epigraph_agent_scope_grant(agent, group, class, reason, valid_from, valid_to, attachment) ->
  uuid` and `epigraph_agent_scope_revoke(scope, reason) -> boolean` (SECURITY DEFINER, owned by
  `epigraph_maintenance`, on `pg_catalog, pg_temp`, EXECUTE for the maintenance role only, and each
  body refuses a non-maintenance session 42501 `AGS02`); the AFTER trigger
  `epigraph_agent_scopes_audit` writes exactly one `security_events` row per grant
  (`platform.agent_scope_granted`) and per revoke (`platform.agent_scope_revoked`), whatever path
  wrote the row; a repeated revoke returns false and writes nothing. The events carry the scoped
  agent as `agent_id`, so through 169's own-row arm the agent reads its own grant and revoke events
  (scope, group, class, window, the granting or revoking login and the reason text), as with 166's
  `platform.role_agent_*` events; write a reason as the agent may read it. Adds `agent_scope_arming`
  (one row, installed `armed = false`; the application and maintenance roles hold SELECT only, so
  only a superuser moves it until the first enforcing door brings its audited verb). No write door
  reads either table, so applying 356 changes no write and no read. Registered in
  `tenancy_backfill` (deferred definers at 356, the grant register, the trigger exemption) and in
  `elevation_arms_census.rs` (excluded). Pinned by `epigraph-db/tests/agent_scopes.rs`. Undo:
  `docs/runbooks/356-undo.sql` (discards every declared row; the audit rows stay). **Deploy
  order:** either; no binary reads it.
- **357**: `sealed_row_resign` (backlog aa366aa6). Before it, the seal replaced
  `claims.content_hash` with BLAKE3 of the ciphertext but left `claims.signature` (a v1 signature
  over BLAKE3 of the PLAINTEXT) on the row, and left `evidence.signature` beside the sentinel
  digest: neither verified over its row, and both let a reader of the row confirm a guessed
  plaintext against the signer's public key. 357 adds `pre_seal_signature bytea`,
  `pre_seal_signer_id uuid` and `pre_seal_stashed boolean NOT NULL DEFAULT false` to
  `claim_encryption` and `evidence_encryption` (CHECKs: 64 bytes or NULL; signature and signer
  both set or both NULL; no stash unless `pre_seal_stashed`; `pre_seal_signer_id` REFERENCES
  `agents` ON DELETE RESTRICT, so a stashed signer cannot be deleted while its row is sealed, as it
  cannot while the row is unsealed). No grant or policy changes: the
  columns inherit 077's group-scoped read policy, so a non-member of the sealing group reads no
  stash. `PrivatizationRepository::seal_claims_conn` stashes the claim's and each covered evidence
  row's `signature` / `signer_id`, re-signs the claim with the API's boot-admitted signing key
  (`EPIGRAPH_API_SIGNING_KEY_FILE`) over the ciphertext digest, signed as that key's signer agent,
  and leaves the evidence row unsigned (its digest is an id-derived sentinel); with no key
  configured the sealed claim is left unsigned. `unseal_claims_conn` restores both byte for byte
  where `pre_seal_stashed`, except a claim whose signature was revoked after the seal took the
  stash (a `claim_signature_revocations` row for the sealed digest or the stashed original), which
  comes back unsigned. DDL only: rows sealed before 357 keep `pre_seal_stashed = false` and
  keep their pre-seal signature on `claims` / `evidence` (unseal leaves it, which is correct);
  re-signing them needs the API key and is not done here. **Measure**: `SELECT count(*) FROM
  claim_encryption` and `... FROM evidence_encryption` (every row is pre-357). Pinned by
  `epigraph-db/tests/sealed_row_resign.rs` and `epigraph-api/tests/privatization_seal.rs`
  (`seal_commit_resigns_with_the_api_key_and_unseal_commit_restores_the_original`). **Deploy
  order:** 357, then the binary (an older binary seals without the stash, which unseal handles).
  Undo: `docs/runbooks/357-undo.sql` copies every stashed, unrevoked original back onto its row and drops
  the columns; run it BEFORE rolling the binary back (an older binary's unseal would delete the
  stash without restoring it).
- **358**: `shifted_to_edge_type` (backlog d639d492, split 1/2 of 52eff3ab's port of the
  `shifted_to` temporal-succession edge). One partial unique index,
  `edges_shifted_to_pair_uniq ON edges (LEAST(source_id, target_id), GREATEST(source_id,
  target_id)) WHERE relationship = 'shifted_to' AND valid_to IS NULL AND source_type = 'claim' AND
  target_type = 'claim'`: on a DIRECTIONAL relation the
  pair key enforces anti-symmetry, so it refuses both an exact duplicate and the reversal of an
  in-force `shifted_to`, while a chain `A -> B -> C` stays legal. `valid_to IS NULL` is a
  deliberate divergence from the ported source (091's rule: a retracted row must not hold the slot),
  and so is the claim/claim conjunct (the merge paths' pair guard sees claim/claim edges only).
  **A writer already exists:** the document ingest copies a caller's relationship verbatim, so it
  can store `shifted_to` today; after 358 an ingest that collides with an in-force pair is refused
  as a whole with the designed STATE refusal `epigraph_db::SHIFTED_TO_PAIR_REFUSAL` (HTTP 409 / the
  MCP tool error), which `From<sqlx::Error> for DbError` maps from this index's 23505.
  `shifted_to` has no `edge_to_factor_type` row (175's body), so it mints no factor. The merge paths
  pay the index's cost: `ClaimRepository::mark_duplicate`'s repair and `consolidate` dedup
  `epigraph_db::PAIR_UNIQUE_RELATIONSHIPS` (`alternative_of`, `shifted_to`) by pair key, so a merge
  never re-points a `shifted_to` edge into an occupied pair. `-- no-transaction`, one `CREATE
  UNIQUE INDEX CONCURRENTLY IF NOT EXISTS` statement (registered in `tenancy_migration_shape.rs`'s
  `INDEX_MIGRATIONS`). Pinned by `epigraph-db/tests/shifted_to_pair_index.rs` (duplicate and
  reversal refused, chain and post-retraction re-assertion admitted, undo runbook drops it) and
  the merge fixtures in `consolidate_test.rs` / `mark_duplicate_repo.rs`. **Measure first, a
  required step** (a UNIQUE CONCURRENTLY build fails on a collision and leaves an INVALID index;
  the grouping catches reversals too): `SELECT LEAST(source_id, target_id), GREATEST(source_id,
  target_id), count(*) FROM edges WHERE relationship = 'shifted_to' AND valid_to IS NULL AND
  source_type = 'claim' AND target_type = 'claim' GROUP BY 1, 2 HAVING count(*) > 1;`. A
  non-empty result: per pair keep the intended row, retract the others (`valid_to = now()`), re-run
  until empty, then migrate. Undo: `docs/runbooks/358-undo.sql`. **Deploy order:** migrate BEFORE
  any binary that adds a dedicated `shifted_to` writer (the second half of the port); the
  merge-path change and the refusal mapping run with or without 358.

## Reserved blocks

A block of numbers held below the head for a series that has not landed yet.
`scripts/ci/check_migration_numbers.sh` reads this table: a new migration may
take a number at or below the head only inside a block listed here (it must
still be unique), and every other new migration takes a number above the head.
A row's first cell is one number (`NNN`) or a range (`NNN-MMM`). Add a row only
with the operator's ruling, in the commit that opens the block, and remove it in
the commit that closes it. No block is open.

| Block | Held for |
|-------|----------|
- **359**: `require_tenancy_refusal_codes` (backlogs baac4c90, 6b332b58). The follow-up 176 left
  for the three `*_require_tenancy` trigger bodies: each is re-stated from 216's text with only
  four RAISE statements changed, each keeping its SQLSTATE: `TEN03`
  (`epigraph_claims_require_tenancy`, an undeclared claim, 23502; the row's `id` and `agent_id`
  move from the message to DETAIL), `TEN04` (`epigraph_derived_require_tenancy`, a `claim_id` that
  names no claim, 23503; the claim id moves to DETAIL), `TEN05` (the same body, undeclared with
  `claim_id` NULL, 23502) and `TEN06` (`epigraph_root_require_tenancy`, undeclared, 23502). Not
  coded, as in 176: the claims body's predecessor and step-lineage arms (a code would tell a
  missing claim from a private one) and the three seed escape-hatch arms (no application session
  reaches them). The codes join `epigraph_db::CALLER_REFUSAL_CODES`, so the HTTP mapper answers
  the 23502 arms 400 with their message, and `From<sqlx::Error> for DbError` answers a 23503 whose
  message opens with a listed code as `DbError::Refused { kind: Input }` (HTTP 400 with the
  message, the MCP designed-refusal text); an uncoded 23503 stays `ForeignKeyViolation`. Owner,
  ACL, SECURITY mode, search_path and volatility are kept by CREATE OR REPLACE. Pinned by
  `epigraph-db/tests/caller_refusal_codes_restatement.rs` (a database below 359 against the same
  database at 359: only the declared RAISE statements change; the undo) and
  `epigraph-db/tests/require_tenancy_refusal_codes.rs` and
  `epigraph-api/tests/caller_refusal_codes_http.rs` (each coded arm raised on the application
  role). Undo: `docs/runbooks/359-undo.sql` re-states 216's bodies; it refuses (55000) over a
  body a later migration re-stated. 359 itself refuses (55000, nothing changed) unless each of
  the three bodies is still 216's by `md5(prosrc)` (pinned by
  `migration_359_refuses_over_a_body_that_is_not_216s`). A LATER migration that re-states one of these bodies must
  start from 359's text or it drops the codes. No order against the binaries: an older binary
  answers a coded 23503 as before (`ForeignKeyViolation`, the generic foreign-key 400) and a
  coded 23502 as before (the redacted 500, since it does not list the code); the binary of this
  change answers both 400 with the code. **Validated on a throwaway database when written.**
- **360**: `role_owner_may_run` (backlog 6e633456). 166's `epigraph_role_agent_may_run(agent)`
  answers `unattached -> may run` for an identity that was never attached to any role, so a role's
  schedule run by such an identity ran in the role's gap. Adds `epigraph_role_owner_may_run(p_role_id
  uuid, p_agent uuid) RETURNS text` (plpgsql, VOLATILE, SECURITY DEFINER, `SET search_path =
  pg_catalog, pg_temp`, every name qualified, no writes): `p_role_id` is the role's node
  (`platform_roles.role_node_id`); the answer is `not_attached` when the agent holds no live
  `role_agents` row for the role (166's gate predicate at `clock_timestamp()`; succession copies
  count, as for the gate), else `held` when some human holds the role (the gate's `no_holder` arm
  over `epigraph_live_role_assignment`), else `no_holder`. `not_attached` is decided first. A NULL
  argument or a uuid that is no role's node raises 22023, never 42883. Under a wrong owner (which
  would read no `role_agents` row) it raises 166's ROL01 instead of answering `not_attached`. Owner
  `epigraph_maintenance` (registered at 360 in `tenancy_backfill.rs`); EXECUTE to
  `epigraph_identity_attestor` and the owner only, revoked from PUBLIC and `epigraph_app` (where the
  attestor is created after this file, grant it with 161's recipe, as 166 section 4 says). Pinned by
  `epigraph-db/tests/role_attached_agents.rs` (`owner_may_run_answers_held_no_holder_and_not_attached`,
  `owner_may_run_counts_a_succession_copy_as_attached`,
  `owner_may_run_refuses_an_unknown_role_or_a_swapped_call`,
  `the_app_role_cannot_execute_owner_may_run`,
  `a_misowned_owner_may_run_refuses_rather_than_answer_not_attached`,
  `the_360_undo_restores_the_catalog_below_360`) and
  `agent_identity_lineage.rs`'s attestor grant sweep. Undo: `docs/runbooks/360-undo.sql` (drops the
  function; the host then runs owner-role schedules unchecked, with a warning). **Deploy order:**
  either; a host that asks before 360 gets 42883 and runs the schedule as before. After deploy,
  measure: `SELECT has_function_privilege('<host attestor login>',
  'public.epigraph_role_owner_may_run(uuid, uuid)', 'EXECUTE');` must be true.
- **361**: `direct_writer_scope_read_committed` (backlog e39af056). Re-states 256's
  `epigraph_require_writer_scope` and 123's `epigraph_is_instance_admin` (md5 preconditions
  refuse to apply over any other body). (1) 122's DIRECT-membership writer arm admits a write
  only under READ COMMITTED, closing
  the residual 256 recorded. Under REPEATABLE READ or SERIALIZABLE the arm read
  `group_memberships` (and the human registration and link behind `epigraph_human_of`) through
  the transaction's first snapshot, so a membership revoked or demoted to reader by another
  session after it still read as a live writer row and the writer kept writing into the group.
  Now, under any level other than READ COMMITTED, a write the direct arm would admit is refused
  OPL02 ("a write through a direct membership is admitted only under READ COMMITTED"), after the
  privileged-session exemption (the maintenance DSN's REPEATABLE READ tools are unaffected); an
  unbound principal, 256's derived-arm refusal and both of 122's OPL02 refusals are unchanged.
  Same signature, STABLE, owner, grants and search path (`public, pg_temp`). (2) The custodian
  half: the writer scope no longer consults the custodian role (123 re-bodied
  `epigraph_operator_scope_exempt` to `epigraph_bypass()` alone), but `epigraph_is_instance_admin`
  is still a write admission elsewhere (239's AK03 admin arm on another agent's key, while the
  admin-scope switch is unarmed) and decided at the transaction's `now()` through its snapshot,
  so a custodian whose assignment elapsed (READ COMMITTED) or was ended by another session
  (REPEATABLE READ / SERIALIZABLE) mid-transaction kept it. It now checks the role at
  `clock_timestamp()` and, for an unprivileged session, answers true only under READ COMMITTED or
  in a READ ONLY transaction (which can write nothing); a read-write REPEATABLE READ /
  SERIALIZABLE application session gets false, its admin read arms included. Same signature,
  SQL, STABLE, owner, grants and search path. Pinned by
  `epigraph-db/tests/direct_writer_scope_read_committed.rs` (a
  membership revoked or demoted from a second session mid-transaction: the REPEATABLE READ and
  SERIALIZABLE writer is refused and lands on 256's body; READ COMMITTED, unarmed and privileged
  controls; a custodian ended or elapsed mid-transaction is refused its cross-group write at
  all three levels, even with 122's exemption restored, and writes with 122's exemption over
  123's custodian answer; the same custodian is refused AK03 on another agent's key at all three
  levels, a live one is admitted under READ COMMITTED, refused on read-write REPEATABLE READ /
  SERIALIZABLE and answered true read-only, and on 123's body each refused case is admitted;
  the undo, twice, and both refusals over a foreign body),
  `derived_writer_scope_read_committed.rs` (its REPEATABLE READ personal-group control is now
  refused; its undo test runs 361's undo first) and
  `schema_contract.rs::migration_165_derived_arms_survive_at_head`. Undo:
  `docs/runbooks/361-undo.sql` (run it before `256-undo.sql` and before `123-undo.sql`).
  **Deploy order:** none; no binary depends on it. Before applying, measure that no
  application-role login has a non-default `default_transaction_isolation`
  (`pg_db_role_setting`): such a claim write by a bound principal is refused after 361, and a
  custodian's admin arm answers false on its read-write transactions; and measure whether the
  admin-scope switch is armed (armed, AK03 reads `epigraph_is_elevated()` instead). **Validated
  on a throwaway database when written.**
- **362**: `reprovision_write_scopes` (backlog c841b15f). Two maintenance verbs, no table change.
  `epigraph_reprovision_write_scopes(scopes text[], reason, operator jsonb)` adds the given scopes
  to every ACTIVE client whose `granted_scopes` holds `claims:write`. The scopes must be a
  non-empty, duplicate-free subset of {`edges:write`, `evidence:write`}; anything else, admin-only
  scopes included, is refused 22023. They are appended, existing order kept, to `allowed_scopes`,
  to `granted_scopes`, and to `refresh_tokens.scopes` of each LIVE token of that client whose
  stored scopes hold `claims:write`. The chains matter because the refresh grant issues stored ∩
  granted (`token.rs::refresh_scopes`, 140/172), so a client grant alone never reaches an agent
  connected before it. Suspended, revoked and pending clients, and chains that never consented to
  `claims:write`, are untouched. One `oauth.write_scopes_reprovisioned` `security_events` row per
  changed client records both arrays before and after, the widened families and token count, the
  reason, the operator facts and `session_user`. A client with nothing to add is skipped, so a
  re-run after a complete run changes nothing.
  `epigraph_reprovision_write_scopes_reverse(client, the four arrays, chains jsonb, reason,
  operator)` undoes one manifest line, compare-and-swap:
  * it refuses 22023 a line whose `after` is not `before` followed only by the two scopes, so a
    crafted manifest cannot grant or strip anything else;
  * it restores the client's exact arrays only while they still equal the recorded `after`;
    otherwise the client is HELD, chains included;
  * it restores each chain by family, so a successor a rotation minted since is restored too;
  * it writes one `oauth.write_scopes_reprovision_reversed` row per call.

  Both are SECURITY DEFINER, owned by `epigraph_maintenance`, on `pg_catalog, pg_temp`, EXECUTE
  for the maintenance role only, and each refuses a non-maintenance session 42501. Registered in
  `tenancy_backfill` (deferred definers, the grant register). Caller: `epigraph-operator
  reprovision-write-scopes` (dry run by default; `--apply --confirm-count N --manifest-out F`;
  `--reverse --manifest F`, exit 3 when held). Pinned by
  `epigraph-cli/tests/operator_reprovision_write_scopes.rs`: a pre-existing chain refreshes to
  both scopes; non-active, non-writer and non-consenting rows are untouched; the exact reverse and
  the held case; the refusals, the privilege shape and the undo. Undo: `docs/runbooks/362-undo.sql`
  (drops both; reverse applied manifests FIRST). **Deploy order:** migrate, deploy the operator
  binary, run the verb, and only then deploy the MCP scope remap (backlog c2dbcf27). Run the verb
  as a dry run, then `--apply`, then the dry run again, expecting 0 clients: a rotation in flight
  during the apply can mint a successor the run did not see. Then wait out the longest
  access-token lifetime (1 h; 15 min for agents), because an access token minted before the run
  keeps its old scopes until it expires, and run the dry run once more immediately before the
  remap, again expecting 0 clients: an authorization started before the apply, or a client
  approved or reinstated after it, can still produce a client or chain without the two scopes
  (`docs/deploy.md` lists the steps). **Measure** the dry run's client and
  token counts against a census before `--apply`. **Validated on a throwaway
  database when written.**
- **363**: `reporter_owned_outcome_rows` (backlog 1b2a760b, with 6b864266, 8a6d11e3 and
  cbfd49bf). A hierarchical outcome report from a reader WITHOUT authority over the workflow
  (not its submitter, the submitter's operator, an agent acting for either, a live writer of its
  owner group, or the audited admin path), and the per-step `behavioral_executions` rows it
  writes, are owned by the reporter's own default write group (`epigraph_writer_group()`,
  `visibility = 'group'`), so its `outcome_details` and run details are no longer published to
  every reader of a public plan; a reporter with no such group is refused (42501). Only reports
  from the submitter, its operator or an admin count toward promotion. (1)
  `workflow_outcome_reports` gains `owner_group_id`, `visibility` (062's shape and constraint
  names), `reporter_owned` and `counts_for_promotion`; the backfill gives every existing report
  its workflow's CURRENT pair (who read it under 221) and counts only the recorded submitter's
  reports. A BEFORE INSERT stamp (`workflow_outcome_reports_inherit_tenancy`) and a follow
  trigger on `workflows` (plan-tenanted reports follow a re-tenanted plan; reporter-owned ones
  stay); 221's EXISTS read/insert policies are replaced by tier-A predicates on the row's own
  columns (a reporter-owned row also needs a written group and a READABLE workflow); 221's three
  elevated refusals are kept; maintenance gets SELECT, UPDATE for the follow. (2)
  `behavioral_executions` gains `reporter_owned` and `counts_for_promotion` (existing runs
  count; an undeclared new run counts on a flat workflow claim and not on a `workflows` row).
  240's stamp and two follow functions are re-stated (md5 preconditions on 240's bodies) with
  the reporter-owned arm and `AND NOT be.reporter_owned`; `behavioral_executions_insert` gains
  the reporter-owned arm. The plan counters on `workflows.metadata` keep aggregating every
  report. Pinned by `epigraph-db/tests/reporter_owned_outcome_rows.rs` (app role: an outsider's
  report and run are its group's, unreadable to others, counted by the counters, replayed by
  key and not counted for promotion; authority reports keep the plan's tenancy; a plan change
  moves only plan-tenanted rows; refusals; the backfill from 362; the undo's refusal, flag,
  verbatim 240 bodies and re-apply) and `epigraph-mcp/tests/reporter_owned_outcome_reports.rs`.
  Undo: `docs/runbooks/363-undo.sql` (refuses while reporter-owned rows exist unless
  `epigraph.undo_363_widen = 'on'`, an operator decision: it widens them). The operator's
  re-tenancy batches (`reown-workflows`, `reown-reverse`, and `reown-seed workflows` through them)
  account for the report follow and check it (`tables::RunsFollow`), skip reporter-owned rows,
  and name those in the dry run (`REPORTER-OWNED`); pinned by
  `epigraph-cli/tests/operator_reown_workflows.rs`. **Deploy order:**
  migrate before or with the binary; an older binary keeps working (plan tenancy as before), its
  hierarchical runs simply stop counting toward promotion. Apply as a superuser or maintenance
  login when reports exist (BEX01). **Validated on a throwaway database when
  written.**
- **364**: `workflow_retired_at` (backlog 99f6dd92). Workflow lifecycle moves out of the belief
  column. (1) `workflows.retired_at timestamptz` (nullable, no default: catalog-only); NULL is live.
  `deprecate_workflow` (MCP and HTTP) sets it through `WorkflowRepository::retire_if_live` and no
  longer writes `workflows.truth_value`. (2) Backfill: every row at `truth_value <= 0.05 + 1e-6`
  (the old sentinel) gets `retired_at = now()` (the migration time; the deprecation time was never
  recorded), with its `truth_value` left as it is; and the in-force `executes` edge from each
  lineage HEAD (highest `generation`) into a current level-2 claim at the sentinel with no
  `workflow_deprecation_retired` marker (a `delete_step`, which recorded no workflow) and last
  changed at or after the head was created (`c.updated_at >= w.created_at`: a claim already at the
  sentinel when the head was ingested is executed on purpose) is retired
  (`valid_to = now()`); older generations' edges are left, so their frozen-plan digests do not
  move. (3) 237's `epigraph_admin_deprecate_workflow_row` re-bodied, same signature, owner, grants
  and search path (`pg_catalog, pg_temp`): it sets `retired_at` where NULL and nothing else; the
  audit's row facts are `retired_at_before` / `retired_at_after`. (4) 259's
  `epigraph_plan_step_skeleton` re-bodied, same signature: an out-of-force `executes` edge keeps its
  slot and ordinal with `level = NULL`, so the outcome reports' `step_index` mapping drops a deleted
  step without cutting the positions after it, as the plan-order readers now do; it is left out
  instead when a live edge of the plan holds the same ordinal (an append after deleting the last
  step reuses it) or an earlier retired edge, by `(created_at, id)`, does (that append deleted in
  turn), so at most one row stands per ordinal; a second would read as a repeat and cut the plan
  there. (5)
  `epigraph_retire_plan_members(workflow, edges uuid[])`, a new SECURITY DEFINER (owner
  `epigraph_maintenance`, `pg_catalog, pg_temp`, EXECUTE for `epigraph_app` only, registered in
  `tenancy_backfill`): `delete_step` retires the head's membership edges through it, all or nothing,
  and no longer writes the step claim. Edges are writer-owned since 120, so a legacy plan's
  `executes` edge belongs to the shared system agent's (or the world) group; the definer admits a
  session that writes the `workflows` row's owner group, or each edge's owner or co-owner group
  (117's rule), refuses anyone else (WFO05, 42501) before it looks at the ids (so a refusal
  discloses nothing about them), then refuses an id that is not an in-force `executes` edge of that
  workflow (WFO06, 22023); it refuses an elevated session (WFO01) and writes only `valid_to`. Pinned by `epigraph-db/tests/workflow_retired_at_364.rs` (both backfill populations,
  the f32 round trip, an older generation and a marked step left alone, a section-3 re-run that
  changes nothing; the definer as the application role: the plan-owner writer retires a legacy
  edge, a non-writer and another plan's edge are refused with nothing written; the undo twice
  against the catalog below 364),
  `workflows_update_owner_scope.rs::the_admin_deprecation_rechecks_the_live_grant_and_audits` (the
  definer keeps the belief), `repos::workflow` unit tests (a live row at truth 0.05 is not
  deprecated) and `epigraph-mcp/tests/delete_step_membership.rs`. Undo: `docs/runbooks/364-undo.sql`
  (roll the binary back FIRST; it writes 0.05 back on every retired row, restores both re-bodied
  definers, drops the new one and the column; `executes` edges a 364 `delete_step` retired stay retired, and the
  pre-364 readers do not filter on them). **Deploy order:** migrate, then deploy the binary, then
  re-run section 3 (a deprecation the old binary made in between wrote 0.05 and no `retired_at`).
  The other direction has no re-run: an ADMIN deprecation the old binary makes in the window runs
  364's re-bodied definer, which sets only `retired_at`, so the old binary lists that row as live
  until the swap; keep the window short. `delete_step` now also links the deleted step's
  neighbours with a signed `step_follows` edge (the chain does not split where it was), and an
  `add_step` that puts a deleted step back first removes the `step_follows` edges of its old slot.
  **Measure** before applying: the count of `workflows` rows at the sentinel, and of head
  `executes` edges into current level-2 claims at the sentinel without the marker (the second is
  the population whose old "soft delete" becomes a removal from the plan). Optional afterwards:
  the belief reset the undo runbook names. **Validated on a throwaway database
  when written.**
- **365**: `paragraph_claim_licence_guard` (backlog 8f7182ed). A level-2 paragraph claim keeps
  the paragraph verbatim (the Tier-1 model is unchanged) and stays team-scoped: the database
  refuses every write that would make it public while the paper whose ingest CREATED it (a
  `paper -ingested_claim-> claim` record with `created_claim = true`, in force or retracted, so
  retracting the record does not unblock the claim) has no readable row
  whose licence `epigraph_passage_retention_permitted` (349) admits; an unset licence does not.
  Two SECURITY INVOKER trigger functions on `pg_catalog, pg_temp`, no table change:
  `epigraph_paragraph_claim_licence_guard()` on `claims` (BEFORE INSERT of a public level-2
  claim; BEFORE UPDATE OF visibility that makes a claim public while its new or old level is 2,
  so the publicize act is judged and a write to an already-public claim is not) and
  `epigraph_ingest_record_licence_guard()` on `edges` (BEFORE INSERT of an in-force creating
  record onto a claim already public and level 2: the walk writes the record after the claim,
  so a public-visibility ingest of such a paper is refused whole). Both raise `LIC05: ` as 42501,
  registered in `epigraph_db::refusal_codes` as `Answer::Guard(Authority)`: HTTP 403 with the
  message, MCP the message (`INVALID_REQUEST` on the visibility tools). INVOKER: fails closed on a
  paper row the session cannot read, but open on a creating record it cannot read; every statement
  that makes a claim public today reads every row (the publicize definer 242 gives to
  `epigraph_maintenance`, under the definer bypass; the restore tools on the maintenance DSN). Level 0/1/3 claims, claims no paper created and claims a paper's
  ingest only converged on are not judged. `LIC08` (migration time) refuses to apply unless the
  three triggers are enabled and `epigraph_app` may EXECUTE 349's predicate. Pinned by
  `epigraph-mcp/tests/paragraph_claim_licence_guard.rs` (publicize refused for unset, NC and
  reserved licences, all or nothing; CC-BY publicizes; a public ingest of an unlicensed paper is
  refused and writes nothing; the other levels, a non-paper level-2 claim and a converged
  paragraph publicize; a team admin outside the home group is refused too; retracting the record
  through `delete_edge` or `patch_edge` does not unblock it) and
  `epigraph-api/tests/paragraph_claim_licence_http.rs` (403 with LIC05; the guest read stays
  404). Paragraph claims made public before 365 stay public (the migration header holds the
  read-only count). **Operator note:** a `visibility: public` ingest of a paper with no
  permitting licence now fails (LIC05) where it used to succeed: a synchronous walk (the CLI,
  `ingest_document_spine`) returns the refusal, while the detached `ingest_document` /
  `ingest_document_inline` tools still answer `queued` and their background walk writes nothing
  (logged). Ingest to a team, or set the licence first (`epigraph_set_paper_licence`, 255). The
  licence is read per paper ROW (one per scope since 246): a group's private copy of a paper that is
  CC-BY on its public row needs the licence recorded on that row too. Operator restore tools (the
  restrict and reown reverts, the privatization undo) fire the trigger too: a batch that puts a
  closed-licence paragraph claim back to public is refused LIC05 whole. Undo:
  `docs/runbooks/365-undo.sql`. No deploy order.
- **366**: `paper_ingest_records` (backlog b7354adc). A document ingest RECORDS its entry when it
  runs: `public.paper_ingest_records`, one row per (paper, ingesting principal), the first
  recorded ingest only, with the human the agent was bound to (199's `epigraph_operator_bound_at`
  at the ingest), the prompt snapshot it ran and that snapshot's start (199's
  `epigraph_agent_prompt_snapshot_at`, open), the ingest workflow the caller named (a `workflows`
  row, or NULL), the tool and the instant. Before it every paper ingest in `GET /api/v1/papers`
  was derived from the binding and snapshot history at the first write, which cannot name a
  workflow and can name the wrong snapshot when a prompt state recurs. FORCEd, with
  definer-only policies, and no application privilege (077's default grant revoked); reached
  through two SECURITY DEFINER functions owned by `epigraph_maintenance` on `pg_catalog,
  pg_temp`, EXECUTE for the application and maintenance roles:
  `epigraph_record_paper_ingest(paper, agent, workflow, tool)` (the walk, inside its transaction;
  computes the human and snapshot itself; refuses 42501 an agent other than the session principal
  unless the session bypasses, and a paper or workflow the session may not read) and
  `epigraph_paper_ingest_records(paper, agents[], open)` (the listing; nothing to a session that
  may not read the paper; the workflow id only to a session that may also read that workflow,
  183's `workflows_read` arms, else NULL; the snapshot behind 161's gate, copied as 199 copies
  it, unless `open`). No tenancy columns: a record is read only through a reader that answers only readers
  of its paper, and since 246 the paper row carries its ingest's tenancy; no `claim_id` and no
  claims FK, so 069's protected set does not contain it. The listing also filters the workflow
  through `WorkflowRepository::readable_ids`, and uses a record only when it is not younger than the
  principal's oldest readable write (a re-ingest's record of a paper first ingested before 366
  stays derived). Registered in `tenancy_backfill` (deferred definers, the grant register) and
  `elevation_arms_census` (excluded). Pinned by `epigraph-db/tests/paper_ingest_records.rs` and
  `epigraph-api/tests/claim_authored_by_route.rs`. Undo: `docs/runbooks/366-undo.sql` (drops the
  table and both functions; every record is lost and entries fall back to derived; roll the
  binary back FIRST). **Deploy order:** 366, then the binary (the binary's ingest and listing
  call both functions; without 366 they error 42883). **Validated on a
  throwaway database when written.**
- **367**: `foreign_belief_cache_open_world_mass` (backlog 9ad84331). `claims.open_world_mass` gets a
  writer. The column (001) is read by the sheaf diagnostics and, through
  `edge_factor::restrict_edge_source`, by edge restriction, the factor backfill and the
  cache-owner audit, but no cache writer set it, so every claim read 0. The value is `epigraph_ds::measures::open_world_mass`
  of the fold: the mass on EVERY complement focal element, conflict divided out as Bel/Pl divide
  it. It is not `mass_on_missing`, which is `m(Ω, ~)` alone and leaves out `(∅, ~)` and the
  complement of a proper subset such as `~{FALSE}`. The owner's write
  (`MassFunctionRepository::update_claim_belief`) sets it in the same UPDATE, and
  `clear_claim_belief` resets it to 0. The migration ADDS an eight-argument
  `epigraph_foreign_belief_cache(uuid, double precision x5, uuid, double precision)` for a
  non-owner's write of a public claim. It refuses (22023, FA09) a value that is NULL, NaN or outside
  [0, 1], then delegates to the seven-argument definer (267's body, unchanged). When (and only when)
  that one wrote the cache, it sets the column and records a `claims.foreign_aggregate_write` row,
  action `belief_cache_open_world`, if the value changed. SECURITY DEFINER, owned by
  `epigraph_maintenance`, on `pg_catalog, pg_temp`. EXECUTE is revoked from PUBLIC and granted to
  `epigraph_app` and `epigraph_maintenance`. The seven-argument definer stays callable, so an older
  binary keeps writing (without the column) until it is replaced, leaving the previous fold's
  value beside the new belief. **Edge restriction does not consume it yet:**
  `edge_factor::EDGE_RESTRICTION_READS_OPEN_WORLD` is `false`, so a stored value is read as 0
  (closed-world), exactly the edge factor every source built before. Taking it as stored would make
  edges from a source with complement mass more assertive, not more ignorant: CDST Pl leaves
  complement mass out, so it already reads as FALSE, and an edge BBA's `m(Ω, ~)` is normalised away
  as conflict against the target. How an edge BBA should carry open-world mass is left open
  (pinned by `epigraph-engine/tests/edge_restriction_open_world_gate.rs`). A non-owner's clear
  (`epigraph_foreign_belief_clear`) leaves the column; every reader takes it only beside a non-NULL
  cached value (belief and plausibility, or `pignistic_prob` for the sheaf reads), which a clear
  sets NULL. The belief-cache wave restore (`epigraph-cli` `belief_cache.rs`) records and restores
  seven columns, not this one, so rolling a recompute wave back restores belief and leaves the
  open-world mass the wave wrote. While edge restriction reads the column closed-world that leftover
  changes no served belief (only the sheaf diagnostics read it); restore coverage of the column is a
  precondition for ever turning the edge reader on. Pinned by
  `epigraph-db/tests/open_world_mass_writer.rs` (owner and non-owner writes, the
  audit, the declined write, the FA09 refusals, the seven-argument call, the catalog shape, the
  undo), `epigraph-engine/tests/open_world_mass_cache.rs` (the combine recompute) and
  `epigraph-engine/tests/atom_fold.rs` (the AEF write). Undo: `docs/runbooks/367-undo.sql` (drops
  the eight-argument definer; roll the binaries back FIRST). **Deploy order:** migrate, then deploy
  every cache-writing binary (API, MCP server and the agent images that hold it, the CLI
  recompute bins), then run a belief recompute to fill the column. Served beliefs do not move
  through edges (the edge reader is closed-world); the sheaf diagnostics' open-world components do.
  **Measure** before the recompute how many claims' BBAs carry complement mass (`masses` keys
  starting `~`) and, after it, how many claims' `open_world_mass` became non-zero. **Validated
  on a throwaway database when written.**
- **368**: `workflow_edges_follow_tenancy` (backlog 67befd57). Re-tenanting a `workflows` row
  re-meets that row's own edges (`executes`, `variant_of`, `AUTHORED`, any edge with the row as a
  `workflow` endpoint). Before it only the claim-side propagation and the write-time stamp met a
  workflow endpoint (219's "NOT changed"), so a maintenance re-tenant outside the privatization
  batch and `reown-workflows` left a plan moved from group A to B with edges A's members still
  read, and a plan narrowed from public with public edges naming it. New
  `epigraph_workflow_edges_follow()` (SECURITY DEFINER, owner `epigraph_maintenance`, `pg_catalog,
  pg_temp`, EXECUTE revoked from PUBLIC; registered at 368 in `tenancy_backfill.rs`'s deferred
  definers), the body of `workflows_edges_inherit_tenancy` (AFTER UPDATE OF owner_group_id,
  visibility ON workflows, FOR EACH ROW, WHEN the pair is distinct: 240's shape). It applies
  354's arm (d) edge statement byte for byte but for the edge set: every endpoint read from its
  own row, 072's meet, 284's `epigraph_edge_declared_meet` for a declared edge, written only when
  the meet is `group` and the triple differs, so it narrows or moves and never makes an edge
  public (the privatization restore and the `reown-workflows` reversal widen their own edges).
  Within the group rule it can hand an edge to a wider reader set, as arm (d) does: an edge from a
  workflow in A to a claim in B, met `(A, co B)`, becomes `(B, no co-owner)` when the workflow
  is widened to public (B's members read both endpoints by then). It refuses
  42501 without `epigraph_definer_bypass()`. One opt-out: a privileged SESSION
  (`epigraph_bypass()`) that sets `epigraph.workflow_edges_remeet_xact` to its own transaction id
  (`pg_current_xact_id()`, 197's `atlas_layout_bumped_xact` shape) around its `workflows` UPDATE,
  so a session-, role- or connection-level setting never opts a later transaction out;
  `reown-workflows` does, forward and reverse, because it writes and counts those edges itself
  (without it the trigger's writes break the tool's compare-and-swap and census on every
  narrowing batch). The privatization batch needs none: its
  own re-meet runs after and finds the same answer. The trigger is in the `%_inherit_tenancy`
  family, so the enabled checks cover it, and `AppState::assert_tenancy_triggers_armed` requires
  it once its function exists (`TENANCY_TRIGGERS_368`). No shared body is re-stated, no table,
  policy or row. Pinned by `epigraph-db/tests/workflow_retenant_edges.rs` (as the application role:
  a move A to B hides the edges from A's member and shows them to B's; a narrowing hides them from
  a stranger and an unstamped session; a declared edge goes to its declaration intersected with
  the meet; a widening never makes an edge public, and moves one between two groups to the other
  endpoint's group; the opt-out for its own transaction only, and never for an application session
  calling a maintenance-owned definer; `368-measure.sql`; the undo),
  `epigraph-api/tests/tenancy_trigger_boot_refusal.rs` (dropped and disabled refused, undone
  boots), the trigger counts in `tenancy_triggers.rs` and `locked_decisions.rs` (24 to 25, after 363's two) and
  `epigraph-cli/tests/operator_reown_workflows.rs` (unchanged; it fails without the opt-out) and
  `epigraph-mcp/tests/workflow_references.rs` (a reference edge to a workflow made private is
  narrowed with it; an edge left public by a re-tenant before 368 is still named to members only).
  Undo: `docs/runbooks/368-undo.sql` (drops the trigger and the function; re-met edges stay
  re-met). **Deploy order:** the operator binary with this change before or with the migration
  (an older `reown-workflows --apply` on a 368 database is refused by its own census, nothing
  committed). **No one-time re-meet:** an edge left stale by an earlier re-tenant stays until its
  workflow or claim is re-tenanted again or an operator re-meets it. **Measure** before deciding,
  on a maintenance session, with `docs/runbooks/368-measure.sql` (the edges incident to a group
  workflow that a session which cannot read the workflow can read, including one left in the OLD
  group by a move between groups; 0 expected; a non-zero count is an operator decision). **Validated
  on a throwaway database when written.**
- **369**: `edges_dedup_identity_guard` (backlog 69c78f9a, the database half; the staged promote's
  refusal landed first). The dedup identity key, `edges.properties.dedup`, marks the `same_as` edge
  a dedup act writes (`mark_duplicate`), which the un-mark, the index view and the revert-record
  lookup key on. The application surfaces refused a body carrying it, the database did not. One
  SECURITY INVOKER `BEFORE INSERT OR UPDATE` row trigger on `edges`,
  `edges_dedup_identity_guard` (`epigraph_edges_dedup_identity_guard()`, `pg_catalog, pg_temp`,
  EXECUTE revoked from PUBLIC), on 198's model and sharing no function with it: an INSERT carrying
  the key (any value, JSON null included, any relationship), or an UPDATE that adds the key or
  changes its value, or an UPDATE that keeps the key but moves a keyed `same_as` row (any of
  `source_id`, `source_type`, `target_id`, `target_type`, `relationship` changed, on OLD or NEW
  `same_as`) or revives a retracted one (`valid_to` to NULL, or from the past into the future), is
  refused `DIE01` (42501) unless the transaction-local setting
  `epigraph.dedup_identity_edge` (`epigraph_db::DEDUP_IDENTITY_SETTING`) is `on`. Only the act's
  identity-edge writer (`mark_duplicate_act`, signed or not) and the legacy-mark backfill
  (`ClaimRepository::backfill_legacy_dedup_identity_edges_conn`) declare it, each around its own
  INSERT inside a savepoint that clears it. An UPDATE that keeps the key on a row it neither moves
  nor revives (the claims tenancy propagation and the re-point re-meets, the un-mark's retraction,
  a merge of other properties) or drops it passes. The move/revive arm is scoped to `same_as`
  because every dedup-record reader asks for `same_as` and the repair, supersede and consolidate
  re-points exclude only keyed `same_as` rows: refusing the re-point of a pre-guard forged keyed
  row of another relationship would make every repair touching it fail. No privileged arm; a database login can still set the setting itself, so the
  guarantee is against every writer that does not declare itself the act, not a deliberate forger
  holding a login. `DIE01` is listed REDACTED in `refusal_code_coverage.rs` (the application layer
  answers the key first). Existing rows are untouched. Pinned by
  `epigraph-db/tests/dedup_identity_edges_guard.rs` (undeclared INSERT refused on the app role and
  the harness, `EdgeRepository::create` too; an UPDATE adding or changing the key refused, keeping
  or dropping it admitted; a re-point, relationship change or revival of a keyed `same_as` row
  refused, declared admitted; a keyed non-`same_as` row the repair re-points does not block a
  mark; the act unsigned and signed, the un-mark and a re-mark, the legacy
  backfill and a tenancy re-meet still write; the declaration ends with the act's INSERT; the
  undo). Undo: `docs/runbooks/369-undo.sql`. **Deploy window:** migrate, then roll the binaries of
  this change. Between the two, every identity-edge write of an OLDER binary is refused `DIE01`
  (42501, nothing written): the dedup act over HTTP (`POST /api/v1/claims/:id/dedup`) and MCP
  (`mark_duplicate`, the label-dedup and sweep applies) and the CLI's
  `backfill_dedup_identity_edges` and `sweep_semantic_duplicates`. Pause those writers (`scripts/fuzzy_dedup_claims.py --execute`
  included) for the window, and run the backfill only from a build of this change. A binary of
  this change runs on a database below 369 unchanged (its declaration is an unread setting).
  **Measure** (rows a writer forged before the
  guard, left in place): `SELECT e.id, e.relationship FROM edges e LEFT JOIN claims c ON c.id =
  e.source_id WHERE e.properties ? 'dedup' AND (e.relationship <> 'same_as' OR e.source_type <>
  'claim' OR e.target_type <> 'claim' OR c.id IS NULL OR c.supersedes IS DISTINCT FROM
  e.target_id);` (an un-marked or re-marked pair's retracted record also shows; check `valid_to`);
  retract (`valid_to = now()`) or drop the key from each forged row. **Validated
  on a throwaway database when written.**
- **370**: `agent_scope_write_doors` (backlogs 30ef13a8, f363aea6; splits 2/5 and 3/5 of the
  f8cde19f scope model). Enforces 356's declared agent scopes at the write doors once
  `agent_scope_arming.armed` is true; installed state (disarmed) changes nothing. The check
  `epigraph_require_agent_scope(agent, group, class)` (SECURITY DEFINER, maintenance-owned,
  `pg_catalog, pg_temp`, EXECUTE for its owner only) returns when disarmed, for no agent, for a
  privileged session (`epigraph_bypass()`) and for a human or role node (a registered human
  operator, or a `platform_roles.role_node_id`; never `agents.agent_type`, which defaults to
  'human'); otherwise it admits only a live `agent_scopes` row (agent, group,
  class) at `clock_timestamp()` under READ COMMITTED, and refuses `AGS01` (42501) naming the
  agent, the class and the group. 356's grant guard `epigraph_agent_scopes_guard` is restated on
  the same human key (an agent typed 'human' / 'role' that is neither is now grantable). Doors:
  `claim_write` in `epigraph_require_writer_scope` (361's body plus one first statement; reached
  only while the operator binding is armed) and, so the scope switch alone enforces it, as the
  row doors `claims_agent_scope_claim_door` (AFTER INSERT) and `claims_agent_scope_reopen_door`
  (AFTER UPDATE OF is_current, on a re-open);
  `evidence_write`, `edge_write` and `label_write` as AFTER ROW triggers
  (`evidence_agent_scope_door` and `edges_agent_scope_door` INSERT/UPDATE/DELETE,
  `claims_agent_scope_label_door` UPDATE OF labels when changed) on the INVOKER body
  `epigraph_agent_scope_row_door(class)`, which checks only statements run as the application
  role and asks the principal-bound wrapper `epigraph_require_session_agent_scope(group, class)`
  (EXECUTE for `epigraph_app`) about `epigraph_principal_id()`; the group is the row's
  `owner_group_id`, or the writer's own group for a `('public', world)` row; `share_publicize` in
  `epigraph_publicize_claims` (each owner group widened) and `epigraph_share_claims_with_team` (the
  home group), 354's bodies plus one statement each. 123's membership door
  (`epigraph_require_operator_scope`) is unchanged: it takes no class. Each restated body minus its
  statement is its predecessor's md5 (precondition 55000 otherwise). `AGS01` is registered in
  `refusal_codes.rs` and answered 403 (REST) and as a coded caller error (MCP). Pinned by
  `epigraph-db/tests/agent_scope_write_doors.rs`. Undo: `docs/runbooks/370-undo.sql` (run BEFORE
  361's, 356's and 354's). **Arming** (operator, not done here): superuser `UPDATE
  agent_scope_arming SET armed = true, ...` after every writing agent holds its rows; evidence
  writes also write an edge (edge_write); count first the writing agents that are not registered
  humans but are typed 'human' / 'role' or hold a human `oauth_clients` row (newly charged).
  **Deploy order:** either; the binary's 403 mapping is needed only before arming. **Validated
  on a throwaway database when written.**
- **371**: `agent_identity_links` (backlog 44146638, split 1/3 of a53ac5ca; ruling: option
  (c), an audited, reversible, admin-only side link, no edge rewrite). Adds
  `agent_identity_links` (ingest author record, registered human, `approved_by`, non-blank
  `reason`, `created_at`, and the revoke: `revoked_at`, `revoked_by`, `revoke_reason`), at most
  one LIVE link per ingest record (partial unique index on `ingest_agent_id WHERE revoked_at IS
  NULL`), append-only under an `AIL09` guard (no DELETE or TRUNCATE; an UPDATE only stamps the
  revoke, which is final), FORCE row security admitting maintenance and its definers only, and no
  application privilege (not even SELECT). Two verbs, `epigraph_link_agent_identity(ingest, human,
  reason)` and `epigraph_unlink_agent_identity(link, reason)`, and a reader,
  `epigraph_agent_identity_links_of(agents uuid[])` (live links only, each only where its human is
  NAMED to the session by 309's rule, at most 200 ids): SECURITY DEFINER, `pg_catalog, pg_temp`,
  owner `epigraph_maintenance`, EXECUTE revoked from PUBLIC and granted to `epigraph_app`; their
  shared admin gate `epigraph_agent_identity_link_admin()` is granted to nobody. The caller must
  be a live instance admin (`epigraph_is_instance_admin(principal)`, and elevated while the
  admin-scope switch is armed). Refusals (code first in the message, standard SQLSTATE): `AIL01`
  42501 not an admin; `AIL02` 22023 a missing argument, blank reason, the same agent twice or an
  unknown ingest id; `AIL03` 22023 the ingest side is not a person author record from document
  ingest (a role node, a system identity, an organization node (`org:` display name or
  `organization` label), a `derived` key (the unkeyed LLM identity, an OAuth placeholder), an
  OAuth principal, a host-registered identity, an LLM agent (`llm_model` or the legacy
  `mcp-llm-agent` source), an agent bound to a human, or no in-force, ingest-written,
  name-attached `authored -> paper` edge; the key arms, a name- or ORCID-derived key of the
  STORED name or ORCID and never the legacy system constant, are decided by
  `AgentIdentityLinkRepository::link_conn` with the same code, since PostgreSQL cannot compute
  BLAKE3); `AIL04` 22023 the human side is not a registered human; `AIL05` 22023 the
  ingest side is itself a human principal (two humans); `AIL06` 55000 the record is already
  live-linked; `AIL07` 22023 no such link; `AIL08` 55000 already unlinked. Each act writes one
  `platform.custodial_act` row (act `agent.identity_link` / `agent.identity_unlink`, naming the
  caller's custodian assignment). The link grants NO write authority and neither verb writes an
  edge, claim or signature: only the agent card and `find_agent` read it. Pinned by
  `epigraph-db/tests/agent_identity_links.rs`. Undo: `docs/runbooks/371-undo.sql` (roll the
  binary back first). **Deploy order:** migrate before the binary (its card reads the reader).
  **Validated on a throwaway database when written.**
- **372**: `mass_functions_dedup_moved_slot` (backlog f592b351). Re-creates 267's
  `mass_functions_slot_shape` under the same name with a fourth slot kind, `dedup_moved`
  (`slot_id` = a duplicate claim's id); 267's other two clauses (kind and id together; never a
  perspective and a slot) are unchanged; the `slot_kind` column comment names the new kind. Adds
  the partial unique index `mass_functions_one_live_unslotted_per_source` on `(claim_id,
  frame_id, source_agent_id) WHERE retracted_at IS NULL AND source_agent_id IS NOT NULL AND
  perspective_id IS NULL AND (slot_kind IS NULL OR slot_kind = 'dedup_moved')`: one LIVE unslotted
  view of a source per claim and frame, since every reader folds a `dedup_moved` row as unslotted
  (a second duplicate, an un-retract of the holder or a write after a purge would otherwise fold
  the source twice). A write that would break it is refused as a state conflict (HTTP 409,
  `epigraph_db::repos::mass_function::ONE_LIVE_UNSLOTTED_INDEX`). No function, trigger, grant,
  policy or table change.
  Used by the dedup repair (`ClaimRepository::repair_marked_duplicate_conn`): a duplicate's LIVE
  row with no perspective and no slot whose key the canonical holds only with a RETRACTED row
  moves onto the canonical re-keyed on `('dedup_moved', <duplicate>)` (`DedupRepair::rekeyed_bbas`;
  the revert record's `MovedBba::rekeyed_from` names the original key, which the un-mark
  restores); a live row that already carries a perspective or a slot, or an unslotted
  `edge_factor` row, stays on the duplicate and is reported
  (`DedupRepair::live_rows_left_on_duplicate`). Readers treat a `dedup_moved` row as the
  unslotted row it was (`BbaSlot::from_columns` answers `None`; the Beta track and its replay
  still read an `auto_wire` row there as a creation row). A `dedup_moved` row is never moved again
  by a later repair, and a row whose unslotted view the canonical already holds live (on its own
  key or on a `dedup_moved` slot) stays on the duplicate. Pinned by
  `epigraph-db/tests/mass_functions_dedup_moved_slot.rs` (the check, the index, the undo and its
  refusal), `bba_retract.rs::a_second_duplicate_at_a_retracted_key_the_first_dedup_moved_past_stays_put`,
  `bba_retract.rs::an_unretract_of_the_holder_a_dedup_moved_past_is_refused`,
  `bba_retract.rs::a_row_on_a_dedup_slot_is_not_moved_again_by_a_later_dedup`,
  `bba_retract.rs::a_dedup_moves_a_live_row_whose_key_a_retracted_canonical_row_holds_onto_a_dedup_slot`,
  `bba_retract.rs::a_dedup_leaves_a_live_perspective_row_at_a_retracted_canonical_key_and_reports_it`
  and `epigraph-engine/tests/retracted_bba_cascade.rs::a_dedup_re_keys_a_live_row_past_a_retracted_holder_and_the_unmark_restores_its_key`.
  Undo: `docs/runbooks/372-undo.sql`, run before `267-undo.sql` (refuses 55000 while a
  `dedup_moved` row exists: un-mark those dedups and roll the binaries back first). **Deploy order:** migrate before deploying a
  binary with the re-key (an older schema refuses the re-key with 23514 and the dedup repair
  rolls back). **Locks:** one transaction, so the constraint swap's ACCESS EXCLUSIVE lock on
  `mass_functions` is held through the check's full scan and the index build; every read and
  write of the table waits. **Measure** before applying: `SELECT count(*),
  pg_size_pretty(pg_total_relation_size('mass_functions')) FROM mass_functions`, and apply in a
  quiet window. **Validated on a throwaway database when written.**
- **375**: `claims_embedding_outbox` (backlog ccb47d69, split 1/3 of 9a4af27e). A claim's vector
  is written after its insert commits, best-effort, so a lost embed left `is_current AND embedding
  IS NULL` with nothing durable recording the debt. Adds `epigraph_enqueue_claim_embedding()`
  (plpgsql trigger function, SECURITY DEFINER, owner `epigraph_maintenance`, `SET search_path =
  pg_catalog, pg_temp`, every name qualified, EXECUTE revoked from PUBLIC; registered at 375 in
  `tenancy_backfill.rs`) and `claims_enqueue_embedding`, a CONSTRAINT trigger AFTER INSERT ON
  `claims`, DEFERRABLE INITIALLY DEFERRED, FOR EACH ROW, WHEN `embedding IS NULL` and the row is
  in `EMBEDDABLE_POPULATION` less its `claim_encryption` clause (a WHEN holds no subquery). At
  COMMIT the body re-reads the row by id under the WHOLE const, the seal clause included (a
  `fully_private` `POST /api/v1/claims` seals its claim inside the insert transaction), and
  inserts one `embedding_generation` job (payload `{"EmbeddingGeneration": {"claim_id": ..}}`, pending,
  retry 0 of 3). Deferred, not a plain AFTER INSERT trigger, because `POST /api/v1/claims` and
  `/submit/packet` write `labels` and `properties` by UPDATE after the INSERT: a plain trigger
  would enqueue a never-succeeding job for every telemetry and `properties.event` claim on those
  paths. `jobs_app` (119) is unchanged: an application session's own `INSERT INTO jobs` is still
  refused 42501; the job type is fixed and the payload is the inserted row's id. Pinned by
  `epigraph-db/tests/claims_embedding_outbox.rs` (one job per committed app-role claim; none for a
  vector at insert, a rollback, telemetry, `properties.event`, `is_current = false`, or any of
  those written by UPDATE before COMMIT; the 42501; the catalog shape; and
  `the_trigger_when_is_the_embeddable_population_less_the_seal`, which reads the const from
  `src/repos/claim.rs` and fails when the WHEN or the body drift from it: KEEP THEM IN STEP),
  `epigraph-mcp/tests/claims_embedding_outbox_mcp.rs` (`submit_claim`),
  `epigraph-api/tests/claims_embedding_outbox_http.rs` (`POST /api/v1/claims`, its telemetry,
  event and `fully_private` claims, and a claim sealed after COMMIT whose job is refused by the production handler without a vector) and
  `epigraph-jobs`'s `embedding_generation_payload_shape_is_pinned`. Undo:
  `docs/runbooks/375-undo.sql` (drops the trigger and the function; enqueued jobs stay).
  **Deploy order:** none against the binaries, but the drain must run with a provider that owns
  `claims.embedding` (OpenAI) BEFORE applying: otherwise the embedding handler is not registered,
  every new claim adds a pending job of an unregistered type and every drain exits 4. **Measure**
  first: new claims per day (one `jobs` row each, never pruned), the drain timer's interval and
  per-run throughput against that rate, and the share of new claims that bulk ingest writes (their
  jobs mostly complete as `already_embedded` skips after the ingest's own embedding loop). A job
  whose claim leaves the population before the drain runs (superseded, sealed, labelled telemetry
  or deleted later, with no vector) fails transiently, and each failing attempt makes that drain
  run exit 1, up to 3 runs. The queue takes jobs oldest-first across types, so after a bulk ingest
  privatization jobs wait behind its embedding jobs.
  **Validated on a throwaway database when written.**
- **376**: `paper_metadata_correction` (backlogs 8173292a and 3be6b9f1). Audited operator
  corrections of a `papers` row. Two definer-only tables, no privilege for PUBLIC or `epigraph_app`:
  `paper_correction_audit` (one row per correction: `act`, the paper, `old_doi`/`new_doi`, the
  reason, the stamped principal if any, `session_user` as `actor`, `at`; SELECT and INSERT for
  `epigraph_maintenance`) and `paper_key_unresolved` (the unresolved flag, one row per paper,
  naming its audit row; cascades with the paper). Two SECURITY DEFINER verbs on `pg_catalog,
  pg_temp`, owned by `epigraph_maintenance`, EXECUTE for it only:
  `epigraph_correct_paper_doi(paper, new_doi, reason)` refuses a NULL paper (PKC01), a blank
  reason (PKC02), a blank, padded, placeholder (`unknown`, `n/a`, ...) or resolver-prefixed key
  (PKC03), an unknown paper (PKC04), the
  key it already has (PKC05), a licensed paper (PKC06: clear the licence with
  `epigraph_set_paper_licence` first, 255's rule that a licensed row never moves key), and a key
  another row of the SAME scope holds, matched folded and with a stored resolver prefix removed
  (PKC07; since 246 a key is unique per scope, so a group copy may take a public row's key);
  otherwise it sets the key, clears the flag and writes one `doi.correct` row.
  `epigraph_mark_paper_key_unresolved(paper, reason)` refuses PKC01/02/04 and an already-marked
  paper (PKC09) and otherwise writes one `key.mark_unresolved` row and the flag; the key is kept
  (`papers.doi` is NOT NULL). `epigraph_correct_paper_metadata(paper, title, journal, reason)`
  (backlog 3be6b9f1; NULL leaves a field as it is) refuses a NULL paper (PMC01), a blank reason
  (PMC02), a blank or padded value (PMC03), an unknown paper (PMC04) and a call that changes
  nothing (PMC05), and otherwise writes one `metadata.correct` row with both fields before and
  after. It records into `paper_correction_audit`, not `epigraph_record_custodial_act`, which
  admits only a live custodian assignment's allowlisted acts. Registered in `tenancy_backfill`
  (deferred definers, the grant register). Pinned by
  `epigraph-db/tests/paper_key_correction.rs` (each refusal with nothing written, the audit rows,
  the per-scope holder rule, the flag, the app role denied 42501, the catalog shape),
  `paper_metadata_correction.rs` (the same for the metadata definer) and
  `paper_correction_undo.rs`. A corrected public row keeps the id derived from its OLD key
  (`public_paper_id`), so a later public ingest under the old key creates a new row; only
  `papers.doi` changes (claim `doi:` labels and evidence keep the old key). Undo:
  `docs/runbooks/376-undo.sql` (refuses
  while an audit row exists; export and delete them first). **Deploy order:** none; no binary
  depends on it. **Validated on a throwaway database when written.**
- **377**: `papers_source_digest` (backlog c9c19007, split 1/3 of 7c909c49). `papers.source_digest
  text NULL` with the CHECK `papers_source_digest_blake3_hex` (64 lowercase hex, as
  `blake3::Hash::to_hex` writes it): the unkeyed BLAKE3 of the exact UTF-8 `source_text` of the
  FIRST Tier-1 document ingest that set it; NULL for a Tier-2 paper, a registered paper and every
  earlier row (no backfill: nothing recorded the text). Set once: the BEFORE UPDATE trigger
  `papers_source_digest_immutable` (`epigraph_papers_source_digest_guard()`, SECURITY INVOKER,
  `pg_catalog, pg_temp`, EXECUTE revoked from PUBLIC) refuses changing a non-NULL value, to another
  value or to NULL, for every session, with the SQLSTATE `PSD01` (message `PSD01: `, the paper id in
  DETAIL; registered in `refusal_codes.rs` as a state refusal of `Family::Psd`). Column grants to
  `epigraph_app`: INSERT and UPDATE on `source_digest` only (255's ratchet holds the role to INSERT
  on every column but `licence`; the ingest walk sets the digest through
  `PaperRepository::set_source_digest_if_null`, whose UPDATE is guarded on `IS NULL` and reports a
  different stored value instead of meeting the trigger). First writer wins, as for
  the fill-only title; since 543 only a writer of the row's owner group records one. Operator correction: as the
  migration login, disable the trigger, UPDATE, re-enable, in one transaction. Pinned by
  `epigraph-db/tests/papers_source_digest_377.rs` (the application role sets a NULL digest on its
  own paper, the same value is a no-op, another is reported and kept; PSD01 for a move or a clear
  by the application role and the superuser; the CHECK; the undo twice against the catalog below
  377, then 377 re-applied) and `paper_licence_operator_only.rs`'s catalog ratchet (UPDATE
  allowlist now `title`, `journal`, `source_digest`). Undo: `docs/runbooks/377-undo.sql` (roll the
  binary back FIRST; drops the trigger, its function and the column, losing every recorded
  digest). **Deploy order:** migrate FIRST, then the binary: a 377 binary's ingest walk writes the
  column and `query_paper` reads it, so on a database without it every Tier-1 ingest rolls back.
  **Validated on a throwaway database when written.**

- **379**: `decomposition_exists_definer` (backlog 7200fafd, split 1/2 of d3c48874). One
  SECURITY DEFINER, `public.epigraph_decomposition_exists(p_parent uuid, p_child uuid DEFAULT
  NULL) RETURNS boolean` (STABLE, `pg_catalog, pg_temp`, owned by `epigraph_maintenance`, EXECUTE
  revoked from PUBLIC and granted to `epigraph_app`). NULL unless the session writes the parent
  (115's `epigraph_session_writes_node(p_parent, 'claim')`); otherwise whether an in-force
  `decomposes_to` edge from claim `p_parent` to claim `p_child` (to any claim when `p_child` is
  NULL) exists, whatever the edge's visibility. One bit, never an id, a count or an owner.
  `decompose_claims --as-agent` asks it (`EdgeRepository::decomposition_exists` /
  `decomposed_parents_by_definer`) where it decides "already decomposed" (selection,
  `--apply-plan`'s plan check, `--redecompose`'s already-split check) and before each
  `decomposes_to` edge write, so a public parent it writes whose decomposition is hidden from it
  is not decomposed twice and gets no second edge onto the same atom; on NULL the row-security
  probe decides, as before (the read-only-parent residual is in `docs/tenancy.md`). Registered in
  `tenancy_backfill`'s `DEFERRED_DEFINER_FUNCTIONS` and `OPERATOR_FUNCTION_GRANTS`. Pinned by
  `epigraph-db/tests/decomposition_exists_definer.rs` (catalog shape, the three answers on the app
  role, the undo) and `epigraph-cli/tests/decompose_claims_as_agent.rs` (the run on the
  application login). Undo: `docs/runbooks/379-undo.sql` (roll `decompose_claims` back FIRST).
  **Deploy order:** migrate, then deploy `decompose_claims`; a 379 binary's `--as-agent` run
  errors (42883) on a database without it. **Validated on a throwaway database
  when written.**
- **380**: `submit_idempotency_records` (backlog 7849aac6). `POST /api/v1/submit/packet`'s
  `claim.idempotency_key` was answered from a per-process in-memory map (10 000 entries, oldest
  evicted), so a retry after a restart, on another process, or racing the first submit was answered
  as a claim de-duplication with an empty `evidence_ids`. Adds `submit_idempotency_records`
  (`principal_id uuid NOT NULL`, `idempotency_key text NOT NULL` at most 256 bytes, `response jsonb
  NOT NULL`, `created_at`; primary key `(principal_id, idempotency_key)`). `principal_id` is NOT
  NULL on purpose: a principal-less request uses no record, and a shared NULL namespace would let
  one principal-less session read another's response. Row security, FORCEd at creation: SELECT and
  INSERT admit only rows whose `principal_id` is the session principal (`=`, so an unstamped
  session reads and writes none); 126's three refusal-only elevated policies (class T-SUBMIT); the
  application role holds SELECT and INSERT only; 166's `role_agent_write_check` is installed. The
  route takes a transaction-scoped advisory lock on (principal, key) at the start of the submit's
  stamped transaction, answers a committed record found under it with the stored response
  (`was_duplicate = true`, placement fields omitted) and writes nothing, and otherwise stores the
  response on the same transaction before COMMIT (`INSERT ... ON CONFLICT DO NOTHING`; a conflict
  is answered the same way). No pruning yet (retention note in the header). Registered in
  `state.rs::FORCE_PROTECTED_SET`, `docs/runbooks/079-undo.sql`, `locked_decisions.rs`,
  `rls_enforcement.rs` (UPDATE and DELETE deliberately uncovered) and `elevation_arms_census.rs`.
  Pinned by `epigraph-db/tests/submit_idempotency_records.rs` (posture, principal isolation on the
  application role, the repository, the undo twice) and
  `epigraph-api/tests/submit_idempotency_durable.rs` (concurrent same-key submits, a retry on a
  new `AppState`, another principal's key, and the check under the key's lock and the record
  INSERT's conflict fallback each on its own). Undo: `docs/runbooks/380-undo.sql` (roll the binary
  back FIRST; drops the table and every record). **Deploy order:** migrate, then deploy the binary
  (it reads and writes the table on every keyed submit; there is no fallback).
- **382**: `workflow_embed_opt_out` (backlog 58b5433e). A workflow remembers that its ingest opted
  out of embedding. (1) `workflows.embed_opt_out boolean NOT NULL DEFAULT false` (a constant
  default: catalog-only, no rewrite; every existing row reads `false`). (2) An `ingest_workflow`
  (MCP and HTTP) with `embed: false` that writes the plan sets it on the ingest's own stamped
  transaction (`WorkflowRepository::set_embed_opt_out`; a row it cannot set refuses the ingest,
  nothing written). (3) A new generation inherits its parent's value at insert
  (`WorkflowRepository::insert_root`, the one writer of a `workflows` row, reads the parent on the
  same statement), so `improve_workflow_hierarchy` and a generation > 0 ingest of an opted-out
  lineage embed nothing either. (4) `add_step` reads the flag of the workflow it extends and
  `evolve_step` the flags of every workflow executing the step's lineage (fail closed: a workflow
  in that set the caller's stamp cannot read counts as opted out); when set, neither calls the
  embedder, and both report `embedded: false`. The flag is sticky: no server path clears it. No new
  function, trigger, policy or grant. Pinned by `epigraph-db/tests/workflow_embed_opt_out_382.rs`
  (the column's shape, a pre-382 row reads `false`, the undo twice against the catalog below 382,
  382 re-applies) and `epigraph-api/tests/workflow_embed_opt_out.rs` (a counting embedder on both
  transports). Undo: `docs/runbooks/382-undo.sql` (roll the binary back FIRST; drops the column and
  every stored opt-out). **Deploy order:** migrate, then deploy the binary; an old binary never
  names the column. **Validated on a throwaway database when written.**
- **386**: `belief_recompute_queue` (backlog d67397eb, its first PR). A claim whose cached belief a
  write may have moved is queued in the writer's own transaction, and the maintenance timer
  `recompute_claim_belief --from-queue` (`deploy/systemd/epigraph-recompute-belief.*`, every 5 min)
  refolds and dequeues it. (1) `belief_recompute_queue(id identity PK, claim_id, reason,
  enqueued_at)`, APPEND-ONLY (one row per enqueue; `claim_id` indexed, not unique), no FK to
  `claims` (a claim delete's cascaded BBA deletes queue it; the drain dequeues it as `gone`); no
  privilege for the application role (nor on the identity sequence), SELECT/INSERT/UPDATE/DELETE for `epigraph_maintenance`, no
  row security, a `tenancy_exempt` row (PENDING review). (2) `epigraph_relationship_moves_belief(text)`,
  the non-Neutral arms of `epigraph_engine::sheaf::restriction_kind_with_profile` (pinned both ways
  by `epigraph-cli/tests/belief_recompute_queue_drain.rs`). (3) Two statement-level SECURITY
  DEFINER trigger functions (owner `epigraph_maintenance`, `pg_catalog, pg_temp`, EXECUTE revoked
  from PUBLIC) on `mass_functions` (INSERT, UPDATE: old and new claim, DELETE) and `edges` (the
  claim target of a belief-moving edge on INSERT and DELETE; old and new target on an UPDATE of
  `valid_to`, `valid_from`, the relationship, an endpoint or the tenancy). The enqueue is a plain
  INSERT, no upsert: it takes no lock on an existing row, so a REPEATABLE READ writer of BBAs or edges
  never fails 40001 on the queue and writers never wait on each other there. The drain (one
  transaction per claim: one row `FOR UPDATE SKIP LOCKED`, then every visible row of that claim, the
  claim `FOR UPDATE NOWAIT`, recompute, delete BY ID exactly the rows it took) therefore never
  deletes the row of a writer that commits after the take. NOT covered: a write that changes only
  another cache-admissibility input (the claim's, an edge source's or an evidence row's tenancy,
  `frames.properties`, the profile overrides) queues nothing. Registered in `tenancy_backfill`'s deferred-definer and EXECUTE
  registers. Pinned by `epigraph-db/tests/belief_recompute_queue.rs` (the application-role write
  and refusals, every trigger arm, the repository on the maintenance role) and the drain suite
  above (the BBA and edge writer races, `busy`, `gone`, `--limit`, the wave file); the
  REPEATABLE READ writer and the delete-by-id interleave are pinned in the former. Undo:
  `docs/runbooks/386-undo.sql` (disable the timer FIRST; drops the triggers, functions and queue
  with its rows). **Deploy order:** migrate, then install the timer; no binary needs the queue
  until then. The queue starts EMPTY: caches stale at migrate time are queued only by hand
  (`reason = 'operator'`). **Validated on a throwaway database when written.**
- **387**: `anchored_enrollment_pending` (backlog 904b99cb, e4dda9cb). An anchored passkey
  enrollment holds its new credential PENDING and admits it only after the anchor (the passkey that
  confirmed the `passkey.register` act) confirms that exact credential. (1) `passkey_enrollments`
  gains the pending credential (`pending_credential_id`, `pending_passkey`, `pending_aaguid`,
  `pending_attestation_format`, `pending_backup_eligible`, `pending_at`) and the anchor ceremony's
  state (`anchor_challenge_state`), with two CHECKs (all or none, act enrollments only; an anchor
  state only beside a pending credential) and a BEFORE INSERT guard (born with none of it). (2)
  124's `epigraph_passkey_enrollments_guard_update` RE-STATED: a pending credential is set once, at
  now(), over the stored registration challenge; after it the registration challenge and the
  pending columns never change (every other credential on the same enrollment is refused, ELV03);
  only the anchor state moves; the consumption must be by the pending credential. (3) A BEFORE
  INSERT guard on `person_authenticators`: a passkey on a pending enrollment is that credential,
  after an anchor ceremony started. (4) 124's `epigraph_complete_passkey_enrollment` RE-STATED to
  refuse a pending enrollment (ELV03). (5) App-callable definers: the reader
  `epigraph_enrollment_pending`, the writers `epigraph_set_passkey_enrollment_pending` and
  `epigraph_set_enrollment_anchor_challenge`, and `epigraph_admit_pending_passkey_enrollment`,
  which records the passkey FROM THE PENDING COLUMNS, records the anchor's use and counter (a counter
  that did not advance is refused by RETURNING NULL with a `platform.passkey_counter_regressed`
  row, the credential left pending), and writes `platform.passkey_anchor_confirmed` with the anchor's
  assertion and the anchor state (nonce) the API verified it against. The database verifies no signature: the API verifies the anchor's assertion over
  `epigraph_passkey::anchor_challenge` before the admission. Pinned by
  `epigraph-db/tests/anchored_enrollment_pending_387.rs` (every guard, the admission, the reader,
  owners and grants, the undo twice against the catalog below 387),
  `epigraph-passkey/tests/anchor_confirmation.rs` and `epigraph-api/tests/elevation_ceremony.rs`
  (end to end). Undo: `docs/runbooks/387-undo.sql` (roll the API back FIRST; restores 124's two
  bodies and drops every pending credential). **Deploy order:** migrate, then deploy the binary; an
  old binary never sets a pending credential, so its anchored enrollments complete in one ceremony
  as before. **Validated on a throwaway database when written.**
- **388**: `prompt_snapshot_group_scope` (backlog 699e4d60). A non-admin operator reads only the
  prompt snapshots of groups it writes; admins read all. (1) `agent_prompt_snapshots.group_id uuid
  NULL`, FK to `groups(id)` ON DELETE RESTRICT, partial index `idx_agent_prompt_snapshots_group_id`;
  NULL = the host named no group (every row written before 388). (2) 161's
  `epigraph_agent_prompt_snapshots_guard()` re-stated: a recorded group never changes or clears
  (55000); NULL to a group is allowed. (3) 195's `epigraph_register_agent_identity` re-stated
  (signature, owner, ACL unchanged): the snapshot document may carry `group_id` (absent or null =
  unknown; a uuid string naming no group, or anything else, is 22023 with nothing written); a new
  snapshot records it, a group-less snapshot of the same state takes it once, a recorded one is kept;
  recording a group, or a host naming a group other than the recorded one (kept), writes the audit
  row (`group_id` = the stored group, `group_sent`, `group_recorded`, `group_mismatch`). `IdentityRegistration`
  gains `group_id: Option<Uuid>`, sent only when `Some`. (4) The three request-path readers (161
  `epigraph_agent_prompt_history`, 268 `epigraph_agent_prompt_history_meta`, 276
  `epigraph_agent_prompt_history_blob`) re-stated with one filter on the snapshot for a non-admin:
  `v_admin OR public.epigraph_operator_writes_group(v_principal, s.group_id)` (false for a NULL
  group). Gate, AID06, per-member readable mark and walk unchanged; a readable member whose snapshots
  are all filtered is listed with no snapshot, and a file named only by a filtered snapshot is not
  served. (5) `epigraph_maintenance` gets UPDATE on `group_id` (the registration runs as it; also the
  operator's backfill path). The migration refuses 55000 unless each of the five bodies has the md5
  it was written from. Not changed: 199's `epigraph_agent_prompt_snapshot_at` and 366's
  `epigraph_paper_ingest_records` (snapshot id, model, prompt hash and time; no folder, no file).
  Pinned by
  `epigraph-db/tests/prompt_snapshot_group_scope.rs` (each reader on an app-role session: A only for
  the operator who writes A and only reads B, all for an admin, AID06 for a stranger; a member with
  only hidden snapshots; the registration's record, fill-once, keep and refusals; the guard; the md5
  precondition; the undo) and `epigraph-api/tests/agent_prompt_history_route.rs`
  (`a_non_admin_operator_reads_only_snapshots_of_groups_it_writes`). Undo:
  `docs/runbooks/388-undo.sql` (restores the five bodies, drops the column and every recorded
  group). **Deploy order:** migrate before any host that sends `group_id`. **Operator-visible:**
  from the moment 388 applies every existing snapshot has no group, so a non-admin operator's
  prompt-history listing shows no snapshots and every file read is a 404. Once the host sends each
  folder's group, re-registering fills only the snapshot of the identity's CURRENT state per folder;
  every older snapshot stays NULL (admins only) until an operator backfills `group_id` on the
  maintenance DSN, so restoring history needs that backfill. **Validated on a
  throwaway database when written.**
- **389**: public `supersede_borrow_binds_the_caller` (backlog 199f9c76). The MCP server's
  `claims:admin` borrow (`supersede_claim` on a claim whose owning group the caller does not write)
  runs the act on a transaction stamped as the server's own agent, so 185's claims trigger bound
  the SERVER agent's operator binding and scope, never the caller's. The borrowed transaction now
  names its caller (until 440, which reads 439's record instead) in the transaction-local setting `epigraph.borrow_actor_id`
  (`epigraph_db::stamp_borrow_actor`, called only on that path, and failing closed outside a
  transaction), and the trigger binds that agent in place of the principal when it is set on a
  stamped session: bound (`OPL01`), a writer of the owner group through its own human (`OPL02`),
  attributed as before. Row security still evaluates the stamp, so the borrow still needs the
  server agent to write the group; the stamp's own binding is not checked on a borrow (in place of,
  not in addition to). With no setting the trigger behaves as 185; an unstamped session
  is still the no-principal `OPL01` whatever the setting; malformed text fails the cast (`22P02`).
  The exemption inside `epigraph_require_writer_scope` is `epigraph_bypass()` (since 123:
  `session_user` a member of `epigraph_maintenance`), which reads the session, not an agent, so it
  is the same on and off the borrow. Re-bodies 185's `epigraph_claims_require_operator_binding` (`CREATE OR REPLACE`, same
  signature, owner re-asserted; still registered at 122 in `tenancy_backfill.rs`) behind an md5
  precondition on 185's body (`55000` over any other body, nothing changed). Sets `lock_timeout =
  '3s'`. Pinned by `epigraph-db/tests/supersede_borrow_binds_the_caller.rs` (the refusals, the
  in-scope caller, in place of the stamp, no setting, no stamp, a malformed setting, the setter, the precondition and the
  undo twice) and MCP `own_claim_authority_app_role.rs` (the borrow end to end on the application
  role). Undo: `docs/runbooks/389-undo.sql` (restores 185's body; run it before `185-undo.sql`; no
  binary rollback needed). **Deploy order:** either order. A 389 binary on an older database sets a
  setting nothing reads (the borrow is bound on the server agent, as before); an older binary on
  389 never sets it (the same). Since ownership P3 (backlog 3d02368f, no migration) the borrowed act
  credits the successor to that caller, so the trigger's writer branch decides it with author ==
  writer; the body is unchanged. **Predeploy check:** `SELECT md5(prosrc) FROM pg_proc WHERE oid =
  to_regprocedure('public.epigraph_claims_require_operator_binding()')` must print
  `d020b941751e59019c46a284e6ff6d98` (185's body); any other value means 389 refuses (`55000`,
  nothing changed) and the migration run stops there. **Validated on a
  throwaway database when written.**
- **391**: `authored_source_is_the_writer` (backlog 5fb527c4, the database half; the application
  half refuses `AUTHORED` on the generic edge writers, AUT01). `agent -AUTHORED-> claim` records
  who wrote or restated a claim and credit is read from it, so only the act paths write it. One
  SECURITY INVOKER `BEFORE INSERT` row trigger on `edges`, `edges_authored_source_guard`
  (`epigraph_edges_authored_source_guard()`, `pg_catalog, pg_temp`, EXECUTE revoked from PUBLIC,
  not re-owned: 369's shape), keyed by a WHEN clause on an agent-sourced edge in every spelling
  that case-folds to `AUTHORED` except the lower-case `authored` (the document ingest's
  author-into-paper edge, not judged). An `AUTHORED` edge from a non-agent node (a claim, a trace)
  credits nobody and is not judged, so an extraction naming one does not fail its ingest; the
  generic edge writers still refuse it (AUT01). A second trigger on the same function,
  `edges_authored_source_guard_update`, judges an UPDATE that changes such an edge's endpoints,
  relationship or `supersede_act` value (an agent-sourced edge onto a group claim is owned by the
  group's writers, so a re-point could otherwise move credit); the application's own edge updates
  (`valid_to`, other properties, signature, tenancy) do not fire it. It admits the insert on a privileged session (`epigraph_bypass()`) or in a
  maintenance-owned definer frame (`epigraph_definer_bypass()`; no migrated definer writes
  `AUTHORED`), and on an application session only when the source is (b) the stamped principal,
  (c) an agent the principal operates through a live binding (`epigraph_human_of(source, true)`,
  `AgentRepository::speaks_for`'s rule), (d) the target claim's own recorded author on a claim
  naming no `supersedes`, by an edge without the act marker (REST `POST /api/v1/claims` writes a
  public claim's edge after its commit on the unstamped pool, and a delegated packet is stamped
  with the token's principal while the packet names its author; neither is principal equality),
  or (e) a supersession's act edge (`properties->>'supersede_act' = 'supersede_claim'`) onto a
  current successor this transaction inserted (`created_at = now()`) naming a retired predecessor
  this transaction updated (`updated_at = now()`), on a stamped session: the MCP `claims:admin`
  borrow stamps the server's agent while the act records the calling admin, which the database
  cannot see, so this arm does not check the source and is as tight as the application's
  reservation of the `supersede_act` key. Known gap: a principal superseding a claim it writes
  can, by raw SQL in that transaction, write the act edge from any agent; a recorded,
  definer-written borrow actor is the follow-up that replaces (e) (5fb527c4 stays open; 432
  binds (e)'s source to the predecessor's recorded retirer and sends every act edge to (e), and
  440 replaces the borrow setting it trusted with 439's record). Arm (d)'s header gives the successor exclusion's
  reason as "since 185 its author is INHERITED"; since ownership P3 (backlog 3d02368f, no
  migration) the supersede act credits a successor to its writer, so that reason holds only for
  pre-P3 successors, and the exclusion is kept because the act edge (arm (e); before 432 also arm
  (b)) is the one path that writes a successor's `AUTHORED` edge. The body is unchanged by P3
  (the 391 file is applied and is not edited). Otherwise
  `AUT02` (42501; `refusal_codes.rs`, `Answer::Guard(Authority)`: REST 403, MCP the coded text),
  naming only the principal and the source. The claim is read as the caller, so a claim it cannot
  see is never compared. Existing rows are untouched; to measure edges a generic
  writer wrote from another agent before 391:
  `SELECT e.properties->>'tool' AS tool, count(*) FROM edges e LEFT JOIN claims c ON c.id =
  e.target_id WHERE e.relationship = 'AUTHORED' AND e.source_type = 'agent' AND
  e.source_id IS DISTINCT FROM c.agent_id AND NOT (e.properties ? 'supersede_act') GROUP BY 1`
  (rows with no `tool` are the generic writers'; the workflow writes, the novelty gate and the
  provenance route legitimately differ from the claim's author). Accepted behaviour change: a
  public `POST /api/v1/claims` resubmit by its author that dedups onto a SUCCESSOR (a claim naming
  `supersedes`) no longer gets its best-effort post-commit `AUTHORED` edge (the unstamped pool has
  no principal and arm (d) excludes successors); the claim itself is unaffected. Pinned by
  `epigraph-db/tests/authored_source_guard.rs` (forged source refused on the app role in every
  spelling, the operator arm live and retired, the unstamped author arm and its successor
  exclusion, the supersede act on a borrowed stamp inside a savepoint and its freshness, the
  undo twice); the act paths on the app role by `epigraph-mcp/tests/workflow_authored_edges.rs`,
  `own_claim_authority_app_role.rs` and `epigraph-api/tests/claim_routes_bind_the_caller.rs`.
  Undo: `docs/runbooks/391-undo.sql`. **Deploy order:** either; the binary's AUT01 refusal does
  not need the guard and the act paths write only shapes the guard admits. **Validated
  on a throwaway database when written.**
- **393**: `theme_centroid_served_per_viewer` (backlog 408e1f7a). A theme's centroid, and every
  similarity or routing ranked by it, is served to a caller only when it can read at least one of
  the theme's current members AND at least half of them. One SECURITY DEFINER,
  `public.epigraph_theme_centroid_servable(p_theme uuid, p_bypass boolean, p_groups uuid[])
  RETURNS boolean` (STABLE, `pg_catalog, pg_temp`, owned by `epigraph_maintenance`, EXECUTE revoked
  from PUBLIC and granted to `epigraph_app`): counts the theme's current members and those the
  caller reads (the viewer's binds intersected with what the stamped session reads under 077's
  `claims_tenancy` and 126's elevated read arm, so the arguments cannot widen an application
  session) and answers `readable > 0 AND 2 * readable >= total`. One bit per theme, never the
  count. `ClaimThemeRepository::find_similar_visible_themes_at_dim` applies it, and it is now the
  shortlist of MCP `recall`'s theme leg, MCP `recall_with_context diverse=true`
  (`run_diverse_pipeline_conn`) and REST `/api/v1/search/semantic?diverse=true` (the two diverse
  paths ranked every theme row before); REST `/api/v1/themes/split-candidates` and
  `/distant-claims` (`find_split_candidates`, `find_distant_claims`) apply it in `HAVING`.
  Updates 069's `claim_themes` tenancy_exempt row from `PENDING` to this control, with the
  residual still learned (the bit, which a caller can turn into the hidden member count by seeding
  its own claims for the nightly assignment and retiring and restoring them; a served centroid
  still averages over hidden members; labels; corpus-wide membership; the `claims:admin` reassign
  read).
  Registered in `tenancy_backfill`'s `DEFERRED_DEFINER_FUNCTIONS` and `OPERATOR_FUNCTION_GRANTS`.
  Pinned by `epigraph-db/tests/theme_centroid_servable_definer.rs` (catalog shape, the answers at
  0 / a third / a half / two thirds / all readable on the app role, the arguments cannot widen an
  app session, the privileged-connection answer, the shortlist, split and distant candidates, the
  registry row, the undo) and
  `epigraph-mcp/tests/theme_centroid_per_viewer_app_role.rs` (theme leg, diverse shortlist and
  `corpus_scope.themes_total` on the app role). Undo: `docs/runbooks/393-undo.sql` (roll the API /
  MCP back FIRST; restores the row's `PENDING`). **Deploy order:** migrate, then deploy the API /
  MCP; a 393 build's theme leg and diverse shortlist error (42883) on a database without it.
  **Validated on a throwaway database when written.**
- **394**: `drop_edges_staging` (backlog b8f4cb10). Drops `edges_staging` (001), the review
  queue an external matching script filled and whose one in-tree reader,
  `POST /api/v1/edges-staging/promote` (`routes/crud.rs::promote_staged_edges`), is removed by
  the same change (with `POST /api/v1/claims/batch`). Guards (55000, nothing changed): the table
  has no row level security (001 gave it none, so the count below sees every row), and it is
  EMPTY, counted under an ACCESS EXCLUSIVE lock held to commit. Then `DROP TABLE ... RESTRICT`
  (no foreign key, view, policy, function body or `tenancy_exempt` row names it), which takes
  its indexes, its CHECK, 166's `role_agent_write_check` trigger, its comment and its grants. A
  database without the table passes and the drop is a no-op. Pinned by
  `epigraph-db/tests/edges_staging_dropped_394.rs` (absent on the full chain; a staged row makes
  394 refuse with the table, the row and the catalog unchanged and no ledger row; the emptied
  table drops and nothing else does; the undo twice against the catalog below 394, including the
  trigger, grants, owner and comment; 394 re-applies). Undo: `docs/runbooks/394-undo.sql`
  re-creates the table EMPTY in its 001 shape with the trigger and the migrated-from-empty grants.
  **Measure first:** `SELECT count(*) FROM edges_staging;` on the deployed database (any row
  refuses 394; export or rule on them first). **Deploy order:** migrate, then deploy the binary;
  an older binary boots on the migrated schema and its promote route answers 500 (42P01) until
  replaced. **Validated on a throwaway database when written.**
- **395**: `claim_withdrawals` (backlog 83f392fd). The record an operator withdrawal leaves: one
  row per claim `epigraph-operator withdraw-claims --apply` retired with no successor and no
  `supersedes` link (`retired_kind = 'withdrawal'`, the run id its manifest and its
  `operator.claims_withdrawn` audit row carry, the registered human operator, reason, ruling, and the
  claim's prior truth value). `withdraw-claims-reverse` stamps `reverted_at` / `reverted_by` /
  `reverted_run_id` together on the rows it revives; a row is never deleted (the claim's own delete
  cascades). At most one live row per claim (`claim_withdrawals_one_live`). Maintenance-only: the
  application role holds no privilege (REVOKE ALL), the maintenance role SELECT, INSERT and UPDATE
  of the three revert columns; no row security (272's posture), and a `tenancy_exempt` row
  (reviewer `PENDING`) because the table has a `claim_id`. No function, trigger or policy. The
  typed-retirement backfill can read these rows to type each live one `withdrawal`. Pinned by
  `epigraph-db/tests/claim_withdrawals_395.rs` and `epigraph-cli/tests/operator_withdraw_claims.rs`,
  and registered in `tenancy_coverage.rs` and `rls_enforcement.rs` (`NO_APP_SELECT`). Undo:
  `docs/runbooks/395-undo.sql` (roll the operator binary back FIRST; drops the table and its
  exemption row, discarding every record; the withdrawn claims stay retired). **Deploy order:**
  migrate, then run the operator binary; no server binary reads the table.
- **396**: public `narrow_own_claims` (backlog c83619e4). A person narrows the visibility of their
  OWN claims from the app: `epigraph_narrow_claims(claim_ids, to, reason)` (SECURITY DEFINER, owner
  `epigraph_maintenance`, EXECUTE for `epigraph_app`), called by the MCP tool `narrow_claims` and
  `POST /api/v1/claims/narrow` through `epigraph_engine::visibility_act::narrow_claims`. `to =
  'group'` takes a public claim back to its owning group (the inverse of publicize; the caller must
  be a live member of that group), `to = 'private'` takes a team claim back to the caller's home
  group (the inverse of share). Admitted only for a person (309's human principal, not an operated
  agent) on a claim written by the caller or by an agent whose human is the caller, and only when
  the act removes no current reader (`readers_losing = 0`) or falls inside the undo window of the
  caller's OWN `claim.publicized` / `claim.shared_with_team` act naming the claim and its current
  groups, while nobody outside the narrower audience has built on it since (R8: a writer-owned
  evidence row, BBA, trace or challenge, a BBA or challenge by a non-reader of the target, a signed
  edge by one). Otherwise refused, all or nothing, nothing changed: SHR11 (readers would lose it),
  SHR13 (built on), and per-claim reasons (not a person, not the caller's own, not narrowable from
  its state, not a member, sealed, no home). `readers_losing` counts the candidate readers of the
  source group (unrevoked members and the agents they operate) that read it and not the target
  (`epigraph_reads_group`, the resolved viewer's rule), plus one per live role binding on the source
  with no binding of the same role on the target; leaving public adds the guest audience and every
  agent that does not read the target, so it is never 0. The claims UPDATE narrows every derived row
  through 072's propagation; the act re-meets the edges on the claims' evidence itself (on its meet
  before, or declared: the 284 rule; off its meet: its current tuple intersected with the meet), and
  never widens one. New: `share_settings` (one row, `undo_window` default 48 hours, maintenance
  writes, app SELECT; no row = no window; `audit_trusted_from` = the time 396 applied), and a
  RESTRICTIVE INSERT policy on `security_events` reserving `claim.publicized`,
  `claim.shared_with_team` and `claim.narrowed` to the definers, whose privileged arms also require
  `created_at = now()` (an application session could otherwise forge its own window). A window row
  counts only when dated between `audit_trusted_from` and `now()`, so a row appended before 396 or
  dated in the future opens nothing. Audit: one `claim.narrowed` row
  (`claim_ids`, `to`, `from_group_ids`, `to_group_ids`, `readers_losing`, admissions by kind,
  `undo_event_ids`, `reason`, evidence edges narrowed, `migration: 396`). Pinned by
  `epigraph-mcp/tests/claim_narrowing_app_role.rs` (on the application role: no reader loses it;
  SHR11 with no window and with the window closed; inside the window of the caller's own share and
  publicize, the dropped reader loses the claim, its evidence and an evidence edge; another agent's
  claim and an operated agent refused; the audit rows cannot be forged; SHR13; the undo twice).
  Undo: `docs/runbooks/396-undo.sql` (drops the act, its helpers, the policy and the settings row;
  narrowed claims stay narrowed). **Deploy order:** migrate first (a 396 binary calls the definer
  and gets 42883 without it; an older binary never calls it). **Predeploy check:** `SELECT count(*)
  FROM security_events WHERE event_type IN ('claim.publicized', 'claim.shared_with_team',
  'claim.narrowed') AND created_at > now()` must be 0 (the migration also reports it as a NOTICE):
  a row dated in the future was written by hand and would open a window when its date arrives. Acts
  made before 396 applied open no window (they are before the trust line). **Validated on a throwaway database when written.**
- **397**: `evidence_blob_hash` (backlog 6e68279f). An evidence row can name the blob-store artifact
  it rests on, so two rows cut from one artifact can be recognised as one source.
  `evidence.blob_hash bytea NULL`, `CHECK (blob_hash IS NULL OR octet_length(blob_hash) = 32)`
  (`evidence_blob_hash_is_blake3`): the raw BLAKE3 digest of the blob's bytes, NULL when the row
  names none (every existing row). A content address only: nothing checks it against the blob
  store. Catalog-only `ADD COLUMN`, but the CHECK is validated in the same `ALTER`: one sequential
  scan of `evidence` (every row NULL, so it cannot fail) while the ALTER holds ACCESS EXCLUSIVE,
  which blocks every read and write of `evidence` for the scan's length. `lock_timeout = '5s'`
  bounds only the WAIT for that lock, not the scan. Not added `NOT VALID`: no public constraint may
  stay unvalidated (`tenancy_required.rs`), and validating it in the same transaction would scan
  under the same lock. **Measure before deploying:** `pg_relation_size('public.evidence')`.
  No index, function, trigger, policy or grant (table-level privileges and tier-A row security
  bound the column unchanged). Pinned by `epigraph-db/tests/evidence_blob_hash_397.rs` (the
  column's shape, a pre-397 row reads NULL, a 32-byte digest is stored and any other width is
  refused, the undo twice against the catalog below 397, 397 re-applies). Undo:
  `docs/runbooks/397-undo.sql` (drops the column and every stored digest). **Deploy order:** either
  order; no binary of this change names the column. **Validated on a throwaway
  database when written.**
- **398**: public `claim_retraction_record` (backlog 5f0c974a; the first act of the typed-retirement
  work, K18). A claim RETRACTED by a later claim had no supported retirement: supersede writes new
  content and a `supersedes` link (a revision), dedup writes `supersedes` plus a `same_as` identity
  edge. 398 adds the typed retirement record to `claims` (four nullable columns, no default, no FK,
  `ADD COLUMN IF NOT EXISTS`: `retired_kind`, `retired_into`, `retired_at`, `retired_by`) with two
  CHECKs added `NOT VALID` only when absent (`claims_retired_kind_known`: the design's revision /
  replaced / identity / withdrawal / merge plus `retraction`; `claims_retraction_record_shape`: a
  retraction names another claim, a time and an actor, on a row that is not current); a SECURITY
  INVOKER guard (`epigraph_claims_retirement_record_guard`, BEFORE INSERT and BEFORE UPDATE OF the
  four columns, each with a WHEN) that, on a non-privileged session, stamps `retired_by` (the
  principal; the caller on the MCP `claims:admin` borrow, as 389 binds it) and `retired_at = now()`
  over whatever the statement supplied and refuses a `retired_into` that is neither public nor
  written by the session (`FA04`, 42501, as 117's `supersedes` guard); and re-states 267's
  `epigraph_record_cascade_deferral` with one more cause, `retraction` (subject and object, no
  sources; CX03 reads the TYPED RECORD, never the edge: the subject is not current,
  `retired_kind = 'retraction'`, `retired_into` = the object, and the session writes the subject).
  Behind an md5 precondition on 267's body (`55000` over any other body, nothing changed); owner
  re-asserted; still registered at 117. Sets `lock_timeout = '3s'`. The act
  (`ClaimRepository::retract_act_conn`, MCP `retract_claim`, `POST /api/v1/claims/{id}/retract`)
  retires the claim with the record and writes a signed `retracted_by` edge to the retracting claim;
  its cascade (cause `retraction`, `apply_after_retraction`) invalidates the edge-keyed BBAs the
  retired claim's outgoing edges froze onto current claims and re-derives their holders. Pinned by
  `epigraph-api/tests/retract_claim_http.rs` (success with the record, the edge and the replayed
  cascade; a reader refused by name and a writer admitted; the state and input refusals; an
  unreadable retracting claim answered as a missing one and a readable private one refused FA04; the
  guard's stamp and FA04, the shape CHECK, and CX03 for a claim with no record) and
  `epigraph-mcp/tests/retract_claim_tool.rs`. Undo: `docs/runbooks/398-undo.sql` (restores 267's
  body, drops the guard, the CHECKs and the columns, discarding every retraction record; retracted
  claims stay retired and keep their edges). **Deploy order:** migrate first; a 398 binary on an
  older database fails the act with 42703 and writes nothing, an older binary on 398 never writes
  the columns. **Predeploy check:** `SELECT md5(prosrc) FROM pg_proc WHERE oid =
  to_regprocedure('public.epigraph_record_cascade_deferral(text, uuid, uuid, uuid, uuid[], jsonb,
  text)')` must print `ec943302627b18b1bf680997cf435ae9` (267's body); any other value means 398
  refuses (`55000`, nothing changed). **Validated on a throwaway database when
  written.**
- **399**: `edges_reserved_act_keys_guard` (backlog 9fbd69f7, follow-up of 69c78f9a/369). The
  remaining `epigraph_db::RESERVED_EDGE_PROPERTIES` keys get a database refusal, on 369's model
  (one SECURITY INVOKER BEFORE INSERT OR UPDATE row trigger on `edges`, fired by its WHEN clause
  only for a row whose NEW `properties` carry a key; its own function, sharing none with 198, 369 or
  391). A key is WRITTEN by an INSERT carrying it (any value, JSON null included, any relationship)
  or an UPDATE that adds it or changes its value; a written key is refused (42501) unless its owning
  act declared its transaction-local setting: `supersede_act` under `epigraph.supersede_act_edge`
  (`REK01`; declared only around `ClaimRepository::supersede_act_conn`'s act-edge INSERT, so every
  supersede path: REST, MCP and its `claims:admin` borrow, `custodial-supersede`);
  `created_claim`, `ingest_authors` and `ingested_by` under `epigraph.ingest_record_edge` (`REK02`;
  only `ClaimIngestRepository::record_signed_conn`, which the document walk and the ingest-marker
  backfill call); `ingested_by` and `replaces_author` under `epigraph.ingest_authorship_edge`
  (`REK03` on an `agent -authored-> paper` row; only `create_ingest_written_edge_if_absent_conn`,
  and only for that shape, so a key smuggled into the walk's other marked edges is refused). Each
  writer declares inside a savepoint of its own and clears it after its INSERT. As in 369 the
  setting is the gate, not the row's shape. A move arm refuses an undeclared UPDATE that re-points
  (endpoints or relationship) an act edge whose marker names a supersede path
  (`SUPERSEDE_ACT_TOOLS`); every re-point cascade already excludes exactly those rows. Every other
  UPDATE passes: one that keeps the keys' values (tenancy re-meets, retractions, the countersign's
  labels, `merge-papers`' re-point of ingest records, a merge of other properties) or drops a key.
  The ingest keys get no move arm (`merge-papers` must pass); a moved record loses 198's marker and
  stops counting for `ClaimIngestRepository`, but two operator tools read `created_claim` without
  the marker (the reciprocal-edges rule's paper choice, the ingest-marker backfill's skip), so an
  undeclared re-point of a record can still steer those two heuristics. No privileged arm.
  **Known limit:** a setting is not a privilege; any database login can set one
  itself, so the guarantee is against every writer that does not declare itself the act, not a
  deliberate forger holding a login. `REK01`-`REK03` are listed REDACTED in
  `refusal_code_coverage.rs` (the application layer answers the keys first). Existing rows are
  untouched. Pinned by `epigraph-db/tests/reserved_act_keys_edges_guard.rs` (per key: an undeclared
  INSERT refused on the app role and the harness, JSON null included, and under another act's
  setting; `EdgeRepository::create` too; declared admitted; an UPDATE adding or changing a key
  refused, keeping or dropping it admitted; an act edge's re-point refused, a non-act keyed row's
  admitted; the supersede act on both tools, the ingest record writer and the authorship writer
  still write, and no declaration outlives its INSERT; a smuggled `replaces_author` on an
  ingest-written `asserts` refused). Undo: `docs/runbooks/399-undo.sql`. **Deploy window:**
  migrate, then roll the binaries of this change. Between the two, an OLDER binary's supersede act
  (HTTP, MCP, `custodial-supersede`) is refused `REK01` and its document ingest (MCP
  `ingest_document*`, the CLI's `ingest-document` and the ingest-marker backfill) `REK02`/`REK03`
  (42501, nothing written): pause those writers for the window. A binary of this change runs on a
  database below 399 unchanged (its declarations are unread settings). A document extraction whose
  plan edges carry one of the keys now fails that ingest (42501), as one carrying `dedup` has since
  369. **Measure** (rows a writer forged before the guard, left in place; each a candidate to
  inspect, not proof): act markers off the act's shape or naming no supersede path, `SELECT e.id
  FROM edges e WHERE e.properties ? 'supersede_act' AND (e.source_type <> 'agent' OR e.relationship
  <> 'AUTHORED' OR e.target_type <> 'claim' OR e.properties ->> 'supersede_act' NOT IN
  ('supersede_claim', 'custodial-supersede'));` ingest-record keys off a record, `SELECT e.id,
  e.relationship FROM edges e WHERE (e.properties ?| ARRAY['created_claim', 'ingest_authors'] AND
  e.relationship <> 'ingested_claim') OR (e.properties ? 'ingested_by' AND e.relationship NOT IN
  ('ingested_claim', 'authored'));` records whose `ingested_by` is not their marker's principal,
  `SELECT e.id FROM edges e WHERE e.relationship = 'ingested_claim' AND e.properties ?
  'ingest_written' AND e.properties ->> 'ingested_by' IS DISTINCT FROM e.properties ->
  'ingest_written' ->> 'by';` and `replaces_author` off a marked authorship, `SELECT e.id FROM edges
  e WHERE e.properties ? 'replaces_author' AND NOT (e.relationship = 'authored' AND e.properties ?
  'ingest_written');` retract (`valid_to = now()`) or drop the key from each forged row. **Validated
  on a throwaway database when written.**
- **402**: `validate_claim_retraction_record`. VALIDATEs the two CHECKs 398 adds `NOT VALID` on
  `claims` (`claims_retired_kind_known`, `claims_retraction_record_shape`), in their own
  transaction, as 076 validates what 062/068/072 left `NOT VALID`: no public constraint may stay
  unvalidated at head (`epigraph-db/tests/tenancy_required.rs`). `VALIDATE CONSTRAINT` takes SHARE
  UPDATE EXCLUSIVE, so its scan of `claims` blocks no read or write (only DDL and VACUUM), which
  keeps 398's reason for `NOT VALID` (no scan under its ACCESS EXCLUSIVE). The scan cannot fail on a
  database 398 migrated: every row 398 found has the columns NULL and the CHECKs are enforced on
  every write since. Catalog-guarded and idempotent; sets `lock_timeout = '3s'`. 400 and 401 were
  claimed by #1298 and #1304, which the staging consolidation renumbered to 403 and 404 (400 and
  401 stay unused); 402 does not depend on either and applies in any order with them. No undo: a validated CHECK admits exactly what the `NOT VALID` one did; 398's undo drops
  both. **Deploy order:** after 398, any time; no binary reads `convalidated`. **Validated
  on a throwaway database when written.**
- **403**: `drop_praxis_tables` (backlog 79c0fb86). Drops the ten parked Praxis tables
  (`praxis_access_log`, `praxis_agent_affiliations`, `praxis_claims`,
  `praxis_compliance_requirements`, `praxis_conflict_scans`, `praxis_corroboration_targets`,
  `praxis_counterfactuals`, `praxis_departments`, `praxis_interviews`,
  `praxis_surfaced_topics`). This ledger never created them (the separate Praxis service's own
  migrations did, on the deployed database only), and no code here names them; the operator decided
  on 2026-12-04 to drop them after archiving every row offline with a count per table. One `DO`
  block, nothing changed on any refusal: (a) for each table present, the session reads every row
  (superuser, BYPASSRLS, row security off, or the owner of a table that does not FORCE it; 42501);
  (b) `LOCK` ACCESS EXCLUSIVE first the tables outside the ten that the present ones reference by
  foreign key (read from `pg_constraint`, in name order; `agents` and `claims` in the known shape,
  which the drop would lock anyway when it removes the keys' triggers from them), then every present
  table, so 403 never holds a Praxis table while it waits on a kernel table; then (c) each holds
  exactly its archived count
  (`praxis_claims` 98, `praxis_conflict_scans` 30, `praxis_corroboration_targets` 1,
  `praxis_departments` 8, `praxis_interviews` 28, the other five 0; 55000 naming every mismatch as
  `<table> (found N, expected M)`); (d) `DROP TABLE IF EXISTS ... RESTRICT` children before parents
  (conflict scans, counterfactuals, corroboration targets, agent affiliations, access log,
  compliance requirements, claims, interviews, surfaced topics, departments). An absent table is
  skipped, so on a database built from this ledger alone 403 is a no-op. Leaves 001's
  `update_updated_at_column()` and 166's `epigraph_role_agent_write_check()`, which other tables
  use. Sets `lock_timeout = '3s'`. Pinned by `epigraph-db/tests/praxis_tables_dropped.rs` (applies
  on a fresh database; drops the ten, and any present subset, over stand-ins carrying their
  inter-table foreign keys; refuses one row more in each of the ten and one fewer in a non-empty
  one, and through the migrator leaves 403 unrecorded; refuses a session row security blinds; counts
  a row committed while it runs; waits on a held `claims` holding no Praxis table, then applies;
  gives up with 55P03, nothing changed, on a `claims` lock held past 3s; the undo's check). Undo: `docs/runbooks/403-undo.sql`. The deployed shape of the tables (columns,
  owners, grants, 166's triggers) is not reproducible from any file here, so the undo restores a
  schema-only `pg_dump` of the ten taken BEFORE 403 runs, reloads the archived rows parents first,
  then runs the file, which refuses (55000) unless all ten are back at the archived counts.
  **Measure first**, right before the deploy: `SELECT count(*)` of each of the ten as a superuser
  against the counts above (a difference makes 403 refuse, which stops the migration run there),
  and the tables' owner (`DROP TABLE` needs it), and the tables the ten reference by foreign key
  (`LOCK` on them needs their owner, a superuser, or UPDATE, DELETE or TRUNCATE); then take the
  schema dump. **Quiet window:** 403 holds ACCESS EXCLUSIVE on `claims` and `agents` (not only on
  the ten) until it commits; while it waits for them (at most 3s) new queries on them queue behind
  it, and any transaction kept open on them past 3s (a long read, a dump, another service) makes
  403 fail with 55P03, nothing changed, which stops the migration run and the API restart. Deploy
  with no long transaction on `claims`, `agents` or the ten and no Praxis process connected.
  **Deploy order:** either order (no binary names the tables). **Validated on
  a throwaway database when written.**
- **404**: `belief_profile_override_check` (backlog 8773a687; ruling a2162099 on 4d14e902). (1) The
  database refuses a `belief_profile` override object the read path would ignore:
  `epigraph_belief_profile_shape()` (the profile's parameter tree as jsonb; KEEP IN STEP with
  `epigraph_engine::belief_profile::BeliefProfile`), `epigraph_belief_profile_override_problem(jsonb)`
  (NULL when valid, else why; IMMUTABLE invoker, the merge-patch rules of `with_overrides`; stricter
  than Rust in two documented corners only, never looser) and the invoker guard
  `epigraph_belief_profile_override_guard()`, BEFORE INSERT OR UPDATE OF properties on `frames` and
  `perspectives`, raising `23514` when the row's object changed and is refused. A row holding a
  refused object from before 404 is left as it is (its other keys stay writable); the migration
  prints their count as a NOTICE and its header gives the query that lists them. (2) A change of a
  frame's belief tier (`belief_profile`, `intra_evidence_locality_factor`, `evidence_type_weights`)
  queues, in the writer's transaction, every claim with a BBA on the frame and every claim whose cache
  records it, reason `frame_profile` (386's reason check widened):
  `epigraph_enqueue_belief_recompute_frame()`, row-level AFTER UPDATE OF properties on `frames`,
  SECURITY DEFINER, owner `epigraph_maintenance`, `pg_catalog, pg_temp`, EXECUTE revoked from PUBLIC,
  registered in `tenancy_backfill`'s deferred-definer and EXECUTE registers. This closes 386's
  NOT-COVERED `frames.properties` input; a perspective's tier never reaches the shared cache. The
  writer is `epigraph-operator frame-belief-profile set`, which refuses a write that did not queue
  every one of the frame's claims. A world frame (`binary_truth`) queues nearly the corpus. Pinned by
  `epigraph-engine/tests/belief_profile_override_db_check.rs` (the shape against the served profile
  field by field, a differential corpus over every parameter, raw SQL on both tables, the legacy row),
  `epigraph-db/tests/frame_profile_recompute_queue.rs` (each tier key, no-op writes, the application
  role) and `epigraph-cli/tests/operator_frame_belief_profile.rs` (the verb). Undo:
  `docs/runbooks/404-undo.sql`. **Deploy order:** either order; migrate before running the verb (on
  an older database it refuses every write to a frame with claims, nothing queues them).
  **Validated on a throwaway database when written.**
- **405**: `author_agents_tenancy` (backlog 34864fb5, the author-agent half of
  `docs/tenancy/papers-tenancy-followup.md` section 7). A `team` or `private` document ingest's
  name-derived author nodes carry its tenancy. (1) `agents.scope_group_id` (nullable, no default,
  FK ON DELETE RESTRICT): the owning group of a GROUP author node, NULL for every other agent.
  `agents` stays tier B: the tier-A `visibility` / `owner_group_id` pair would enrol it in 074's
  no-default rule, a FORCE, the backfill ledger and the operator regroup's node types, which the
  OAuth mint definers (077, 241, 311) cannot meet without being restated. (2)
  `agents.scoped_name_key`, the name-derived key of a group node, unique per group
  (`agents_scope_group_name_key`). 001's `UNIQUE (public_key)` is unchanged (077, 241 and 311 infer
  it): a group node's `public_key` is a fresh keypair's public half, `key_kind = 'seed-derived'`, so
  nobody can compute it from the name and probe a group's authors by a unique violation. (3)
  CHECKs: scope and key together; a scoped row is a seed-derived author node owned by a real group,
  so no principal (`ed25519`, `derived`) is ever scoped. The application role cannot UPDATE either
  column (118's column grants). (4) 077's `agents_identity USING (true)` reads an unscoped agent as
  before and a scoped one only through the session's read groups (or a maintenance / definer
  session); a RESTRICTIVE INSERT policy `agents_scoped_row_writable` admits a scoped row only for a
  group the session writes. (5) `epigraph_node_tenancy` gains an `agent` arm for a scoped node and
  `epigraph_propagate_tenancy` meets a scoped `agent` endpoint with its group (258's and 354's
  bodies otherwise, md5-guarded); publicize / share are not re-stated (they meet through the
  oracle). Pinned by `epigraph-db/tests/agents_tenancy_405.rs` (read and write isolation, the
  principal CHECK, the edge meet on insert and on re-tenant, the undo),
  `epigraph-mcp/tests/ingest_author_tenancy_app_role.rs` (a private ingest's author through
  `find_agent` / `get_agent`, one node per scope) and
  `epigraph-api/tests/agents_routes_group_author_nodes.rs`. Undo: `docs/runbooks/405-undo.sql`
  (refuses while any scoped node exists, or over a later re-statement of either function; run it
  before 370's and 354's undos). **Locks:** the ADD COLUMN's ACCESS EXCLUSIVE on `agents` is held
  until commit, over the constraint validation and the (empty) index build; token mints queue
  behind it. **Measure first:** `count(*)` and the total size of `agents`; migrate in a quiet
  window with no long transaction on `agents`. **Deploy order:** migrate FIRST, then roll the
  binary: a 405 binary reads `agents.scoped_name_key` on every `find_agent` / `get_agent` card
  and writes both new columns on every `team` / `private` document ingest, so on a database
  below 405 those fail with 42703. A pre-405 binary on a 405 database is safe (it never writes a
  scoped row). **Validated on a throwaway database when written.**
- **406**: `paper_widening_and_narrowing` (backlog 34864fb5, items 6 and 7 for papers; 405 is
  another wave's slot and 406 applies in any order with it). (1) **Narrowing guard:**
  `papers_narrowing_guard` (BEFORE UPDATE OF visibility, owner_group_id, invoker) refuses PTN01
  (42501) a privileged re-tenant that narrows a paper (public to a group, or one group's row to
  another's) while an incident edge reaches a tenanted row (claim, evidence row, workflow, paper,
  frame, context, perspective, community) that is public, whoever owns it, or not owned by the new
  owner group, or is itself owned or co-owned by another group; the count is the maintenance-owned
  definer `epigraph_paper_foreign_references(paper, owner)` (no application EXECUTE). A share's
  in-place move passes it only by the declaration `epigraph.paper_widening_act =
  '<xact id>:<paper id>'`, which the act sets around its one UPDATE. An application session is
  still refused by 246's guards. `papers_edges_follow_tenancy` (AFTER UPDATE OF owner_group_id,
  visibility; maintenance-owned definer `epigraph_paper_edges_follow`, 368's rule) re-meets a
  re-tenanted paper's edges: it narrows or moves them and never makes one public. It is named
  outside `%_inherit_tenancy` (D1's count), so the boot armed-check does not cover it. (2)
  **Widening:** `epigraph_publicize_claims` and `epigraph_share_claims_with_team` are 370's bodies
  plus one call each of `epigraph_widen_act_papers` (maintenance-owned definer, no application
  EXECUTE; md5 precondition on 370's bodies, 55000). A group paper of the groups the act moved
  claims out of that names one of its claims widens only when everything at the far end of its
  edges is public (share: or the team's); then it is re-tenanted in place (publicize: public, owner
  kept; share: owner the team) and its edges re-met with the acts' rule, or, when the target scope
  holds a row of the same exact key, MERGED into it: every edge re-pointed (ingest markers kept)
  and re-met, a now-parallel edge closed, 366 ingest records copied, the merged row retired under
  `urn:epigraph:merged:<id>` through 376's `epigraph_correct_paper_doi`, metadata disagreements
  recorded, one `paper_merges` row (new table: no application privilege; SELECT, INSERT, UPDATE
  for maintenance). A licensed row, or one with an edge to the survivor, is kept. One
  `paper.widened` security event per act with a candidate. Outcomes and signatures unchanged. (3)
  `epigraph_paper_merged_into(paper)` (application EXECUTE) resolves a merged id for a caller who
  may read both rows; `epigraph_revert_paper_merge(merge, reason)` (maintenance only, PTM01-05)
  reverts one merge (key and its unresolved-key mark, edges, closed windows; the ingest-record
  copies stay). Registered in
  `tenancy_backfill`'s deferred-definer and EXECUTE registers; `paper_merges` is on
  `rls_enforcement.rs::NO_APP_SELECT`. 370's body and undo tests now run on a database migrated
  through 370. Pinned by `epigraph-db/tests/paper_widening_406.rs` (narrowing refused for another
  group's claim, edge or frame and for a public claim; admitted, with its edges re-met; the act's
  declaration bound to one transaction and paper; the edge-to-target keep;
  a partial publicize keeps the paper private; a full publicize and a share widen it and its edges;
  merges into a public row and a team row, the document counted once by
  `ClaimIngestRepository::for_claim`; a licensed copy kept; the redirect for members only; the
  revert, its refusal on a second run and the app role's lack of EXECUTE; the restated bodies; the
  undo). Undo: `docs/runbooks/406-undo.sql` (refuses while a merge is not reverted). **Deploy
  order:** either order (no binary reads anything 406 adds). **Validated on a
  throwaway database when written.**
- **407**: `edges_decomposes_to_root_attach_guard` (backlog bf139ec8). One SECURITY INVOKER
  `BEFORE INSERT OR UPDATE OF source_id, source_type, target_id, target_type, relationship,
  valid_to` row trigger on `edges` (`epigraph_edges_decomposes_to_root_attach_guard()`,
  `pg_catalog, pg_temp`, EXECUTE revoked from PUBLIC). It refuses `DCR01` (42501) an in-force
  `decomposes_to` edge (any spelling) from a claim to a claim, INSERTED by a session that is not
  `epigraph_bypass()`, or MOVED (an endpoint or the relationship changed) or REVIVED (out of force
  to in force) by an UPDATE of a session that is not `epigraph_session_is_privileged_writer()` (the
  predicate the supersede, dedup and consolidate cascades already require), when the target has no
  in-force PUBLIC `decomposes_to` in-edge from a current PUBLIC claim other than the row itself
  (the role rule's root test over the parents every reader sees) and the session does not write
  the target's group by the arms the edges row security admits an INSERT with: its own write set
  (115's `epigraph_session_writes_node`), or, on an application-role INSERT, a team its live human
  operator writes (392's `epigraph_session_operator_teams`, the arm `edges_operator_team_insert`
  admits, asked with class `edge_write` so that while 370's scopes are armed the agent needs a live
  `edge_write` scope in the target's team; not credited on an UPDATE, which 392 does not grant). It
  closes the ATTACH-TIME write of
  the residual `claim_role.rs`'s `is_procedural!` documented: a stamped workflow root attached
  above another group's ordinary root made that whole tree procedural for every reader. Decomposing
  your own claim into atoms you wrote, attaching under a node with a public parent, attaching above a
  root of a group you write, a retraction and a properties merge stay open. Not judged: existing
  rows; a node that BECOMES a root later (its group retires, privatizes or supersedes its only
  public parent after an outsider attached under it); an attach deeper than the role walk's
  `ROLE_MAX_DEPTH` below its ordinary root. A world-owned public root can no longer be attached
  above by any non-privileged session, since no session writes the world group.
  `DCR01` is registered in `epigraph_db::refusal_codes` (`DECOMPOSES_TO_ROOT_ATTACH_REFUSED`) and
  answered by `From<sqlx::Error>` for every caller as the authority refusal (HTTP 403);
  `decompose_claims` skips and reports the refused atom (`REFUSED-ATTACH`) and wires the rest.
  Pinned by `epigraph-db/tests/claim_role.rs` (the attach, re-point, revival and private-parent
  cases on the app role), `epigraph-mcp/tests/operated_agent_team_writes_app_role.rs` (an operated
  agent attaches above its operator's team root; one whose operator is not a member is refused),
  `epigraph-cli/tests/decompose_claims_as_agent.rs` (the per-atom report) and
  `epigraph-mcp/tests/claim_provenance_across_surfaces.rs` (the document walk's report). Undo:
  `docs/runbooks/407-undo.sql`. The pre-deploy breakdown of backlog bf139ec8 is recorded on the
  item: the measured cross-group `decomposes_to` workload is dominated by operated agents writing
  into their operator's teams through the operator's writer membership, which the guard credits as
  the edges row security does; a refused edge is skipped and reported by `decompose_claims` and by
  the document walk (`refused_root_attach`). **Validated on a throwaway
  database when written.**
- **408**: `webhook_secret_ciphertext` (backlog ec302794). `webhook_subscriptions` stops storing the
  HMAC signing secret in plaintext. A guard first RAISEs (`55000`, `webhook_subscriptions has rows:
  re-encrypt them before dropping plaintext (ec302794)`) while the table has any row, since SQL
  cannot encrypt without the key; then `secret` is dropped (with 085's
  `webhook_subscriptions_secret_min_len` CHECK) and `secret_ciphertext bytea`, `secret_nonce bytea`
  and `secret_key_id text` are added, all NOT NULL, with CHECKs restating the floors
  (ciphertext >= 48 bytes, a 32-byte secret plus the GCM tag; nonce exactly 12 bytes; key id not
  blank). Grants, the 166 statement trigger and row security are table properties and carry over.
  The API seals each secret with AES-256-GCM (`epigraph_crypto::encryption`) under
  `EPIGRAPH_WEBHOOK_SECRET_KEY` / `EPIGRAPH_WEBHOOK_SECRET_KEY_ID`, the AAD binding the subscription
  id and key id; registration answers 503 without a key, and delivery opens the secret per send and
  delivers nothing on a missing key, another key id or other key bytes (`docs/deploy.md`, "Webhook
  signing secrets at rest"). Pinned by `epigraph-db/tests/webhook_secret_ciphertext_408.rs` (the
  guard against a pre-408 row, then applying once empty; the shape and floors; the undo's refusal,
  shape and idempotence) and `epigraph-api/tests/webhook_secret_at_rest.rs` (only ciphertext at
  rest, a delivery signature that verifies against the registered secret, nothing delivered under a
  wrong key, key id or no key, 503 without a key). Undo: `docs/runbooks/408-undo.sql`, valid only
  while the table is empty (it refuses otherwise; ciphertext cannot be turned back into plaintext
  in SQL). **Deploy order:** measure `SELECT count(*) FROM webhook_subscriptions` (must be 0, or
  re-encrypt first), set both variables, migrate, then deploy the binary. **Validated
  on a throwaway database when written.**
- **410**: `custodial_frame_delete` (backlog e5afc944). Deleting a `frames` row is a custodial act.
  158's DELETE on `frames` moves from `epigraph_maintenance` to `epigraph_frame_purger` (NOLOGIN,
  NOSUPERUSER, NOBYPASSRLS, a member of `epigraph_maintenance` only; an existing role is checked
  with 257's isolation arms and a fault refuses the migration), which owns exactly one definer,
  `epigraph_custodial_delete_frames(actor uuid, frames uuid[], reason text, details jsonb) RETURNS
  integer` (`pg_catalog, pg_temp`, EXECUTE: the maintenance role only). It refuses a non-privileged
  session (42501), a reason outside 1..2000 characters, an empty or NULL-holding list or non-object
  details (22023), and an actor with no live `role:platform-custodian` assignment at
  `clock_timestamp()` (`CUS04`); then deletes the frames and writes one `platform.frames_deleted`
  row (agent the actor; details the caller's object plus definer-set `assignment_id`, `role`,
  `actor`, `reason`, `deleted`, `deleted_frame_ids`, `recorded_by`), in the auditor's platform
  trail. A maintenance login's bare `DELETE FROM frames` is now refused 42501. `epigraph-operator
  delete-frames --apply` needs `--actor <custodian>` and calls the definer. Not changed: 247's
  DELETE on `claim_frames`, whose consumers are the duplicate un-mark (not a custodial act) and
  `scripts/migrate_provenance_bba.py`'s `rollback` (see 410's header); the actor is a
  caller-supplied id (123's limit). Needs a superuser migration login (42501, as 274 already does)
  and the maintenance role (55000). `tenancy_backfill verify` re-checks the owner, the revoke, the
  role's attributes, memberships and isolation, and a missing definer while 410 is recorded.
  Pinned by `epigraph-db/tests/frame_delete_custodian.rs` and
  `epigraph-cli/tests/operator_delete_frames.rs`. Undo: `docs/runbooks/410-undo.sql`. **Deploy
  order:** install the `delete-frames` built with 410 together with it (an older binary's DELETE is
  refused 42501 over 410; the new one finds no definer before 410; both fail closed, nothing
  written). **Validated on a throwaway database when written.**
- **412**: `mass_functions_class_weight_baked` (backlog 71d09b8d, evidence-class weights at the
  fold, shadow-first). Adds `mass_functions.class_weight_baked boolean NOT NULL DEFAULT false`
  (catalog-only) and flags the rows whose stored masses already carry an evidence-class weight: an untyped
  `assessment`-slot row (only `/claims/:id/assess` writes that slot), an untyped agent-less,
  slot-less, perspective-less `discount` row (assess's input before slots; an anonymous
  `/frames/:id/evidence` input has the same shape), and an untyped agent-less, slot-less,
  perspective-less unlabelled row on an assess auto-frame (`research_validity`, `paper_validity_*`).
  The fold (`edge_factor::effective_source_strength_profiled`) reads a flagged row through its untyped
  chain (stored `source_strength`, else the unknown-type weight) whatever its `evidence_type`, so no
  class weight of any lens tier reaches it; every clause of 412's predicate requires
  `evidence_type IS NULL`, so no flagged row's value changes at deploy. The same release stops `build_bba_directed` multiplying the class weight into the masses
  and has assess record the canonical `evidence_type` (with the class's served weight as
  `source_strength`), so the fold applies the class weight once and a lens can move it; the repo's
  upsert clears the flag when it rewrites a flagged row. The UPDATE fires 386's statement trigger,
  which queues each flagged row's claim for a recompute that rewrites the same values. NOT flagged:
  `ds_auto` rows written before the single-discount fix (m = c x w, typed, `source_strength` = w,
  read c x w^2 today): the schema cannot tell them from the raw rows written since, so flagging them
  is a separate, ruled step (the flagged arm would read them as c x w). Also NOT flagged: a TYPED
  `assessment`-slot row (the old route never typed its row, but an earlier evidence-type backfill
  could type an agent-owned assess row from its claim's declaration, `source_strength` left NULL);
  it reads w x m' with m' already carrying w, and flagging it would drop it to the unknown-type
  weight at deploy, so it stays as it is until a later ruling (count query in the migration header,
  plan step 4). This release's evidence-type backfill leaves every untyped `assessment`-slot row and
  every flagged row untyped. Pinned by
  `epigraph-db/tests/class_weight_baked_migration_412.rs` (the cohorts flagged and the shapes left
  alone; a written row unflagged; the upsert clears the flag),
  `epigraph-engine/tests/class_weight_baked_fold.rs` (a lens change of a class weight moves an
  unflagged row and not a flagged one; a flagged row reads bit for bit as untyped) and
  `epigraph-api/tests/assess_class_weight_at_fold.rs` (over assess and the cache). Undo:
  `docs/runbooks/412-undo.sql` (roll the binary back first: it selects the column). **Measure first**:
  the per-cohort count of the rows 412 flags (query in the migration header): it sizes the lock
  window, since ADD COLUMN holds ACCESS EXCLUSIVE on `mass_functions` through the UPDATE and the
  386 recompute queueing it fires (`lock_timeout` only bounds acquiring it); and the count of the
  typed `assessment`-slot cohort for the later ruling. **Deploy order:** migrate first (the binary
  selects the column). An assessment the old binary writes between the migration and the switch is
  untyped and unflagged (it reads as before); after the switch flag it with `UPDATE mass_functions
  SET class_weight_baked = true WHERE slot_kind = 'assessment' AND evidence_type IS NULL AND
  source_strength IS NULL AND NOT class_weight_baked`; do not run the evidence-type backfill from an
  older CLI before that; and never re-run 412's full predicate after the switch (it would flag the
  new route's untyped raw row, written when a caller sends a blank evidence type). New assessments then read `Bel = w x m` where the
  old route read `0.5 x m'` with `m'` already carrying w, so a new assessment's belief roughly
  doubles against an old one's on the same inputs. **Validated on a throwaway
  database when written.**
- **413**: `workflow_edges_source_owned` (backlog 0239f852; operator ruling 2026-12-06, option 1).
  A both-public edge with a WORKFLOW end is owned by the owning group of its SOURCE end: a plan's
  group owns its `executes`, the source workflow owns a reference between workflows (`invokes`,
  `depends_on`, `related_to`, `alternative_of`, `variant_of`, `supersedes`), a step claim's group
  owns its `invokes` of a workflow; the world when that end's group is the world or seed group.
  Ownership belongs to the owning team, not the author: `writer_group_id` stays provenance only.
  (1) `epigraph_edge_source_owned(src_type, tgt_type)`, a new IMMUTABLE SQL predicate (search path
  `pg_catalog, pg_temp`, maintenance-owned, EXECUTE revoked from PUBLIC, granted to the maintenance
  role): `workflow` -> `claim` | `workflow`, `claim` -> `workflow`. (2) 284's `epigraph_edges_tenancy`
  re-stated with an arm ahead of 120's writer arm: such an INSERT takes the source end's group (the
  edges policy's WITH CHECK, unchanged, then requires the session to write it). (3) 406's
  `epigraph_publicize_claims` (370's with 406's paper step) re-stated, its two `wg` reads by the same rule; the privatization
  revert (`PrivatizationRepository::recompute_boundary_meet_conn`) reads it the same way. 120's
  `epigraph_edge_writer_scope` is NOT re-stated, so 253's legacy re-own never hands a workflow-end
  edge to a signer. Refuses (55000, nothing changed) unless both bodies are still 284's / 406's by
  `md5(prosrc)`. With it the MCP `link_hierarchical` and `link_alternative` no longer refuse a
  reference touching a non-public workflow (219's meet gives that edge the workflow's group); they
  refuse a group-private end in a group the caller cannot write, the co-owned meet row security
  would admit included, and a public source end in a group the caller cannot write (the HTTP edges
  route has no such check, a gap since 219). `reown-workflows` carries a moving plan's
  source-owned workflow-end edges (its `executes`, its outgoing references, a moving step claim's
  `invokes`) and leaves an edge whose moving row is only its target with its source.
  **Guard (backlog 526f35fd):** `EdgeRepository::update_valid_to_and_properties` and
  `retract_by_id` (the path the HTTP `PATCH`/`DELETE /api/v1/edges/:id` routes and the MCP
  `patch_edge` / `delete_edge` tools share) refuse a public `executes` edge whose source is a PUBLIC
  workflow, whoever owns it (a group-private edge stays its group's), with `WEX01`
  (`refusal_codes::PUBLIC_PLAN_EXECUTES_REFUSED`; HTTP 403, MCP a coded `INVALID_REQUEST`), nothing
  written; a public plan's membership changes only through `delete_step` / `add_step`.
  **Measure** before deploy: public world-owned edges in the predicate's pairs, by relationship and
  `writer_group_id IS NULL` (the query is in the migration header).
  **Deploy-time step (backlog 367c0615):** after the migration, `epigraph-operator
  reown-workflow-edges --operator <uuid>` (dry run, read-only and lock-free: that measure, and the
  eligible edges by relationship and target group kind), then `--apply --confirm-count
  <ELIGIBLE-EDGES> --manifest-out <file> --ruling <text> --reason <text>`: each existing world-owned
  public edge in the predicate's pairs moves to its SOURCE end's group, in one transaction with a
  before-image manifest and one `security_events` row; an edge with a non-public or dangling
  endpoint, or whose source end is world- or seed-owned, is held and counted. Undo:
  `epigraph-operator reverse-workflow-edges --manifest <file> --operator <uuid> --apply --reason
  <text>` (compare-and-swap per edge; one moved since is held).
  Pinned by `epigraph-db/tests/workflow_edge_source_owned.rs` (on the application role each pair
  lands in its source end's group, not the writer's or the target's; a claim -> workflow edge from
  a claim the writer cannot write is refused; an agent end stays world; the refusal over a foreign
  body; the undo twice and its refusal), `writer_owned_edges.rs` (120's scope unchanged),
  `epigraph-mcp/tests/workflow_reference_writer_owned.rs` (application role: public references and
  `store_workflow`'s `executes` edges are the source workflow's group's; the referrer owns its
  reference; a public plan's `executes` edges refused `WEX01` to the generic tools and taken out by
  `delete_step`), `epigraph-api/tests/workflow_delegate_authority.rs` (a lapsed delegate refused
  `WEX01`; a delegate passes the gate but not tenancy on a team plan it does not write),
  `epigraph-cli/tests/operator_reown_workflow_edges.rs` (dry count with a candidate locked
  elsewhere, apply, a refused count, the reversal compared row by row) and
  `operator_reown_workflows.rs::a_keep_move_carries_its_source_owned_workflow_references`.
  Undo: `docs/runbooks/413-undo.sql` (roll the binary back first; re-states 284's and 406's bodies
  and drops the predicate; source-owned edges written in between stay their groups'). **Deploy
  order:** migrate, then the binary. **Validated on a throwaway database when
  written.**
- **414**: `add_plan_member_definer` (backlog 0239f852; operator ruling 2026-12-06, option 1:
  "delegates write executes edges only through the workflow tools, via a SECURITY DEFINER function
  that checks live workflow authority and stamps the plan's group"). `epigraph_add_plan_member(
  p_workflow, p_steps, p_properties, p_ids, p_created_at, p_digests, p_signatures, p_signer,
  p_admin_client, p_admin_jti, p_any_state)`, SECURITY DEFINER on `pg_catalog, pg_temp`, owned by
  `epigraph_maintenance`, EXECUTE revoked from PUBLIC and granted to `epigraph_app`; it writes a
  plan's `executes` members in ONE call. Two callers, each ONLY for an edge from a PUBLIC plan in a
  real group the session's row security would refuse (since 413 the edge is that group's) into a
  public claim: `add_step` (MCP and HTTP, one member) and the workflow ingest's walk over an
  existing row (the refill of a planless row; every such member in one call, any-state dedup).
  Every other edge, a `variant_of` included, keeps the ordinary INSERT. In order: an elevated
  session is refused (`WFO01`); ADMISSION, re-checked in the database, by the workflow gate's
  arms: the row's recorded submitter, the submitter's operator (`epigraph_operator_of_author`), a
  delegate whose acting link (`epigraph_operator_actor`, after 107's link lock in shared mode)
  names either, a writer of the row's owner group (stamp and live membership), or, with
  `p_admin_client`, 237's admin-definer predicate (an active client record bound to the principal
  granting `claims:admin`); otherwise `WFO07` (42501); 370's `edge_write` scope once armed (its
  `AGS01` reaches the caller as written); SHAPE (`WFO08`, 22023): a public row in a real group that
  is the head of its lineage or has no `executes` edge in force (a planless row; one call carries
  its whole refill), existing public claims named once, properties keyed only `level` /
  `plan_index`, the attestation all or none; each INSERT binds `visibility = 'public'` and the
  plan's group, and a stored row that is not exactly that is refused `WFO09` (42501, loud); one
  `workflows.plan_member_write` `security_events` row per edge names the arm. The edges are
  attested at INSERT by the transport's key (ruling R-50): the digests and signatures are computed
  in Rust (`edge_signature::insert_plan_members_by_definer_conn`, behind
  `EdgeRepository::create_plan_members_by_definer_signed_conn` and its dedup probe) and bound as
  passed; `edge_writer_signing_ratchet` registers the function `CallerAttested`. A definer refusal
  is the caller's coded authority refusal (`PlanMemberRefused`: HTTP 403, MCP a denial), never a
  500. The generic edge tools never call it. Pinned by
  `epigraph-db/tests/workflow_add_plan_member_414.rs` (application role, each arm admitted and
  stamped with a verifying attestation; every caller without live authority refused `WFO07` with
  nothing written; the shape refusals; one write per membership; a planless older generation
  refilled once, then frozen) and, through the tools, `epigraph-api/tests/workflow_delegate_authority.rs`
  (including `AGS01` with scopes armed) and `workflow_pin_read_contract.rs` (the operator's and
  its delegate's refill of a planless public row). Undo: `docs/runbooks/414-undo.sql` (roll the
  binary back first; drops the function; edges it wrote stay their plan groups'). **Deploy
  order:** migrate, then the binary. **Validated on a throwaway database when
  written.**
- **415**: `belief_fold_provenance_marker` (backlog d96bf019; operator ruling 2026-12-08, option
  (b)). Ruling R-80 vacates a claim's cache only when the cache COULD HAVE FOLDED one of the
  inadmissible inputs it finds: before, any cached belief counted, so a group-private source wired
  onto a claim after its cache was written blanked a legitimate value at the next claim-wide
  recompute and told the claim's readers that a hidden input existed. Adds
  `claims.belief_folded_at timestamptz` (when the cache was last written) and
  `mass_functions.first_stored_at timestamptz NOT NULL` (when the row's key was first stored; not
  `created_at`, which the BBA upsert resets on an in-place rewrite), both with the default
  `now()` (catalog-only: every existing cache and BBA reads the migration time, so every existing
  input vacates exactly as before; the default is then dropped on `claims`). Two row triggers keep
  them, so no writer can forget either: `epigraph_stamp_belief_folded_at()` stamps
  `clock_timestamp()` on every INSERT that carries a cache and every UPDATE that CHANGES `belief`,
  `plausibility`, `pignistic_prob` (or the marker itself; a write of the same values is no new
  fold and moves nothing), NULL when all three are NULL after the write (a clear);
  it covers the owner's writer, the foreign-writer definers (267/367 cache, 114 clear) inside their
  own UPDATEs, BP apply, the CLI cache restore and any later writer. `epigraph_keep_first_stored_at()`
  lets `first_stored_at` only move earlier (a missing or future time on INSERT becomes `now()`). Both
  functions are SECURITY INVOKER on `pg_catalog, pg_temp`, EXECUTE revoked from PUBLIC. 392's
  operator-team column guard (`epigraph_operator_team_claim_guard`, AFTER UPDATE) is re-stated
  with `belief_folded_at` admitted beside the cache columns, or an evidence attach through an
  operator's team grant would be refused `OPW01`; 166's role-agent check fires before the stamp
  and is unchanged. The rule,
  read by `DerivationScopeRepository::cache_could_have_folded`: an input could have been folded iff
  `belief_folded_at IS NULL OR first_stored_at <= belief_folded_at`; a narrowing after the fold
  moves neither time, so R-80's guarantee holds. The factor backfill's `rewire_one` carries the
  deleted rows' earliest `first_stored_at` onto their successor; a restore from a row image takes
  the image's own time (or its `created_at` before 415). Pinned by
  `epigraph-engine/tests/belief_fold_marker_migration_415.rs` (backfill, writers, clamp, upsert,
  concurrent store), `epigraph-engine/tests/r80_vacate_only_a_cache_that_could_have_folded.rs`
  (the defect, the guarantee for each derivation source, the cascade oracle) and `epigraph-api/tests/bp_apply_stamps_belief_folded_at.rs`.
  Undo: `docs/runbooks/415-undo.sql` (roll the binary back first: it reads both columns).
  **Deploy order:** migrate, then the binary (an older binary runs unchanged beside the triggers).
  **Validated on a throwaway database when written.**
- **416**: `relation_registry` (backlog 0bd0d926, partial). Adds `public.relation_registry`, the SQL
  mirror of `epigraph_core::relation_registry::REGISTRY`: per edge relationship, its endpoint entity
  types (`domain_types`, `range_types`; NULL = not yet constrained), `moves_belief`, `prov_term`,
  `verb_event` and `enforced_on_write`. Seeded with 14 rows: the nine relations that move belief
  (the seven epistemic ones plus `informs` and `frame_validates`; unconstrained endpoints) and the structural verbs `generated`, `used`, `based_on`,
  `associated_with` and `tests_hypothesis` (belief-neutral; `used` and `based_on` are enforced on
  write by `POST /api/v1/edges` only, their one writer; no SQL reads the table yet). Two CHECKs: a verb never moves belief, and an enforced relation
  names both endpoint sets. The application role has SELECT only (077's default DML is revoked);
  the table has no tenancy columns and is outside 069's coverage. No function, trigger or policy.
  Pinned by `epigraph-db/tests/relation_registry_416.rs` (the table equals the Rust registry, every
  named type is in `entity_types`, `moves_belief` agrees with 386's
  `epigraph_relationship_moves_belief` in both directions, no belief-neutral relation mints a factor in
  `edge_to_factor_type`, the app role's privileges) and `app_role_table_lockdown.rs` (`NO_WRITE`).
  Undo: `docs/runbooks/416-undo.sql` (no binary reads the table; drop it in any order).
  **Validated on a throwaway database when written.**

- **417**: `candidate_state` (backlog d24e7189, part 1: claims and edges). Every claim and edge
  write was live at once (edge-slot BBA, factor mint, recompute enqueue), so nothing could be
  staged for review. Adds the enum `epigraph_candidate_state` (`candidate`, `committed`,
  `rejected`) and `candidate_state` (NOT NULL DEFAULT `committed`, catalog-only: every existing
  row and every writer stays committed), `candidate_decided_by`, `candidate_decided_at` and
  `candidate_reason` on `claims` and `edges`. `epigraph_candidate_state_guard()` (SECURITY
  INVOKER, BEFORE INSERT / UPDATE OF the four columns) is the state machine: an insert is
  committed or candidate with no decision or reason (`CND01`; a transaction that armed
  `epigraph.candidate_writes = 'on'` inserts candidates instead), the stamp is never written by
  hand and the reason only with a decision (`CND02`), a candidate is committed or rejected once
  (`CND03`), a decision needs a principal (`CND04`) and a rejection a reason (`CND05`); who and
  when are stamped from `epigraph_principal_id()` and `clock_timestamp()`. 386's
  `epigraph_enqueue_belief_recompute_edges()` is re-stated to count an edge only while it and its
  claim source are committed (`candidate_state` joins the UPDATE arm, so a commit queues the
  target). 262's mint moves verbatim into the definer `epigraph_mint_edge_factor(edges)` with a
  skip for a non-committed edge or claim endpoint; `auto_create_factor_from_edge()` keeps FCT01 and
  calls it, and `epigraph_mint_factors_on_candidate_commit()` (AFTER UPDATE WHEN candidate ->
  committed, on both tables) mints what the insert skipped. The engine's edge wire stores no BBA
  for a non-committed edge or source (`EdgeFactorOutcome::Candidate`); the review verbs are
  `epigraph_engine::candidate_review` (bulk commit / reject; a commit wires and refolds as the
  normal write does). Both preconditions pin the re-stated bodies by md5. No queue index (needs
  its own `-- no-transaction` file); observations, K4 requests and bundle members get the state
  when they land. Pinned by `epigraph-engine/tests/candidate_state_d24e7189.rs`.
  Undo: `docs/runbooks/417-undo.sql` (roll the binary back first: it reads `candidate_state` on
  every edge wire; the undo refuses while any candidate is staged).
  **Deploy order:** migrate, then the binary (an older binary writes committed rows only).
  **Validated on a throwaway database when written.**
- **418**: `workflow_outcome_report_metrics` (backlog 4a338576). A hierarchical outcome report
  recorded whether a run succeeded and what it said, but not what it cost, so two run cohorts of
  one workflow could not be compared on cost. Adds `workflow_outcome_reports.metrics jsonb NULL`
  (catalog-only, no rewrite) with the CHECK `workflow_outcome_reports_metrics_shape`: NULL or a
  flat object of non-negative numbers at most 4096 bytes long; a non-object, a non-number value
  (string, null, object, array) or a negative value is refused 23514 whatever the writer. The
  jsonpath is `strict` (lax mode unwraps `{"a":[1]}` to the `1`) and is evaluated only for an
  object (a strict wildcard on a non-object raises instead of answering false). A drift guard
  refuses a pre-existing `metrics` column. No grant or policy change: 221's SELECT, INSERT grant
  covers the column and row security is per row, so a report's metrics carry the report's
  tenancy (363); the application role has no UPDATE, so metrics are immutable. The transports
  (MCP `report_hierarchical_outcome`, REST hierarchical outcome) also bound key names
  (`^[a-z][a-z0-9_]{0,47}$`), at most 16 keys and values at most 1e12, and store `{}` as NULL.
  Pinned by `epigraph-db/tests/workflow_outcome_report_metrics_418.rs`.
  Undo: `docs/runbooks/418-undo.sql` (roll the binary back first: it writes and reads the column).
  **Deploy order:** migrate, then the binary (an older binary runs unchanged beside the column).
  **Validated on a throwaway database when written.**
- **420**: `claim_embeddings_spaces` (backlog 19eebcc5, step 2 of the per-space vector store in
  `docs/architecture/embedding-spaces.md`, option (a) of a5589fe9). Adds the registry
  `embedding_spaces` (id, unique name, provider `openai|jina|local`, model, dimension,
  `weights_hash` required exactly for a local provider, `retired_at`), seeded with the two spaces
  the existing columns hold (`openai-3-small-1536` for `claims.embedding`, `openai-3-large-3072`
  for `claims.embedding_3072`). A space is immutable except for one retirement (a BEFORE UPDATE
  trigger, 55000); the application role reads it and cannot change it. Adds the store
  `claim_embeddings(claim_id, space_id, vector)` (untyped `vector`, PK `(claim_id, space_id)`,
  claim FK `ON DELETE CASCADE`, space FK `RESTRICT`) with a partial HNSW index for the 1536 space
  (`(vector::vector(1536)) vector_cosine_ops WHERE space_id = <its id>`: a reader repeats the cast
  and predicate). A row guard (`epigraph_claim_embedding_guard`, definer) first refuses (42501,
  naming no state) a writer that is neither a maintenance session nor writes the claim's owner
  group (the rule `UPDATE claims SET embedding` keeps; the table's WITH CHECK judges the declared
  owner, which 070 then re-stamps), then refuses a row for a sealed claim (42501), a non-current claim, a retired space or a vector of another dimension
  (23514), and holds the claim row `FOR NO KEY UPDATE` (227's lock: a concurrent retirement waits,
  and two re-embeds of one claim beside an UPDATE of it queue instead of deadlocking; a writer
  that locks several claims takes them in `claim_id` order) and the space row `FOR SHARE`. Two DEFERRABLE
  INITIALLY DEFERRED constraint triggers refuse a COMMIT that retires (`claims.is_current` to
  false) or seals (`claim_encryption` insert) a claim that still has rows; since backlog a05fa2ba
  the retirement and seal paths delete them. Tier-A tenancy: the claim's tenancy is stamped on insert
  (070's require/inherit triggers, owner-immutable, role-agent check), RLS ENABLEd and FORCEd with
  the tenancy, owner-delete and 126 elevated-arm policies, a `tenancy_backfill_progress` row, and
  405's `epigraph_propagate_tenancy()` re-stated with `claim_embeddings` in its derived list (a
  re-own carries the rows). The API's boot check requires the two tenancy triggers once the row
  guard exists. The first writer is `embed_backfill --space` (a05fa2ba); the copy of the existing
  vectors, dual-write and the readers are later steps. Pinned by
  `epigraph-db/tests/claim_embeddings_migration_420.rs` and
  `epigraph-api/tests/tenancy_trigger_boot_refusal.rs`. Undo: `docs/runbooks/420-undo.sql` (roll
  the binary back below a05fa2ba's change first, whose retirement and seal paths fail without the
  table; refuses unless propagation holds 420's or 405's body; loses the store's rows, and the
  vectors of a local space are not recoverable). **Deploy order:** migrate, then the binary.
  **Validated on a throwaway database when written.**
- **421**: `provenance_log_tenancy` (backlog 95c3f4fc). `provenance_log` had no tenancy and no
  row security, so every application session read every row, including the patch payload of a
  patch to a group-private claim. Adds `owner_group_id`, `visibility` (062's tier-A shape and
  constraint names, NOT NULL, no default), `co_owner_group_id` (a co-owned edge's, else NULL) and
  `tenancy_basis` (`record` or `orphan`). The backfill copies each kind's record pair (`claim`,
  `evidence`, `trace`, `frame`, `edge` with its co-owner; `agent` from 405's `scope_group_id`,
  else public; `analysis` public, `analyses` having no tenancy) and classifies every row whose
  record is missing as an orphan, stamped (`group`, seed) so no application session reads it,
  reporting the counts per kind and basis (NOTICE); it refuses (PRV01) a migrator that cannot
  read every record. A BEFORE INSERT definer stamps the record's pair over any declaration (an
  orphan for a missing record, which the INSERT policy then refuses: no existence oracle), and
  six AFTER UPDATE follow triggers on `claims`, `evidence`, `reasoning_traces`, `frames`, `edges`
  and `agents` re-stamp a record's rows when its pair changes (catching propagation's own
  re-tenants). 001's `provenance_log_immutable` is replaced on this table by
  `epigraph_provenance_log_append_only` (every DELETE, and every UPDATE of a non-tenancy column,
  refused). Row security ENABLEd and FORCEd: read and insert on 077's edge predicate (owner and
  co-owner), update for maintenance and its definers only, 115's owner-delete rule and guard,
  126's refusal-only elevated arms. The revision-store columns the item also names (runs and
  requests) are NOT in this file. The API lists the table in its FORCE set and its boot check
  requires 421's seven triggers once its stamp or follow function exists; every API provenance
  writer records on a transaction stamped from the caller's viewer. Pinned by
  `epigraph-db/tests/provenance_log_tenancy.rs` and
  `epigraph-api/tests/tenancy_trigger_boot_refusal.rs`.
  Undo: `docs/runbooks/421-undo.sql` (roll the binary back first; run it before 405's undo).
  **Deploy order:** migrate, then the binary. **Locks:** the file takes SHARE ROW EXCLUSIVE on
  the six record tables and `groups`, then ACCESS EXCLUSIVE on `provenance_log`, up front and in
  the writers' order (a patch locks its claim, then the ledger), and holds them through the
  backfill: migrate in a write-quiet window; a lock not taken within its 3s `lock_timeout`
  aborts the file with nothing changed. **Validated on a throwaway database
  when written.**
- **422**: `hypothesis_bba_analysis_slot_and_promote_move` (backlog 4146768d). A hypothesis's
  belief was split: a second analysis by one agent replaced the first (both sat on the agent's
  unslotted key), and a promotion copied only the latest `hypothesis_assessment` row onto
  `research_validity`, leaving every other row on a frame no reader of a promoted hypothesis
  reads. Re-states 372's `mass_functions_slot_shape` with a fifth kind, `analysis` (`slot_id` =
  the analysed experiment result), so each analysed result is its own row and a re-analysis of
  one result replaces its row; the other kinds and shape rules are 372's.
  Adds `epigraph_promote_hypothesis_bbas(claim) RETURNS bigint`, SECURITY DEFINER on
  `pg_catalog, pg_temp`, owned by `epigraph_maintenance`, EXECUTE for `epigraph_app` (and the
  maintenance role) only: the BBA twin of 345's factor move. It moves every row of the claim on
  `hypothesis_assessment` to `research_validity` by an UPDATE of `frame_id` in place (id, owner
  group, visibility, author, slot, masses and retraction state kept; retracted rows move too).
  It refuses, moving nothing: BPB01 (42501) unless the session writes the claim; BPB02 (55000)
  unless the claim is `promoted`; BPB03 (P0002) when a frame is missing; BPB04 (23505) when a
  row would collide on `research_validity` (267's key or 372's one-live-unslotted index); 22004
  for a NULL claim. Registered with `epigraph-tenancy-backfill verify` (owner and app grant).
  No reader, policy or other grant changes; a BBA a writer left on `binary_truth` for a
  hypothesis before this change stays there (the `hypothesis_fold_census` binary reports it).
  Pinned by `epigraph-db/tests/hypothesis_bba_promote_definer_422.rs` and
  `epigraph-api/tests/hypothesis_one_fold.rs`. Undo: `docs/runbooks/422-undo.sql` (roll the
  binary back first; refuses while any `analysis` slot row exists; run it before
  `372-undo.sql`). **Deploy order:** migrate, then the binary (an older binary runs unchanged
  beside 422). **Validated on a throwaway database when written.**
- **423**: `external_identifiers` (backlog 16f30831, native-research-structure K9 part 1: the
  kinds that exist today). A record imported from another system (DOI, ORCID, at-uri, accession,
  remote EpiGraph id) had no enforced or resolvable external identity, so a re-import duplicated.
  A record's `properties.external` is an array of `{scheme, id, version?}`; the side table
  `external_identifiers(record_kind claim|edge|paper, record_id, scheme, external_id, version,
  record_group_id, is_current)` mirrors it (`record_group_id` is the record's `owner_group_id`,
  copied as the unique key's scope and named apart so no tier-A census reads it as a tenancy
  column), kept in step by the definer
  `epigraph_sync_external_identifiers()` (owned by `epigraph_maintenance`, `search_path =
  pg_catalog, pg_temp`) on AFTER INSERT / UPDATE OF properties, owner_group_id and the currency
  column (claims `is_current`, edges `valid_to`) / DELETE of `claims`, `edges` and `papers`, each
  trigger gated by a WHEN on `properties ? 'external'`. The edges UPDATE trigger has no column
  list and compares the final row instead: `edges_tenancy` (BEFORE UPDATE OF source_id,
  target_id) re-stamps `owner_group_id` on a re-point, which an `UPDATE OF owner_group_id`
  trigger would miss. The partial unique index
  `external_identifiers_current_key (record_group_id, scheme, external_id) WHERE is_current`
  holds one current record per identity per owner group, of any kind; a retired record keeps its
  row as the identity's lineage (a supersession retires first, which frees the identity for the
  successor). A scheme is lower-cased and must match `^[a-z][a-z0-9+.-]{0,63}$`; an id is
  trimmed and matched exactly as written (1 to 2048 characters; a DOI's case is significant); a
  malformed entry is refused 22023, a second current holder 23505 naming the identity and not its
  holder. Row security ENABLEd and FORCEd: a session reads a crosswalk row only when it can read
  the record (an EXISTS on the record's table under that table's row security), and writes are
  the definer's and the maintenance session's only; the application role holds SELECT. The
  readers: MCP `resolve_external_id` and its twin `GET /api/v1/resolve/external`, and
  `resolve_claim_id_prefix` gains `kind` (claim, edge, paper) with its twin
  `GET /api/v1/resolve/prefix`; a record the caller cannot read answers exactly like an unknown
  id. The repository's `import_claim_conn` gives import semantics (same identity and content: no
  op; changed content: supersede with lineage; a new identity: insert), under an advisory lock
  per identity. Not here: the kinds that do not exist yet (questions, observations, runs,
  research requests, artifacts, bundles), adapters calling the import, edge and paper import, and
  per-scheme normalisation. Pinned by `epigraph-db/tests/external_identifiers_423.rs` and
  `epigraph-api/tests/resolve_identifier_routes.rs`. Undo: `docs/runbooks/423-undo.sql` (roll
  the binary back first; loses only derived rows, re-derivable from `properties.external`).
  **Deploy notes:** the backfill copies every existing `properties.external` set-based (no
  no-op UPDATE, so no other trigger fires) and REFUSES the whole migration on one malformed
  entry (22023, with the count) or one pre-existing conflict (23505). Measure before deploying:
  `SELECT 'claims', count(*) FROM claims WHERE properties ? 'external' UNION ALL SELECT 'edges',
  count(*) FROM edges WHERE properties ? 'external' UNION ALL SELECT 'papers', count(*) FROM
  papers WHERE properties ? 'external';`, and, if any are nonzero, check them against the shape
  above. `CREATE TRIGGER` holds a SHARE ROW EXCLUSIVE lock on the three tables (writers wait,
  readers do not) until COMMIT, so the backfill's scan of each table runs under it; the file sets
  `lock_timeout = '3s'`. **Deploy order:** migrate, then the binary (an older binary runs
  unchanged beside the table; a 423 binary's resolve tool needs it). **Validated
  on a throwaway database when written.**
- **424**: `prompt_frame_conflict` (backlog 510d3fe3). The database runs neither zstd nor BLAKE3,
  so 388's registration stored the FIRST frame under a prompt-file key forever (`ON CONFLICT
  (blob_hash) DO NOTHING`, comparing only `raw_size`) and dropped every later frame unseen: a
  frame of the wrong text withheld that file from every history naming the key, and a later
  correct registration succeeded without anyone learning it. A byte comparison cannot decide it
  (zstd frames are not canonical). Adds `epigraph_agent_prompt_stored_frame(blob_hash, content)`
  (definer, owned by the maintenance role, executable by the identity attestor alone): the stored
  frame when it differs from the caller's, else NULL; 22023 for a malformed key or NULL frame. The
  comparison is no access limit (the read returns the frame stored under a key the caller names);
  that holds while the attestor is a single host with no SELECT on `agent_prompt_snapshots`.
  Re-states 388's `epigraph_register_agent_identity` (md5 precondition on 388's body, 55000
  otherwise; signature, result shape, owner and ACL unchanged): a document marked
  `frames_reconciled: true` (boolean, else 22023) whose frame differs from the stored one is
  refused `AID11` writing nothing; an unmarked one keeps the stored frame as before and records
  the conflict as one `agent.identity_prompt_frame_conflict` security event (`success = false`;
  each file, its key and both frames' SHA-256; in 161's reserved `agent.identity_` family, so only
  a definer writes one), once per identity, group folder and set of conflicting frames. `AgentIdentityRepository::register` reconciles: a stored
  frame that does not decode to its key refuses the registration before anything is written; one
  that does is re-sent byte for byte. Pinned by `epigraph-db/tests/prompt_frame_conflict.rs`.
  Undo: `docs/runbooks/424-undo.sql` (roll a reconciling binary back first; restores 388's body
  and drops the read). **Deploy order:** migrate, then the binary (a binary that reconciles needs
  424; writers that do not reconcile run unchanged on it). **Validated on a
  throwaway database when written.**
- **425**: `workflow_runs` (backlog e85a6d5f). A harness outside the host that pins workflow
  generations chained `find_workflow_hierarchical` and `get_workflow_plan` and then reported with
  nothing tying the report to the plan it read. Adds `workflow_runs` (`principal_id uuid NOT NULL`,
  `workflow_id` FK to `workflows` ON DELETE CASCADE, the locked `canonical_name` and `generation`
  copied from that row, `wfd1` the plan digest shown or NULL, `created_at`), written by MCP
  `start_workflow_run` on the caller-stamped transaction that read the plan. Adds `run_id uuid
  NULL` (no FK) to `workflow_outcome_reports` and `behavioral_executions`, and the UNIQUE partial
  index `workflow_outcome_reports_run_once` (a run has one outcome report; a second is refused as
  a state refusal). `report_hierarchical_outcome(run_id)` reads the run on the report's own
  transaction and refuses a report whose `workflow_id` is not the locked generation;
  `get_workflow_executions` shows `run_id` and the run's generation. Row security, FORCEd at
  creation, 380's shape: SELECT and INSERT admit only the session principal's own rows, INSERT
  only for a workflow the session reads (the run ROW is the starter's alone; the run id itself
  is visible to whoever reads the report's step rows, and only the starter can report under it); 126's three refusal-only elevated policies (class
  T-RUN); the application role holds SELECT and INSERT only; 166's `role_agent_write_check` is
  installed. No function added. Registered in `state.rs::FORCE_PROTECTED_SET`,
  `docs/runbooks/079-undo.sql`, `locked_decisions.rs`, `rls_enforcement.rs` (UPDATE and DELETE
  deliberately uncovered) and `elevation_arms_census.rs`. Pinned by
  `epigraph-db/tests/workflow_runs_425.rs` (posture, principal isolation, the live head, one report
  per run, the undo) and `epigraph-mcp/tests/workflow_run_lock.rs`. Undo:
  `docs/runbooks/425-undo.sql` (roll the binary back FIRST; drops the table, the index and both
  columns). **Deploy order:** migrate, then deploy the binary (it writes `run_id` on every
  hierarchical report row).
- **426**: `experiments_tenancy` (backlog 75d6dd3c, first slice of the NRS T1 umbrella).
  `experiments` and `experiment_results` had no tenancy and no row security, so every
  application session read every experiment's protocol and every result's measurements,
  a group-private hypothesis's included, and `epigraph_node_tenancy` met an `experiment` or
  `experiment_result` edge endpoint as ('public', world). Adds `owner_group_id` and
  `visibility` to both (062's tier-A shape and constraint names, NOT NULL, no default). The
  backfill gives each experiment its hypothesis claim's pair and each result its experiment's;
  it refuses (EXP01) a migrator that cannot read every row and (EXP02) any row it cannot derive.
  BEFORE INSERT definers stamp the parent's pair over any declaration (a missing parent is
  23503); AFTER UPDATE follows on `claims` and `experiments` re-stamp the children when the
  parent's pair changes; a row guard refuses re-pointing a row to another parent (EXP03) and a
  visibility change outside a privileged writer (EXP04); 115's owner guard is installed. Row
  security ENABLEd and FORCEd in 077's tier-A shape (read: public or a session group; write:
  a writable group), 115's owner-delete rule, 126's refusal-only elevated arms (class T-PLAN).
  `epigraph_node_tenancy` (405's body, md5-guarded) gains `experiment` and
  `experiment_result` arms, and a one-time re-meet (258 section 4's statement) narrows the
  existing edges with a group-private experiment or result endpoint (held when they would need
  three groups, skipped when an endpoint dangles; NOTICE with the counts). `entity_types`
  marks both types `columns`; 069's `experiments` `tenancy_exempt` row is deleted.
  `experiment_entities` is NOT changed (an instance-wide registry with no derivable owner; its
  class needs a ruling with `entities`), nor is `epigraph_propagate_tenancy`; an experiment's
  non-claim edges are not re-met when its hypothesis is later re-tenanted. Registered in
  `state.rs` (`FORCE_PROTECTED_SET` and the marker-gated `TENANCY_TRIGGERS_426` boot check),
  `docs/runbooks/079-undo.sql`, the tenancy ratchets, the tenancy backfill CLI's endpoint and
  definer registers, and the operator CLI's `tables::RunsFollow` census (without it every
  restrict, reown, regroup, hide or reverse batch over a hypothesis with an experiment rolls
  back). Pinned by `epigraph-db/tests/experiments_tenancy.rs`. Undo: `docs/runbooks/426-undo.sql`
  (roll the binary back FIRST; run it after 470's undo, whose triggers name its columns, and
  before 405's undo, since it restores 405's oracle body).
  Before deploying, measure the live schema of both tables (023 was applied out of band) and
  the count of rows whose parent is missing. **Deploy order:** migrate, then the binary (an
  older operator binary refuses batches over hypotheses with experiments). **Validated
  on a throwaway database when written.**
- **429**: `external_identifiers_definer_guard` (backlog 8d65c171). Under an owner that is not a
  member of `epigraph_maintenance` (a tenancy backfill re-own under the wrong owner), 423's
  `epigraph_sync_external_identifiers` was refused 42501 on every write of a declared record, but
  its DELETE half matched no row of the FORCEd `external_identifiers` and raised nothing: a record
  deleted, or updated to declare no identity (key removed, `null`, `[]`), committed with its
  crosswalk rows left behind, still holding the identity's key in the owner group. Re-states the
  function (md5 precondition on 423's body, 55000 otherwise; owner and ACL unchanged) with one
  guard before any branch: while row security applies to the owner on the crosswalk and neither
  `epigraph_bypass()` nor `epigraph_definer_bypass()` admits the session, the trigger refuses
  42501 naming the function and its owner (never the record). A superuser or BYPASSRLS owner (423's
  path when the maintenance role is absent) and the maintenance owner run as before. Pinned by
  `epigraph-db/tests/external_identifiers_definer_429.rs` (a non-member owner holding every grant
  is refused on a DELETE and on both declaration-dropping UPDATEs, the crosswalk unchanged; the
  maintenance, superuser and BYPASSRLS owners still clear the rows; the precondition; the undo).
  Undo: `docs/runbooks/429-undo.sql` (restores 423's body; md5 precondition, 55000 on a later
  re-statement). **Deploy order:** migrate, then any binary (no binary depends on it).
  **Validated on a throwaway database when written.**
- **430**: `owner_group_control_guards` (umbrella backlog 2e2c3ec3: control follows the owner
  group, the writer is credited). Re-states two definers, each md5-gated on its current body
  (55000 over any other). `epigraph_share_claims_with_team` (406's body): the author arm
  (`claims.agent_id = caller` or a live admin of the home group, `refused_not_author`) becomes a
  live writer or admin of the home group, which `refused_not_private` already requires to own the
  claim (`refused_not_writer`): a writer shares a claim another member wrote, and an author with
  no write membership of the group is refused. `refused_not_human`, `refused_not_private`,
  `refused_sealed`, `refused_not_team_writer`, the 370 door, the moves and re-meets and 406's
  paper widening are unchanged; the audit row keeps `migration` 354.
  `epigraph_reown_legacy_edges_to_signer` (253's body): arm (d) excludes every attested `signing`
  key holder that signed an edge, whatever claims it is credited with (it used to skip a holder
  credited with any claim); the audit key `signing_key_no_claim` is renamed `signing_key_holder`.
  No row is rewritten; `epigraph_narrow_claims` (396) is not changed. Pinned by
  `epigraph-db/tests/owner_group_control_guards.rs` (the share arms on the app role, the reown
  exclusion, both preconditions, the undo). Undo: `docs/runbooks/430-undo.sql` (re-states 406's
  and 253's bodies; guarded; run it before 406-undo or the unguarded 253-undo). **Deploy order:**
  either; the binary built with it words both outcome names.
- **431**: `team_authority_read` (backlog 2e2c3ec3, ownership P1b). A host scheduler that follows
  a workflow lineage checks that each new item's writer is a live member of the owning team, and
  nothing answered that to a caller other than the member itself (236 and 346 bind the membership
  reads to the session principal). Adds `team_authority_readers`, a maintenance-only registry in
  149's `author_binding_clients` shape (one live row per active `service` OAuth client's pinned
  agent, a reason, revoke only and final, no DELETE, guard and audit triggers, `platform.` events),
  its two maintenance-only definers `epigraph_register_team_authority_reader(uuid, text)` and
  `epigraph_revoke_team_authority_reader(uuid, text)`, and the read
  `epigraph_team_authority(p_group uuid, p_agent uuid) RETURNS TABLE (role text, live_operator
  uuid)`: maintenance-owned SECURITY DEFINER, `search_path = pg_catalog, pg_temp`, EXECUTE to the
  application role only. It answers one pair per call (no listing), only to a live registry
  reader (re-checked at every call: client active, still `service`, the agent's only non-revoked
  client, no operator link, not a human operator, not a system agent) or a live admin of
  `p_group`. `role` is the highest live role from 236's `epigraph_live_memberships_unbound`
  (role-derived members included) or `none`; `live_operator` is `epigraph_human_of(agent, true)`
  for a member only (NULL for a human and for every non-member). A refused call RETURNS
  `('refused', NULL)` instead of raising, so its audit row commits: every call writes ONE
  `security_events` row `team_authority.read` naming the caller as `agent_id`. The new RESTRICTIVE
  INSERT policy `security_events_team_authority_privileged` reserves the `team_authority.` prefix
  (trimmed, case-folded) to a privileged session or maintenance-owned frame at `created_at =
  now()` (255's shape). No row is seeded and no existing body changes. Pinned by
  `epigraph-db/tests/team_authority_read_431.rs` and `epigraph-api/tests/group_authority_route.rs`.
  Undo: `docs/runbooks/431-undo.sql` (roll the binary back first). **Deploy order:** migrate, then
  deploy the binary (its route calls the read), then register the resolver's client.
- **432**: `supersede_act_source_is_the_retirer` (backlog 29e5a7dc, the REMAINING of 5fb527c4).
  Re-bodies 391's `epigraph_edges_authored_source_guard()` (one `CREATE OR REPLACE`, signature
  unchanged, so both 391 triggers keep firing it; md5-gated on 391's `prosrc`
  `761d5fdc1b78f6018c709ff587b60940`, refused 55000 over any other body, a re-run included). Two
  deltas. First, arms (b) (the principal itself) and (c) (an agent it operates) no longer admit an
  act-marked edge (`properties ? 'supersede_act'`), as arm (d) already did not, so on an
  application session every act edge is judged by arm (e) alone. Second, in arm (e), a
  supersession's act edge: besides 391's conditions, the predecessor's
  typed retirement record must have been written in THIS transaction (`p.retired_at = now()`)
  and name the edge's source as its retirer (`p.retired_by = NEW.source_id`). 398's guard stamps
  both on an application session from the borrow's caller (since 440 the one 439's record names;
  before it, the transaction-local setting 389 introduced) or else the principal, and the
  supersede act writes the
  record (`retired_kind = 'revision'`) in its retiring statement, so every application act path
  (the caller's own stamp, and the MCP `claims:admin` borrow, which names its caller) writes its
  act edge from the recorded retirer. What it guarantees: on an application session a supersede
  act edge is written only from the agent the database recorded as the predecessor's retirer in
  that transaction. A second act edge from a third agent, from the stamped principal on the
  borrow, or from an agent the principal operates is refused; so is an act edge onto another
  agent's successor in a later transaction, and one onto a second successor of a claim retired
  earlier. A predecessor retired with no typed record (`retired_by` NULL) admits no act edge.
  Every other arm, AUT02 (42501) and the function's shape are 391's; arm (a) still admits the
  custodial supersede on the maintenance session. **Known limit (closed by 440):** the
  recorded retirer is only as trustworthy as the borrow setting 398 reads, a custom setting any
  holder of the application DSN can set. A session that sets it to some agent around its retiring
  UPDATE of a claim it writes and clears it before inserting the successor has that agent recorded
  as the retirer, is never bound to it by 389 (the successor is inserted as itself, and the agent
  needs no membership), and then writes the act edge from it, which arm (e) admits. So an
  application-DSN holder can still credit an arbitrary agent with a supersession; closing that
  needs 398's `retired_by` and arm (e) to read a definer-recorded borrow actor, which is what
  440 does. A later re-body of this function gates on 432's `prosrc` md5
  `411aa3196f72ea6ba991de0db94ea8c2`.
  Existing rows are untouched; to measure act edges written before 432 that it would have
  refused: `SELECT count(*) FROM edges e JOIN claims s ON s.id = e.target_id JOIN claims p ON
  p.id = s.supersedes WHERE e.relationship = 'AUTHORED' AND e.source_type = 'agent' AND
  e.properties->>'supersede_act' = 'supersede_claim' AND p.retired_by IS NOT NULL AND
  e.source_id <> p.retired_by` (a NULL `retired_by` is a predecessor retired before the act
  wrote its record). Pinned by
  `epigraph-db/tests/authored_source_guard.rs` (an unborrowed act naming another actor, the
  third agent's edge in a legitimate act, an earlier retirer's edge onto a second successor, the
  borrow's caller admitted, the stamped principal's and an operated agent's act edges refused, a
  principal's act edge onto another agent's successor refused, the precondition over a foreign
  body and a re-run, the undo twice and its refusal over a later body);
  `supersede_borrow_binds_the_caller.rs` pins the unborrowed refusal as AUT02, not a binding
  refusal. Undo: `docs/runbooks/432-undo.sql` (restores 391's body; md5-gated on 432's or 391's
  body, refused 55000 over a later re-body, so undo that first; run it before `391-undo.sql`). **Deploy order:** binary first. Apply 432 only while every running API and MCP
  binary includes #1323 "feat(db): write the typed retirement record on every retire path" (before
  it the supersede act wrote no record, so `retired_by` is NULL and 432 refuses every supersede).
  Pre-check, must be 0: `SELECT count(*) FROM edges e JOIN claims s ON s.id = e.target_id JOIN
  claims p ON p.id = s.supersedes WHERE e.relationship = 'AUTHORED' AND e.source_type = 'agent'
  AND e.properties->>'supersede_act' = 'supersede_claim' AND p.retired_by IS NULL AND
  e.created_at > <the last binary deploy>`. **Validated on a throwaway
  database when written.**
- **433**: `claim_versions` is frozen history. Its only writer was the HTTP supersede route,
  which added a successor snapshot (`created_by` = the acting agent) under a SAVEPOINT; the MCP
  supersede and every other act wrote none, and the act's `AUTHORED` edge onto the successor
  (written from the act's `SupersedeActor`; 391's arm (e) admits it on the application's
  reservation of the `supersede_act` key, not on a source check, the gap 5fb527c4 keeps open)
  plus the predecessor's `retired_by` (398, the session principal) already record the actor on
  every transport. The version row's `created_by` was an application-supplied value too, so the
  freeze loses no database-vouched record.
  Adds `epigraph_claim_versions_frozen()` (SECURITY INVOKER, search_path pinned, EXECUTE revoked
  from PUBLIC) and the `BEFORE INSERT` trigger `claim_versions_frozen`: a privileged session
  (`epigraph_bypass()`) or a maintenance-owned definer frame (`epigraph_definer_bypass()`, 391's
  precedent) is admitted, anything else refused `CVF01` (42501; registered in
  `refusal_codes.rs::REGISTRY` as an authority guard). Revokes INSERT on the table from
  `epigraph_app` (guarded on the role); SELECT and UPDATE stay. The privilege check runs before
  the trigger, so while the REVOKE holds an application INSERT is refused `permission denied`;
  the trigger is the durable guard should a later blanket grant restore INSERT. UPDATEs (seal and
  unseal, tenancy propagation, the operator re-own, regroup and restrict) and existing rows are
  untouched. The supersede route no longer writes the row, and `ClaimVersionRepository` keeps
  only `list_by_claim`. Pinned by `epigraph-db/tests/claim_versions_frozen.rs` (both layers, the
  privileged arms, readability under row security, the UPDATEs, the undo) and
  `epigraph-api/tests/own_claim_authority_http.rs`. Undo: `docs/runbooks/433-undo.sql` (drops the
  trigger and function, re-grants INSERT; md5 precondition on 433's body). **Deploy order:**
  either. A binary from before 433 has its version INSERT refused inside its savepoint (a logged
  warning) and the supersession still commits.
- **434**: `drop_claims_role_agent_author_arm` (ownership program, backlog 2e2c3ec3, unit R3).
  166's row trigger `claims_role_agent_author` (BEFORE UPDATE OR DELETE on `claims`) ran
  `epigraph_role_agent_write_check()` on the claim's AUTHOR whoever was stamped, so while a role
  had no live holder every claim credited to one of its attached agents was frozen for EVERY
  application principal: the owner group's writers could not correct, relabel, retire or delete
  it. Per an operator ruling (control follows the owner group; the writer is the author), drops
  that trigger and nothing else. KEPT: the function itself (not re-bodied; shared by the FOR EACH
  STATEMENT `role_agent_write_check` on every app-writable table, `claims` included, which still
  refuses the ACTING attached agent ROL01 in its gap), and the operator-binding path's author
  check on an INSERT, a re-open and a re-attribution. Precondition: a trigger of that name that
  does not execute 166's function is refused (55000); postcondition: the statement arm on
  `claims` must still be installed (55000). `docs/tenancy/authority-snapshot.txt` loses the
  `trigger | claims | claims_role_agent_author` line. Pinned by
  `epigraph-db/tests/role_attached_agents.rs` (another owner-group writer edits, relabels,
  retires and deletes a gap role agent's claim; the agent itself is still refused ROL01; the
  undo). `DROP TRIGGER` holds an ACCESS EXCLUSIVE lock on `claims` until COMMIT; the file sets
  `lock_timeout = '3s'` (a busy table fails the migration fast; re-run it). Undo:
  `docs/runbooks/434-undo.sql` (re-creates 166's trigger verbatim; run it before
  `166-undo.sql`). **Deploy order:** migrate only; no binary depends on it.
- **435**: `workflow_owner_group_definers` (backlog ee290133 under the ownership umbrella
  2e2c3ec3: teams own, writers get credit). Re-bodies the two plan-membership definers so the
  database agrees with the workflow authority gate, which now admits by the plan's OWNER GROUP
  alone (an edit needs a live writer of it, a retirement a live admin) or the audited
  `claims:admin` arm; the recorded submitter is provenance and grants nothing.
  414's `epigraph_add_plan_member` drops the submitter, operator and delegate arms and keeps the
  owner-group writer arm and the audited `claims:admin` arm (`p_admin_client`); the submitter is
  still read for the audit row. 364's `epigraph_retire_plan_members(uuid, uuid[])` (delete_step)
  admits a privileged session or a live ADMIN of the row's owner group on a stamp that writes it,
  and drops the writer-of-the-row's-group and per-edge owner/co-owner writer arms. Refusals stay
  WFO07 / WFO05 (42501). Signatures, owners and grants unchanged. GUARD: each re-statement runs
  only over the 414 / 364 body (md5 of `prosrc`) and fails 55000 otherwise. Pinned by
  `epigraph-db/tests/workflow_plan_member_owner_group_435.rs` (a non-writer submitter refused;
  a writer refused the retirement and an admin admitted; one md5-precondition test per re-body;
  the undo), with `workflow_add_plan_member_414.rs` and `workflow_retired_at_364.rs` re-pinned.
  Undo: `docs/runbooks/435-undo.sql` (roll the binary back FIRST; re-states 414's and 364's
  bodies). **Precondition:** the re-home of public workflows owned by personal groups to their
  teams, by lineage (backlog ae0e49cb), runs before this migration or its binary deploys.
  **Deploy order:** migrate, then deploy the binary. Only add_step and delete_step reach these
  definers, so a pre-435 binary on a 435 database refuses a submitter-only caller there (nothing
  written) but still admits it to evolve_step, new generations and link_alternative until the
  binary is deployed.
- **438**: `corroborated_source_guard` (backlog 99569e93). `agent -CORROBORATED-> claim` records
  that an agent re-asserted a claim without writing it, and only the re-assertion acts write it (an
  MCP dedup hit, a novelty-gate attach, an author's `POST /api/v1/claims` re-submit); the generic
  edge writers and the ingests refuse the name in any spelling (COR01). This is the database half.
  A SECURITY INVOKER trigger function of its own, `epigraph_edges_corroborated_source_guard()`
  (`pg_catalog, pg_temp`, EXECUTE revoked from PUBLIC, not re-owned: 391's shape, and 391's guard is
  not re-stated), on `edges_corroborated_source_guard` (`BEFORE INSERT`) and
  `edges_corroborated_source_guard_update` (an UPDATE that changes an endpoint or the relationship),
  both keyed by WHEN on `upper(relationship) = 'CORROBORATED'`. A STAMPED session writes the edge
  only from its own principal (an agent) onto a claim, spelled `CORROBORATED`, and the stamp is
  judged before the login, so a stamped privileged login is held to the same rule; an UNSTAMPED
  session writes it only when privileged (`epigraph_bypass()`). Anything else is `COR02` (42501;
  `refusal_codes.rs`, `Answer::Guard(Authority)`), naming the principal and the edge's source,
  relationship and endpoint types, never the target's id. 391's
  operated-agent and claim-author arms are absent: every act stamps the agent it credits. Retracting
  an edge or putting it back in force, its `properties`, signature and tenancy are never judged, and the supersede, dedup
  and merge cascades leave an agent's CORROBORATED edge where it is. **Residual:** the database
  cannot see that a re-assertion happened, and accepts no session setting as proof of one, so a
  principal can still write its OWN edge by raw SQL with no submission beside it (it names its true
  writer, carries no belief and gives no control). Also adds the `CORROBORATED` row to
  `relation_registry` (agent -> claim, belief-neutral verb, endpoint types enforced), equal to the
  Rust `REGISTRY`; no writer reads the registry as an allow-list. **No backfill**: re-assertions
  recorded as `AUTHORED` before the verb existed stay as they are. Pinned by
  `epigraph-db/tests/corroborated_source_guard.rs` (each refusal on the application role, the
  maintenance role and a superuser login; the update half and its controls; the residual; the undo
  twice), `relation_registry_416.rs`, and the acts on the application role by
  `epigraph-mcp/tests/novelty_gate_corroboration_app_role.rs` and
  `epigraph-api/tests/claim_routes_bind_the_caller.rs`. **Predeploy check** (the guard judges writes
  only; this measures what is there): `SELECT relationship, source_type, target_type, count(*) FROM
  edges WHERE upper(relationship) = 'CORROBORATED' GROUP BY 1, 2, 3`. Undo:
  `docs/runbooks/438-undo.sql`. **Deploy order:** either order with the binary, after the release
  that introduces the verb. **Validated on a throwaway
  database when written.**
- **439**: `admin_borrow_recorded_arm` (backlog 96c04e99 part and 09c2f9d0 part 1, under the
  ownership umbrella 2e2c3ec3: teams own, writers get credit). The MCP server's `claims:admin`
  borrow (a supersede, retract or dedup act on a transaction stamped as the server's own agent)
  is RECORDED, and the recorded borrow credits the calling admin across humans; nothing
  unrecorded does. (a) `system_agents_role_known` gains 'mcp-server' (148's registry, unchanged
  otherwise). (b) `admin_borrow_acts (txid, claim, caller, server_agent, client_id,
  recorded_at)`, keyed (txid, claim), FORCEd with privileged policies only (356's posture); the
  application role holds no privilege on it. (c) `epigraph_record_admin_borrow(p_caller,
  p_client_id, p_claim)`, maintenance-owned SECURITY DEFINER, EXECUTE to `epigraph_app`:
  refuses ABR01 (22004) a NULL argument, ABR02 (42501) unless the session principal is the
  registered 'mcp-server' agent (no bypass or superuser arm), ADM02 (42501) unless the client
  is an active `oauth_clients` row bound to the caller granting `claims:admin`; then writes one
  `security_events` row 'claims.admin_borrow' and the record, on `txid_current()`. A
  RESTRICTIVE insert policy reserves that event type to the definer and a privileged session.
  (d) 389's `epigraph_claims_require_operator_binding()` re-stated: a record for
  (txid_current(), NEW.supersedes) whose server agent is the session principal makes its
  caller the writer, and a successor credited to that caller keeps the bound-author check
  (OPL01), the caller's declared claim_write scope (AGS01) and, armed, its role-holder rule
  (ROL01), and is relieved only of the membership test of the caller's writer scope (OPL02); and 185's inherited-successor relief is
  REMOVED (a writer that is not the author always meets `epigraph_require_attributable`; a
  privileged session's custodial revision is unchanged). 389's `epigraph.borrow_actor_id`
  setting stays (440 retires it). (e) 398's `epigraph_record_cascade_deferral`
  re-stated: a non-privileged supersede, dedup or retraction deferral may name the caller of a
  borrow recorded for its own subject, on its own transaction, under its own session principal,
  as well as the session principal; anyone else is still CX02, so the deferred cascade and its
  replay name the calling admin and not the lending server agent. GUARD: runs only over 389's
  body (md5 of `prosrc` 9c575e0cd939487c9d866b234c962868), 398's deferral definer (md5
  7199c3168a4bcd884ac9edaeecb3fc82) and 208's CHECK, and fails 55000 otherwise.
  Pinned by `epigraph-db/tests/admin_borrow_recorded_arm.rs` (the cross-human recorded borrow
  lands with one audit row; a setting-only borrow, a record of another claim or of an earlier
  transaction, and a record of another caller are refused OPL02; an unbound admin OPL01; the
  inherited successor of another human's writer OPL02; the author and a custodial revision
  land; the application role cannot touch the record or forge its audit row; the recorder's
  refusals on the application role AND the superuser harness; the deferral that names only its
  own transaction's recorded caller; the md5 preconditions, the undo and its refusal over a
  later body of either function). The binary records
  every borrow in `begin_claim_act`, and the further sources of a batch in `mark_duplicates_onto`
  (`crates/epigraph-mcp/src/tools/supersede.rs`). Undo: `docs/runbooks/439-undo.sql` (roll
  the binary back FIRST; restores 389's and 398's bodies, drops the recorder, the table and the policy, and
  narrows the CHECK only while no 'mcp-server' row exists; refuses 55000 over a later body of either function; run it before `398-undo.sql` and `389-undo.sql`). **Deploy order:** (1) the ownership
  P3 binary is live; (2) measure the inherited-shape successors a non-author wrote in the last
  30 days (must be 0); (3) migrate; (4) an OPERATOR registers the HTTP MCP server's own agent
  on the maintenance DSN: `epigraph-operator register-system-agent --role mcp-server --agent
  <id> --key-not-legacy-ok --reason TEXT --apply` (no migration names an agent); (5) deploy
  the binary. Until step 4 every borrow is refused ABR02 and writes nothing. A build that also
  holds 440 applies both at step 3: see `docs/deploy.md`, "Releasing 439 and 440".
- **440**: `borrow_caller_is_only_the_record` (backlog 96c04e99, 5fb527c4 and the borrow half of
  29e5a7dc). No value a session can set for itself names the caller of a `claims:admin` borrow:
  389's `epigraph.borrow_actor_id` has no reader left, and 439's `admin_borrow_acts` record is
  the only source. (a) `epigraph_admin_borrow_caller(p_claim) RETURNS uuid`, maintenance-owned
  SECURITY DEFINER, EXECUTE to `epigraph_app`, revoked from PUBLIC: the caller recorded for this
  claim, in this transaction, under this session principal, or NULL (439's trigger predicate; the
  application role holds no privilege on the table, and the two guards below are SECURITY
  INVOKER). (b) 439's `epigraph_claims_require_operator_binding()` loses the block that read the
  setting: the writer is the session principal or the recorded caller. (c) 398's
  `epigraph_claims_retirement_record_guard()` stamps `retired_by` with the recorded caller for the
  retired claim, else the principal. (d) 432's `epigraph_edges_authored_source_guard()`, arm (e):
  the act edge is from the recorded retirer AND from the recorded caller of the borrow the session
  is in, else its principal, which closes 432's KNOWN LIMIT (the setting toggled around the
  retiring statement). Not keyed on the login: on a privileged session, which 398 and 391 do not
  judge, the application's retiring statements read the same reader. GUARD: runs only over the
  three bodies named (md5 of `prosrc` fd2cf2d66fc80c82bad7c9e881c67c65,
  649d78efd1aab31af59f2369e75f753a, 411aa3196f72ea6ba991de0db94ea8c2), and fails 55000 otherwise.
  NOT CLAIMED: the principal is itself a stamp the application DSN's holder sets; the recorder's
  live-grant check and audit row are the boundary there, as at 439. Pinned by
  `epigraph-db/tests/borrow_is_only_the_record.rs` (the setting set by hand on the application
  role, the maintenance role and the superuser changes nothing; the toggle forge is AUT02; the
  record names the retirer on every retiring act; no function in the database and no source file
  names the setting; the md5 preconditions and the undo). Undo: `docs/runbooks/440-undo.sql`
  (roll the binaries back FIRST, but an HTTP MCP server that does not record its borrows starts
  only after it has run; run it before `439-undo.sql`, `432-undo.sql`, `398-undo.sql` and
  `389-undo.sql`; it refuses over a later body of any of the three). **Deploy order:** (1) 439 is
  applied, the server agent registered, and the binary that records every borrow live, or, when
  one build holds both migrations (the migrator applies both in one run), every HTTP MCP server
  stopped until step 4 and the agent registered after migrating (`docs/deploy.md`, "Releasing 439
  and 440"); (2) migrate; (3) check the reader's owner (`epigraph-tenancy-backfill verify`): under another owner
  a borrowed supersede is refused AUT02 but a borrowed retraction or dedup silently records the
  server agent; (4) deploy the binary built with 440, whose every retirement fails 42883 before
  step 2. **Validated on a throwaway
  database when written.**
- **442**: `experiment_entities_maintenance_only` (backlog 15fc940e, part of 75d6dd3c). The entity
  registry of 001's experiment family has no claim, parent or agent, so no owner can be derived for
  a row, and 426 left it unclassified with no row security: any application session could read every
  name in it. Nothing reads or writes it, so it is MAINTENANCE-ONLY: ENABLE and FORCE row security
  with one bypass-only policy, `experiment_entities_bypass_only` (078's `rls_canary` shape; the
  maintenance role is not BYPASSRLS, so it needs the policy). The application role keeps SELECT and
  reads zero rows; no grant, column, row or `tenancy_exempt` entry changes. Mentions and triples
  (claim tenancy, 062) can still name an entity: foreign-key checks do not consult row security.
  `entities` is NOT changed and stays unclassified. Registered in `state.rs`
  (`FORCE_PROTECTED_SET`), `docs/runbooks/079-undo.sql` and the row-security ratchets. Pinned by
  `epigraph-db/tests/experiment_entities_maintenance_only_442.rs`. Undo:
  `docs/runbooks/442-undo.sql` (roll the binary back FIRST). **Deploy order:** migrate before, or
  with, the binary, which refuses to serve where the table is not FORCEd; an older binary is
  unaffected. **Validated on a throwaway
  database when written.**
- **445**: `seal_theme_record_maintenance_only` (backlog ab53f23d). A privatization seal records the
  themes it took a member out of in one unattributed `security_events` row of type
  `privatization.seal_themes_touched`, for the maintenance relabel. An instance admin's session read
  it (129's admin arm, and 126's elevated arm once elevated), and the seal routes require an instance
  admin, so the sealing actor read it; and any session could write one. Adds two RESTRICTIVE
  policies on `security_events` and re-states none: `security_events_seal_themes_read` (SELECT of
  this type needs `epigraph_bypass()`, the maintenance session; no definer arm, as no definer reads
  it) and `security_events_seal_themes_privileged` (INSERT needs the maintenance session or a
  maintenance-owned definer frame). The type is matched whole, ignoring case and surrounding blanks;
  the rest of the `privatization.` prefix is not reserved. There is no `created_at = now()` conjunct:
  the seal stamps the record with the time it was written. Pinned by
  `epigraph-db/tests/seal_side_channels.rs` (the sealing admin, the forged inserts, the seal and the
  read as the maintenance role, the undo) and `elevated_arms.rs` (an elevated custodian). Undo:
  `docs/runbooks/445-undo.sql`. **Deploy order:** either order with the binary. Policy DDL under
  `lock_timeout = '3s'` (a busy table fails the migration fast; re-run it). **Validated on a throwaway
  database when written.**
- **446**: `retirement_record_integrity` (backlog de65d02f, partial). The database half of 398's
  typed retirement record. **(1)** `claims_retired_into_idx`, partial on `retired_into IS NOT
  NULL`. **(2)** `claims_retired_into_fkey` (`retired_into` -> `claims.id`, NO ACTION like
  `claims_supersedes_fkey`, DEFERRABLE INITIALLY DEFERRED, validated here): a claim something was
  retired into (a successor, a canonical, a merged or a retracting claim) can no longer be hard
  deleted from under it (23503 at COMMIT); delete both in one transaction. **(3)**
  `epigraph_claims_retirement_record_integrity()` (SECURITY INVOKER, `pg_catalog, pg_temp`, EXECUTE
  revoked from PUBLIC) on `claims_retirement_record_integrity_insert` / `_update`: a claim current
  after the statement carries no record (`SR04`, 55000); a reopen that leaves the record has it
  cleared; a non-privileged session does not change or clear the record of an already retired claim
  (`SR02`, 42501) except to point a revision at its successor in the transaction that retired it,
  and does not reopen a retraction (`SR02`). 398's guard is not re-stated. **(4)**
  `epigraph_claims_reopen_audit()` (SECURITY DEFINER, `epigraph_maintenance`, EXECUTE revoked from
  PUBLIC) on `claims_retirement_record_reopen_audit`, AFTER UPDATE: every reopen of a retired claim
  keeps the prior record in one `claim.reopen.transitional` `security_events` row, however the
  statement treats the record. **(5)** `security_events_claim_reopen_privileged` (RESTRICTIVE
  INSERT): that event type is the definer's or a maintenance session's, dated at its insert.
  Existing rows are not judged, and the pointer's shape by kind is not enforced yet. Pinned by
  `epigraph-db/tests/retirement_record_integrity_446.rs`. **Predeploy check** (must be 0, else 446
  refuses 55000 and changes nothing): `SELECT count(*) FROM claims c WHERE c.retired_into IS NOT
  NULL AND NOT EXISTS (SELECT 1 FROM claims k WHERE k.id = c.retired_into)`, on a login that reads
  every claim (446 refuses 42501 on one that does not). **Locks:** `claims` up to SHARE ROW EXCLUSIVE
  (writes wait, reads do not) from the index build to COMMIT; build the index first with the
  header's `CREATE INDEX CONCURRENTLY` to keep the table scan out of it. `security_events` ACCESS
  EXCLUSIVE for the last statement. Steps: `docs/runbooks/446-deploy.md`; undo:
  `docs/runbooks/446-undo.sql` (before 398's). **Deploy order:** either order with the binary.
  **Validated on a throwaway
  database when written.**
- **447**: `definers_pg_catalog_path_sweep` (backlog 368ce622, after 190's, 224's and 352's
  families). Pins the 165 SECURITY DEFINER functions whose bodies already name every public
  relation, type and function as `public.<name>` to `SET search_path = pg_catalog, pg_temp` (172's
  form), from `public, pg_temp` (150) or `pg_catalog, public, pg_temp` (15). `ALTER FUNCTION`
  only: no body, owner, ACL, volatility or other setting moves
  (`epigraph_unretract_mass_function` keeps its `epigraph.mf_unretract_id`). On the old path an
  unqualified built-in call resolves over `public` too, so a
  `public.jsonb_build_object(text, text, text, uuid, text, name)` decided what the
  `operator.human_registered` audit row records, as the definer's owner. A precondition checks the
  md5 of every body and the path it has (55000, nothing changed, over anything else), because the
  new path is right only over the body that was scanned. `PUBLIC_PATH_REGISTER` keeps 14
  (`HIGH_WATER` 179 -> 14). Five need their body changed first: `epigraph_foreign_belief_cache`
  names three tables unqualified, `epigraph_inherit_tenancy_stmt` and
  `epigraph_propagate_tenancy` build `UPDATE %I` from a bare table name, and
  `epigraph_attach_agent_to_role` and `epigraph_register_agent_identity` render a `regclass` as
  text. The other nine are re-stated by other work: 447's header lists them. **A later migration
  that re-states one of the 165 writes `SET search_path = pg_catalog, pg_temp`** (`CREATE OR
  REPLACE` replaces the path). Pinned by `epigraph-db/tests/definer_search_path_ratchet.rs`
  (`the_447_sweep_pins_only_bodies_that_do_not_depend_on_public`,
  `migration_447_changes_only_the_listed_paths`, `migration_447_refuses_another_body_or_path`,
  `the_447_undo_restores_each_old_path`,
  `the_human_operator_audit_ignores_a_public_overload_from_447`,
  `every_sql_definer_off_public_validates_on_its_pinned_path`). **Measure first:**
  `docs/runbooks/447-precheck.sql` (read-only) returns one row per function 447 would refuse;
  expect none. Undo: `docs/runbooks/447-undo.sql` (each function on its own old path; md5-guarded,
  idempotent). Run 447-undo before 271-undo: 271-undo unpins `trigger_validate_edge_refs`, and
  then any definer on `pg_catalog, pg_temp` that writes an edge fails with 42883, including ones
  447 did not move. No binary depends on it; no deploy order.
  **Validated on a throwaway database when written.**
- **449**: `evidence_embeddings` (backlog 770e32e0, a partial; related c5f3bf83). 420's per-space
  store for EVIDENCE, and the first image space. Registers `jina-v4-1024` (`jina`,
  `jina-embeddings-v4`, 1024) in `embedding_spaces`, which gains `holds` (`'claims'`, the default,
  or `'evidence'`; immutable, so 420's `epigraph_embedding_space_immutable()` is re-stated) for
  jobs that walk the registry, and adds `evidence_embeddings(evidence_id,
  space_id, vector)` (untyped `vector`, PK `(evidence_id, space_id)`, evidence FK `ON DELETE
  CASCADE`, space FK `RESTRICT`) with a partial HNSW index for that space (a reader repeats the
  cast and the `space_id` literal). So a figure keeps its caption vector in `evidence.embedding`
  and its image vector here. The row guard (`epigraph_evidence_embedding_guard`, definer) refuses,
  in this order, a changed key (55000), a writer that is neither a maintenance session nor writes
  the evidence row's owner group (42501, naming no state), sealed evidence (42501, keyed on
  `evidence_encryption`), and a space that holds claims, a retired one or a wrong dimension
  (23514); it holds the evidence
  row `FOR NO KEY UPDATE` and the space `FOR SHARE`. A deferred constraint trigger on
  `evidence_encryption` locks the evidence row, then refuses a COMMIT that seals evidence whose
  rows remain; the seal in this release deletes them. **Tenancy is the EVIDENCE row's**, which can differ from its claim's
  (pinned evidence 110, writer-owned evidence 114): 421's form, a BEFORE INSERT stamp and an AFTER
  UPDATE follow trigger on `evidence`, not 070's claim arm, so `epigraph_propagate_tenancy()` is
  not re-stated and there is no `tenancy_backfill_progress` row (the table starts empty). RLS
  ENABLEd and FORCEd with 420's policies. No claim-retirement check: `evidence.embedding` is kept
  on a retired claim today, and readers filter on `is_current`. The API's boot check requires the
  tenancy triggers once 449's functions exist. No route or tool uses the store yet: the image
  provider, the figure writer and the sketch route are later steps. Pinned by
  `epigraph-db/tests/evidence_embeddings_449.rs`, `epigraph-api/tests/privatization_seal.rs`,
  `epigraph-api/tests/tenancy_trigger_boot_refusal.rs` and
  `epigraph-cli/tests/operator_restrict.rs`. Undo: `docs/runbooks/449-undo.sql` (roll the binary
  back first; run it before 420's undo; loses the store's rows). **Locks:** SHARE ROW EXCLUSIVE on
  `evidence`, `evidence_encryption` and `groups`, ACCESS EXCLUSIVE on `embedding_spaces`; the undo
  takes ACCESS EXCLUSIVE on all four. **Deploy order:** migrate, then the binaries, `epigraph-operator`
  included (the seal deletes from the table; an older operator CLI does not count the vectors that
  follow their evidence, and its batches roll back). **Validated on a throwaway
  database when written.**
- **450**: `edge_event_and_declaration_privacy` (no backlog item; both gaps are described in
  PR #1408).
  **The event log.** NEW `epigraph_edge_tenancy_by_ids(uuid[])`: the tenancy label (id,
  visibility, owner, co-owner) of caller-named edges, never content (086's shape for `edges`: a
  `STABLE` maintenance-owned definer on `pg_catalog, pg_temp`, EXECUTE for `epigraph_app` only).
  `EventRepository::list_query` (`GET /api/v1/events`, `GET /api/v1/graph/snapshot/:version`, MCP
  `list_events`) returns an event only to a viewer who may read every edge its payload names, as it
  already did for claims, and hides an `edge.*` event whose edge no longer exists from everyone but
  a maintenance reader; the webhook fan-out asks `EdgeRepository::hidden_edge_ids`.
  **The declaration.** 260 recorded an edge's declared private tuple only between two public
  endpoints; declared on a private endpoint it had no record, and widening the endpoint made the
  edge public. NEW trigger `edges_declaration_capture` (BEFORE INSERT, ahead of `edges_tenancy`)
  takes the tuple the INSERT bound; `epigraph_edges_record_declaration()` (260's, re-stated under an
  md5 guard) keeps it and adds a declared group the endpoints' meet does not name as the CO-OWNER
  (the endpoints' group stays the owner), or refuses a declaration that needs a third owner
  (`TEN07`, 23514). NEW restrictive INSERT policy `edges_declared_by_a_writer`: a declared owner must
  be a group the writer can write. NEW `edges_tenancy_declared_guard` refuses
  an UPDATE that would make a declared edge readable beyond its declaration (`TEN08`, 42501). An
  edge nobody declared follows its endpoints as before. 284's `unmet` rule is unchanged (LIMITS in
  the header). **No backfill:** an older row does not say whether its tuple was declared. Pinned by `epigraph-db/tests/edge_declaration_recorded_450.rs`;
  the event half by
  `epigraph-db/tests/event_edge_visibility_450.rs`, `epigraph-api/tests/edge_event_privacy.rs` and
  `epigraph-mcp/tests/list_events_cursor.rs`. **Deploy order:** migrate BEFORE the binary, whose
  event reads fail (42883) without the function. Undo: `docs/runbooks/450-undo.sql`, after the
  binary is rolled back and before 284's or 260's undo. **Validated on a throwaway
  database when written.**
- **452**: `readable_set_epochs` (backlog f5b980b5). "Has the set of rows a group's readers see
  changed?" is a kernel question, but its counters sat in two Atlas-named tables moved by five
  Atlas-named triggers. One kernel table replaces 197's `atlas_layout_epoch` and 210's
  `atlas_map_epochs`: `readable_set_epochs`, one row per world/team/community group, tier-A in
  062's shape (ENABLE+FORCE, the application role holds SELECT only), with 210's `n` and `left_n`
  and, on the public row alone, 197's counter as `narrowed_n` (NULL elsewhere; not foldable into
  `left_n`, which also counts evidence and started later). The triggers are renamed with the same
  events, levels and WHENs: `claims_`/`edges_audience_narrowed` and
  `claims_`/`edges_`/`evidence_audience_shifted`, over the definers `epigraph_readable_set_narrowed`,
  `_shifted`, `_shifted_row` and `_bump` (`pg_catalog, pg_temp`, owned by `epigraph_maintenance`,
  EXECUTE revoked from PUBLIC). The counters are copied as they stand, so every stored run keeps the
  validity it had. **No change is lost**: `groups`, `claims`, `edges`, `evidence`, the two run tables
  and both old counter tables are locked ACCESS EXCLUSIVE before the first read, each lock waiting at
  most 3 s (a timeout rolls everything back; run it again); a REPEATABLE READ writer whose snapshot
  predates 452 is refused with 40001. The foreign keys to `groups` of the epochs, `atlas_map_runs`
  and `atlas_map_levels` become ON DELETE CASCADE: a deleted group takes its own epoch row, runs and
  levels, which are derived data, and 060's delete block and every RESTRICT on source data still
  stand. The Atlas run tables are otherwise unchanged; the serve path compares the epoch a run
  recorded with this table and withholds the run when the counter is missing or NULL. Pinned by
  `epigraph-db/tests/readable_set_epochs_migration.rs` (carry-over, the locks, the old snapshot, both
  schema mismatches, the firing rules, the cascade, the undo) and
  `epigraph-api/tests/atlas_maps_route_test.rs` (through the routes: a changed row withholds the
  layout and the maps that counted it, and does not with its trigger disabled). Undo:
  `docs/runbooks/452-undo.sql` (carries the CURRENT counters back). **Deploy order:** stop the Atlas
  builders and the operator movers, apply 452, then restart every binary that reads the Atlas tables
  at once. Neither order serves anything stale: a binary from before 452 on this schema, and one
  from 452 on an older schema, answer with an error (42P01, a 500) on the Atlas routes and on the two
  other routes that read the layout run, `GET /api/v1/claims/:id/placement` and
  `GET /api/v1/graph/links`; an operator mover from the wrong side refuses its batch when that batch
  moves an epoch. Reads of `claims` and `groups` wait while the locks are held, so pick a quiet time.
  A deadlock with a live write can cancel either side: stop the writers, or expect a few writes to
  fail with 40P01. **Validated on a throwaway
  database when written.**
- **455**: `visibility_acts_person_gate` (share-with-team P1, `docs/tenancy/share-with-team.md`
  rulings R1, R2, R11 and R12). Re-states three definers, each md5-gated on its current body (55000 over any
  other): 430's `epigraph_share_claims_with_team`, 413's `epigraph_publicize_claims`, 396's
  `epigraph_narrow_claims`. Share and publicize answer `refused_not_human` to every principal that
  is not a registered human operator (`epigraph_is_human_operator`, 122), so an agent that belongs
  to nobody and a person whose client is suspended no longer pass; 370's agent-scope door stays and
  admits no agent. New refusals, from the invoker helper `epigraph_visibility_act_block`:
  `refused_sealed_version`, `refused_sealed_evidence` (a pinned row stays behind and is not
  counted), `refused_sealed_edge`, `refused_rejected` and, for publicize, `refused_not_committed`.
  Share alone: `refused_share_readers_losing` while a live member of the home group, the caller's
  own operated agents aside, does not read the target (`epigraph_share_readers_losing`); and
  `refused_not_author` for a claim the caller did not write while their home group is an operator's
  (an operator link they still carry). `epigraph_narrow_claims` to `private` answers
  `refused_not_narrowable` for a claim already in the caller's own personal group; and it takes
  back the caller's own share or publicize of a claim someone else wrote (ruling R12), inside the
  undo window, until a later act of that kind replaces it and unless the claim was built on since.
  It refuses the sealed rows share refuses (`refused_sealed*`).
  Taking back a share or a publicize asks for a registered person too (`refused_undo_not_human`;
  a claim no act shared keeps the former rule), and the front ends for their own token.
  No row is rewritten; the audit rows keep `migration` 354. Pinned by
  `epigraph-db/tests/visibility_acts_person_gate_455.rs`. Undo: `docs/runbooks/455-undo.sql`
  (re-states the three predecessors; guarded; run it before 430-undo, 413-undo and 396-undo).
  **Deploy order:** either; register every person who shares BEFORE it
  (`epigraph-operator register-human-operator`), they are refused otherwise. **Validated on a throwaway
  database when written.**
- **456**: `share_lineage_hull` (share-with-team P1, `docs/tenancy/share-with-team.md` ruling R9).
  Adds `epigraph_share_claims_with_team(uuid[], uuid, text, boolean)`: 455's act, which with
  `p_hull` also moves the claims' saved revisions (the `supersedes` chain both ways and the
  step-lineage siblings, to a fixed point) that are private to the same home group, all or nothing,
  500 rows in all, each round locked before the next is read; such shares take turns per home group
  (an advisory lock, held to the end of the transaction). It answers
  `(claim_id, outcome, reached_from)`. New refusal `refused_lineage_elsewhere`: the caller reads a
  revision next to the claim in a third group. The audit row's `claim_ids` names every moved id and
  gains `named_claim_ids` and `hull`. The three-argument form becomes a wrapper with `p_hull`
  false. md5-gated on 455's body (55000 over any other). No row is rewritten. Pinned by
  `epigraph-db/tests/share_lineage_hull_456.rs`. Undo: `docs/runbooks/456-undo.sql` (guarded; run
  it before 455-undo). **Deploy order: this migration BEFORE the binary built with it**, which
  calls the four-argument form; an older binary keeps working on the wrapper. **Validated on a throwaway
  database when written.**
- **457**: `provenance_patch_rows_keep_tenancy` (backlog 4e88eb1c, the open question of 95c3f4fc).
  421 re-stamps a `provenance_log` row whenever its record's pair changes, in both directions, so
  publishing a group claim also published its earlier patches (and its edges'), whose
  `patch_payload` holds the values the patch replaced. Two parts. (A) A new table,
  `provenance_log_written_tenancy`, holds the pair each payload row had at INSERT, copied by an
  AFTER INSERT trigger (`epigraph_provenance_log_record_written_tenancy()`, maintenance-owned
  definer) from the row 421 stamped, so a writer cannot declare it. Maintenance only (SELECT and
  INSERT; the application role holds nothing), and a table rather than columns because it names a
  record's former group and every reader of a ledger row reads all its columns. Rows from before
  457 have no entry. (B) Re-states 421's `epigraph_provenance_log_follow()` (md5 precondition on
  421's body, 55000 otherwise; owner and ACL unchanged): a group-visible row that carries a payload
  stays where it is when its record is public, when a co-owned record became one co-owner's alone,
  or when it had already stayed behind (so a group the record moves to later does not get it),
  UNLESS the record is exactly at the pair the row was written under; then the row returns.
  Payload-free rows still follow both ways, a patch made after the publish is public, narrowing
  still hides every public row, and a move between groups without a publish takes every row along
  (the two ends of an edge moved in two statements pass through co-ownership, and the edge's
  payload rows stay with members of both). Keyed on the payload, not on the kind or
  `action = 'patch'` (a claim's `mark_duplicate` row carries a free-text reason). Pinned by
  `epigraph-db/tests/provenance_log_tenancy.rs` and, for the operator CLI's follow check, by
  `epigraph-cli/tests/operator_restrict.rs` and `operator_regroup.rs`. **Predeploy check** (not
  retroactive: a payload row already public stays public): `SELECT count(*) FROM provenance_log
  WHERE visibility = 'public' AND patch_payload IS NOT NULL`, and count again after applying (a
  publish in flight may have run 421's body). `CREATE TRIGGER` locks `provenance_log` against
  writes until the commit (`lock_timeout` 3 s; re-run on 55P03). Undo:
  `docs/runbooks/457-undo.sql` (publishes nothing by itself, keeps the recorded pairs), BEFORE
  `docs/runbooks/421-undo.sql`, which refuses over a live 457. **Deploy order:** the operator CLI
  built with this change FIRST (it works without 457; an older one refuses, and rolls back, a
  reversal that widens a record with a payload row), then the migration; any order for the servers.
  **Validated on a throwaway
  database when written.**

- **459**: `prompt_snapshot_named_parts` (backlog e869518f; design note
  `docs/architecture/prompt-snapshot-parts.md`). A prompt snapshot names its parts instead of having
  four file columns. New `agent_prompt_snapshot_parts (snapshot_id, part_name, blob_hash)`
  (append-only, FORCE RLS, no request-role policy; a statement trigger refuses a part set that does
  not hash to its snapshot's `parts_key`, so a recorded set is closed; a deferred one on the snapshot
  refuses a snapshot committed without its parts). On `agent_prompt_snapshots`
  the four file columns go, `group_folder` becomes `context_key`, `runner_version` and `host_sha`
  become `host_meta jsonb`, and `..._one_per_state` is computed over `parts_key`
  (`epigraph_prompt_parts_key`). Every row keeps its id. `epigraph_register_agent_identity` takes
  `parts` and `host_meta` and still takes the pre-459 document; both forms of the same files are one
  snapshot, a mixed one is 22023. `epigraph_agent_prompt_history_meta` keeps 268's columns and
  appends three. **Count guard:** the table must hold exactly the recorded count, else 55000 and nothing
  applied; zero is accepted only where no identity was ever registered (no `agent_succession`, no
  `agent_prompt_blobs`, no `agent.identity_registered` event). md5 preconditions on the nine
  re-stated bodies. Pinned by `epigraph-db/tests/prompt_snapshot_parts.rs`. **Measure first**, as a
  superuser: `SELECT count(*) FROM agent_prompt_snapshots`. Undo: `docs/runbooks/459-undo.sql`
  (hosts sending `parts` and post-459 binaries back FIRST; refuses rows the four columns cannot
  hold). **Deploy order:** migrate, then the kernel binaries, then a host that sends `parts`; hosts
  and APIs from before 459 keep working on it. **Validated on a throwaway
  database when written.**
- **468**: `group_role_roster_set_based` (backlog 2fd92c55). `epigraph_group_role_roster(uuid,
  timestamptz)` (165) derives a group's members as one set instead of calling
  `epigraph_role_derived_memberships` once per candidate, which took seconds for a group with a
  role binding and a few hundred candidates. Same rows, same order (the holder now breaks ties);
  signature, maintenance-only refusal, owner, grants and 447's `search_path` unchanged. The
  holder, operator-link and client-allowance decisions are still the functions the derivation
  calls; 179's, 195's and 249's attached-agents rule is stated a second time, as a set. **A later
  migration that re-states `epigraph_role_derived_memberships` must re-state this function with the
  same delta**: 468 refuses (55000) over any derivation but 459's, and
  `epigraph-db/tests/group_role_roster_set.rs` compares the two row for row on a named and on
  generated teams and pins the derivation's md5. Undo: `docs/runbooks/468-undo.sql` (md5-guarded,
  idempotent), BEFORE `459-undo.sql` and `447-undo.sql`. **Deploy order:** after 459; no binary
  depends on it. **Validated on a throwaway database when written.**

- **469**: `operator_team_public_attach_inherits` (backlog bc68d4f8; completes 392). What an operated
  agent attaches to a PUBLIC claim of a team its live human operator writes is that team's row, as it
  already is on the team's group-visible claims. Re-states 114's `epigraph_attach_writer_owner()`
  (md5 precondition on 114's body, 55000 otherwise; SECURITY INVOKER, owner, ACL and path unchanged)
  with one arm: an `evidence` or `mass_functions` row on a public claim owned by a team in
  `epigraph_session_operator_teams(<class>)` inherits the claim's owner when it is a row 392's
  INSERT policies admit (a BBA filed by the acting agent, or 392's exact `truth_value_seed` and
  `edge_factor` shapes). Every other row keeps 114's answer, `reasoning_traces` and `challenges`
  included. A row the arm admits takes its owner and visibility from the locked claim row. The Rust
  half, `foreign_attach.rs::FOREIGN_PUBLIC_CLAIM`, stops counting such a claim as another party's, so
  `update_with_evidence` moves its truth and merges labels. Pinned by
  `epigraph-db/tests/operated_agent_team_writer_grant.rs` and
  `epigraph-mcp/tests/operated_agent_team_writes_app_role.rs`. Rows stored before 469 are not
  re-owned. For an evidence row this arm makes the team's,
  `EvidenceRepository::same_tenancy_duplicate` recognises the same body on the same claim in the
  team's public rows and in the session's own public `writer_owned` rows.
  An inherited BBA follows the rules of a team's row since 392: the agent corrects its own
  by filing again at the same key, a writer of the team or a `claims:admin` holder retracts it, the
  factor of an edge the agent deletes goes with the maintenance replay, and an agent does not update
  a seed or factor stored under a claim author's id. Undo: `docs/runbooks/469-undo.sql`, BEFORE `392-undo.sql`.
  **Deploy order:** any (an attach lands with either half alone); migration first is usual.
  **Validated on throwaway databases only.**

- **470**: `declared_edge_hold` (no backlog item; the follow-up 450's LIMITS names). A row names at
  most two owning groups. When a declared edge's groups and its endpoints' own groups are more, 284
  stored the endpoints' tuple; 470 decides by the cause. **A re-point** (the edge's source or target
  changes) is refused (`TEN09`, 23514), whoever asks. **An endpoint's own change** (narrow, share,
  publicize, seal, re-own) always goes through and the edge is HELD: its declaration stays recorded
  and its tuple is ('group', declared owner, co-owner the reserved memberless group of 062), which
  only a maintenance session (or an audited elevated read) reads, its events included. The hold ends
  in the statement that makes room; with both endpoints public the edge is back on its exact
  declaration. `epigraph_edges_declared_guard()` (450's, re-stated under an md5 guard) decides it for
  every writer; NEW `epigraph_declared_edges_follow()` with one AFTER UPDATE trigger per endpoint table
  (`<table>_declared_edges_follow`, eleven) has the guard settle a declared edge again whenever an
  endpoint's tenancy changes, into a hold or out of it, under the edge's lock and from both endpoints
  as they are then. **A narrowing written to a declared edge itself** must be declared: an UPDATE
  whose tuple names a group that is neither declared nor an endpoint's is refused (`TEN10`, 23514)
  unless it sets `declared_co_owner_group_id` in the same statement, because the tuple is computed
  from the declaration and the endpoints and an unrecorded group would be lost at the next change of
  an endpoint. A reversal that puts a recorded edge tuple back (un-mark, `reown-reverse`) restores the
  declaration instead and settles the tuple from it (`epigraph_db::DeclaredEdge`). An undeclared edge
  and a role projection edge behave as under 450. **No backfill** (the header has the measuring
  queries, one of them for rows narrowed before 470 without a declaration).
  Pinned by `epigraph-db/tests/declared_edge_hold_470.rs`. **Deploy order:** none against the
  binaries; after 450. Undo: `docs/runbooks/470-undo.sql`, after 472's (it refuses, 55000, while
  472 stands) and before 450's, 426's and 405's (the last two refuse, 55000, while 470 stands); an
  edge held then stays held. **Applied to throwaway databases only, NOT to any deployed database.**

- **471**: `resolutions_are_claims` (backlog 915dc064; design
  `docs/architecture/resolutions-are-claims.md`). Accepting or rejecting a challenge, or resolving a
  conflict, writes a resolution CLAIM and one row of the new `claim_resolutions` that says what it
  settled; resolving again writes another claim and one pending challenge on the resolution in force
  and on every other undecided one, instead of overwriting. The application writes the claim and the
  challenges; the row is written only by the definer `epigraph_resolution_record`, after
  `epigraph_resolution_begin` (who may, and where the claim belongs; one advisory lock per claim of
  the lineage that the session can read, in id order, to the end of the transaction). Which
  resolution stands is one function, `epigraph_resolution_subject`, and every act writes its answer
  to the `challenges` rows it affects. `claim_resolutions` carries its claim's tenancy under FORCE,
  plus a RESTRICTIVE read policy: every claim the row names must be readable. Triggers: on `claims`,
  a resolution follows the claims it names when they narrow or change owner, is refused a wider
  place (`RSV06`), and is not superseded, retracted or merged (`RSV08`); on `challenges`, a
  withdrawal keeps the two in step; on `claim_encryption`, a sealed claim's resolutions lose their
  words and vectors, but not one kept to the other side of a conflict. Refusals `RSV01`-`RSV09`; the
  authority refusals keep `CR01`-`CR06`. 168's `epigraph_resolve_challenge` is replaced, on the path
  `pg_catalog, pg_temp`: it also refuses (`RSV04`) a challenge that a resolution claim answers. No
  belief input is written for a settled claim, and **no backfill**: a challenge settled before has
  no resolution claim until it is resolved again, and that row keeps the old answer in
  `prior_decision`. Pinned by `epigraph-service/tests/resolutions_are_claims.rs` on the application
  role, `epigraph-cli/tests/operator_resolutions.rs` (operator moves and reversals) and
  `epigraph-api/tests/privatization_seal.rs` (sealing). Undo: `docs/runbooks/471-undo.sql`, binary
  first. **Deploy order: BEFORE the binary**, which calls the new definers and answers 42883 without
  them; an older binary keeps working on it. **Validated on a throwaway database when written.**

- **472**: `analyses_tenancy` (backlog 75d6dd3c, the `analyses` slice of NRS T1). `analyses` had
  no tenancy and no row security, `epigraph_node_tenancy` met an `analysis` edge endpoint as
  ('public', world), and 421 stamped the ledger rows about an analysis public. By operator ruling
  (2026-12-22, "readers of the conclusion") whoever can read the claim an analysis concludes on
  can read the analysis, whatever its inputs. Adds `concluded_claim_ids` (stated by the writer at
  INSERT, never read from the `concludes` edges, which can be written later by others) and
  `owner_group_id` / `visibility` (062's tier-A shape), derived by
  `epigraph_analysis_conclusion_tenancy`: every conclusion public, public, owned by the writer's
  own group; one private group among the conclusions, that group; several, the personal group of
  the analysis's agent; none named, group-visible to the writer's own group; one that has been
  deleted since, as several groups (never public). The backfill takes
  the conclusions from the `concludes` edges and the `provides_evidence` ones the experiment
  command once wrote in their place; it refuses (ANL01) a migrator that cannot read
  every row. A BEFORE INSERT definer stamps the pair over any declaration (a conclusion that names
  no claim is ANL02, 23503); an AFTER UPDATE follow on `claims` derives it again when a conclusion
  is re-tenanted; a row guard refuses an application change of the conclusions or the visibility
  (ANL03); 115's owner guard is installed. Row security is 426's policy set.
  `epigraph_node_tenancy` (426's body) and `epigraph_provenance_record_tenancy` (421's), both
  md5-guarded, gain the arm, the ledger rows about an analysis follow it, and a one-time re-meet
  narrows the existing edges onto group-visible analyses. `analyses_declared_edges_follow` is 470's
  trigger for this table, so an edge declared private is settled when its analysis changes hands.
  `entity_types` marks `analysis`
  `columns`. `epigraph_propagate_tenancy` is NOT changed, and an analysis's non-claim edges are not
  re-met when a conclusion is later re-tenanted (426's residual). Registered in `state.rs`
  (`FORCE_PROTECTED_SET` and the marker-gated `TENANCY_TRIGGERS_472` boot check),
  `docs/runbooks/079-undo.sql`, the tenancy ratchets, the tenancy backfill CLI and the operator
  CLI's `tables::RunsFollow` census. Pinned by `epigraph-db/tests/analyses_tenancy.rs`. Undo:
  `docs/runbooks/472-undo.sql` (roll the binary back FIRST; run it before 470's undo, whose
  function a trigger of 472 calls, and before 426's and 421's, since it restores their bodies). **Deploy order:** migrate, then restart on the binary without a
  pause (`docs/deploy.md`, row 472, has the repair of an analysis recorded in between). **Validated
  on a throwaway database when written.**
- **474**: `narrowing_estimate_skips_group_author_nodes` (backlog 34864fb5, in part).
  `epigraph_narrowing_readers_losing(boolean, uuid, uuid)` (396), the number `narrow_claims`
  reports, counts the agents every reader can read (`agents.scope_group_id IS NULL`) for a claim
  that leaves public; a group's author nodes (405) read nothing and are left out, of the total and
  of the target's readers alike. The number is still at least 1, so what is admitted is unchanged,
  as are the group-to-group count, the signature, the owner and the grants. Refuses (55000) over
  any body but 396's. Undo: `docs/runbooks/474-undo.sql` (md5-guarded, idempotent), BEFORE
  `455-undo.sql`, `405-undo.sql` (it drops the column this body reads) and `396-undo.sql`. It
  shares no object with 469 to 472; undoing them all runs newest first: 475, 474, 472, 471, 470, 469,
  then the older ones. **Deploy order:** after 405; no binary depends on it. **Validated on a
  throwaway database when written.**

- **475**: `author_node_narrowing` (backlog 34864fb5, PR D). States when an `agents` row may be given
  a group (405's `scope_group_id`), and has its edges follow. NEW trigger `agents_narrowing_guard`,
  both refusals 42501: `AGN01`, the row is a principal, whatever its key kind (NEW
  `epigraph_agent_principal_reason`: an identity, key, membership, role or act of any kind, in every column the
  header does not list as not counted);
  `AGN02`, something outside the new group names it (NEW `epigraph_agent_foreign_references`: 406's
  rule for papers, plus an edge declared to another group, a live identity link and a child agent),
  or it is moved from one group to another by a role outside `epigraph_maintenance`, or without
  `epigraph.author_widening_act` = `<transaction id>:<agent id>` (a move needs both). That setting
  does not touch AGN01 or a public node's count; making a node public passes. NEW `epigraph_agent_edges_follow()`, trigger `agents_edges_follow_tenancy`,
  re-meets the node's edges in the same statement, after 470's `agents_declared_edges_follow`, and
  never makes one public; an edge whose other end no longer exists is left as it is, as in 470.
  `epigraph_paper_edges_follow()` (406) and
  `epigraph_workflow_edges_follow()` (368), md5-guarded, are re-stated to read
  `epigraph_node_tenancy`, so the group of an author node, an experiment, a result or an analysis
  stays on the edge when a paper or a workflow moves. Six partial indexes, on `mass_functions` (2),
  `claims` (2), `edges` and `privatization_audit`, keep the principal question off full scans of those; an INVALID or different index under one of their names is
  refused (55000). No row is changed: `epigraph-operator
  scope-authors --group <id>` (dry run by default) gives a group the older public author nodes that
  only its rows name. Pinned by `epigraph-db/tests/author_narrowing_475.rs` and
  `epigraph-cli/tests/operator_scope_authors.rs`. **Deploy order:** none against the binaries;
  `scope-authors` needs it. On large tables build the indexes first with `CREATE INDEX CONCURRENTLY`
  (section 0 has the definitions; it then takes no lock on those tables), or run it at a quiet moment.
  Undo: `docs/runbooks/475-undo.sql`, before 470's, 406's, 405's and
  368's, which refuse (55000) while 475 stands. **Validated on throwaway databases only.**
- **476**: `author_widening_and_merge` (backlog 34864fb5, the author half of 406's widening). At
  the end of `epigraph_widen_act_papers` (406's body plus one call; md5 precondition, 55000) both
  widening acts take along the group author nodes (405) of the claims and documents they moved
  (`epigraph_widen_act_authors`): a node with an ORCID the target scope already has is MERGED into
  that node, one with only a name match is kept and reported, any other is widened in place. Only
  its authorships open; every edge that did is in the answer. An
  organization they are affiliated with follows in place, once all its authors' work may be read
  there. The ORCID is the one an ingest recorded on the node's `authored` edge, never `agents.orcid`, and one the session can
  read. Three
  rules have one small function each and can be changed alone: which authors follow
  (`epigraph_author_widening_candidates`), what keeps one out of a share
  (`epigraph_author_narrower_reference`), what counts as the same name
  (`epigraph_author_name_matches`). A merge moves every edge (ingest marker and signature
  kept), re-meets it, closes parallels, moves the 371 links,
  rewrites the ingest records' author lists, keeps the merged row in its group under a retired
  key, and leaves one `agent_merges` row. `epigraph_agent_merged_into(agent)` (application
  EXECUTE) resolves a merged id for a caller who may read both rows.
  `epigraph_revert_agent_merge(merge, reason)` puts everything back and records the pair in
  `agent_kept_distinct`, which stops every later automatic merge of the two, also through a third
  node; `epigraph_merge_authors(canonical, duplicate, reason)` is a person naming both, and ends
  the mark. Both maintenance only; refusals AGM01-AGM12. The two tables hold no application
  privilege and are on `rls_enforcement.rs::NO_APP_SELECT`. The act's answer about the authors is
  the transaction setting `epigraph.author_widening_report`; `epigraph.author_widening_act` is the
  declaration around each change of a node's scope. Registered in `tenancy_backfill`'s
  deferred-definer and EXECUTE registers. Pinned by `epigraph-db/tests/author_widening_476.rs` and,
  as the application role, `epigraph-mcp/tests/author_widening_app_role.rs`. Undo:
  `docs/runbooks/476-undo.sql` (binary first; refuses while 479 or 503 is in place, whose undos
  run before it, and while a merge is not reverted or a pair is kept distinct; before the undos of
  475, 472, 470, 456, 455, 406, 405 and 368). **Deploy order:** migrate before
  the binary, whose `get_agent` calls `epigraph_agent_merged_into`. **Validated on a throwaway
  database when written.**

- **477**: `evidence_under_seal_guard` and `sealed_claim_owner_guard` (backlog a4bfb534). A sealed
  claim's own group holds no new plaintext evidence on it. Adds `epigraph_evidence_under_seal_guard()`
  and `epigraph_sealed_claim_owner_guard()` (SECURITY DEFINER owned by `epigraph_maintenance`,
  search_path pinned, EXECUTE revoked from PUBLIC; the form 212 and 238 use to read
  `claim_encryption`). The first, AFTER INSERT OR UPDATE OF `claim_id, owner_group_id` on `evidence`,
  refuses `EVS01` for a row whose owner group is the claim's while the claim carries ciphertext and
  the row has no ciphertext record of its own, so a sealed claim still changes group with its
  encrypted evidence; the owner is judged again when the tenancy triggers settle it, and it takes
  `FOR KEY SHARE` on the claim before it looks, so it waits for a seal in progress. The second, AFTER
  UPDATE OF `owner_group_id` on `claims`, refuses `EVS02` when a sealed claim moves to a group that
  holds a plaintext row on it. Both are 42501 and state guards (`refusal_codes.rs::REGISTRY`).
  Evidence another group holds is admitted as before; no session is exempt; seal, unseal and existing
  rows are untouched. Pinned by `epigraph-db/tests/evidence_under_seal_guard.rs`. Undo:
  `docs/runbooks/477-undo.sql` (md5 precondition on both bodies). **Deploy order:** either.

- **478**: `objects_an_older_table_can_lack`. A ledger row says that a version was recorded, not that each
  of its objects exists: a database whose tables are older than 001 can lack some that current code
  reads. The file guarantees three. `edges.prov_type` (varchar(100), nullable), which a supersession and
  `epigraph-operator retire-repeated-edges` compare. `epigraph_agent_principal_reason` (475) answers
  whatever columns `source_artifacts` has: one without `agent_id` names no agent, and every other error
  is still raised. 475's body is edited in place, that one arm only; a body without the arm is refused
  (55000, nothing changed). `evidence_signature_requires_signer`, added NOT VALID where it is missing:
  new and changed rows are checked, old rows are not read. On a database built from 001 only the
  function changes. No row is changed. A later migration that re-states the function starts from the
  body this one leaves (`md5(prosrc)` `f71658877ca57507c79c9f4e53cb898a`). Pinned by
  `epigraph-db/tests/older_tables_478.rs` and `epigraph-cli/tests/older_tables_verbs.rs`.
  **Deploy order:** BEFORE a binary that compares `edges.prov_type`. Undo: `docs/runbooks/478-undo.sql`
  (leaves the column). **Validated on throwaway databases only.**
- **479**: `claim_lock_for_attach_and_share` (backlog burndown M1222-140). An attach by a member of
  the claim's group, and a share, take the claim row lock `epigraph_narrow_claims` and
  `epigraph_publicize_claims` take, first and in id order. `epigraph_attach_writer_owner()` (469)
  and the four-argument `epigraph_share_claims_with_team` (456), both md5-guarded (55000), are
  re-stated. The attach trigger's arm (d) is decided on the claim row NEW
  `epigraph_lock_writable_claim_for_attach(uuid)` has locked (a public claim, or one of a group the
  session writes); NEW trigger `claim_frames_attach_lock` takes the same lock before a frame
  assignment. The share first locks what it moves and the claims at the other end of the edges it
  recomputes, and the public claims that the authors 476 takes along are credited on (NEW
  `epigraph_share_lock_set`, not callable by the application; it calls 476's functions, and 479
  refuses (55000) without them). It does so through NEW `epigraph_lock_claims_for_share`, which the
  binary calls itself before a share with the claims downstream of it (`retraction_cascade::
  lock_downstream`), so that both sets are locked by one id-ordered statement; a claim that joins
  them later is locked without waiting, or the share is retried (`VIS04`). Publicize and narrow are
  untouched, and so is what a share admits,
  moves and answers. No row is changed. Pinned by
  `epigraph-db/tests/claim_lock_order_479.rs`. **Deploy order:** with, or after, the binaries of
  #1495, in which re-assessment locks the claim first. Undo:
  `docs/runbooks/479-undo.sql` (md5-guarded, idempotent), BEFORE `476-undo.sql` (then 475's),
  `469-undo.sql` and `456-undo.sql`. **Validated on throwaway databases only.**

- **480**: `embedding_outbox_on_return`. 375's outbox for a claim an UPDATE makes embeddable again:
  `claims_enqueue_embedding_on_return`, a CONSTRAINT trigger AFTER UPDATE OF `is_current`, `labels`,
  `properties` ON `claims`, DEFERRABLE INITIALLY DEFERRED, FOR EACH ROW, WHEN the new row has no
  vector and is in `EMBEDDABLE_POPULATION` (less its `claim_encryption` clause) and the old row was
  not. Its function `epigraph_enqueue_claim_embedding_on_return()` (plpgsql, SECURITY DEFINER, owner
  `epigraph_maintenance`, `SET search_path = pg_catalog, pg_temp`, EXECUTE revoked from PUBLIC and
  `epigraph_app`) re-reads the row at COMMIT under the whole const, so a sealed claim gets no job,
  and writes 375's job row unless the claim has a pending one, which it then holds locked until
  COMMIT and gives its spent retries back. The un-mark of a duplicate, the reuse of a step a
  workflow deprecation retired, the
  reversal of a withdrawal and the removal of `telemetry` or `properties.event` all go through it.
  An UPDATE of no membership queues no trigger event. Index `jobs_pending_claim_embedding_idx`
  (partial, on `jobs`) serves the pending-job look-up through
  `epigraph_embedding_job_claim_id(jsonb)`, LEAKPROOF so that it can be an index condition under
  `jobs`' row security (as 335; the runner must be a superuser, LKP03), and the trigger function sets `enable_seqscan = off` for
  itself so that a plan cached while `jobs` was tiny still probes it. KEEP IN STEP with the const, as 375. Pinned by
  `epigraph-db/tests/claims_embedding_outbox.rs`. **Deploy
  order:** after 375, none against the binaries; the drain
  must own `claims.embedding`, as for 375. The index build blocks writes to `jobs`, so claim inserts
  too, for one scan of it: on a large `jobs` create that function first, then the index with
  `CREATE INDEX CONCURRENTLY`; an index of that name that is INVALID or has another definition is
  refused (55000). Claims
  that came back earlier get no job: `embed_backfill` fills them. Undo: `docs/runbooks/480-undo.sql`.
  **Validated on throwaway databases only.**
- **482**: `public_claim_links_source_owned` (backlog 63018764, ruling 88a74b48). An edge between two
  public claims is owned by the group that owns its SOURCE claim, so any writer of that group creates,
  patches and retires it. Until now it was its writer's (120). NEW `epigraph_edge_claim_source_owner`
  states the rule; 413's `epigraph_edges_tenancy` and 455's `epigraph_publicize_claims`, both
  md5-guarded, are re-stated to read it. NEW BEFORE INSERT trigger `edges_tenancy_source_claim_guard`
  (SECURITY INVOKER): a session that does not write for the source claim's group is refused `LNK01`
  (42501), and nothing is written; an agent whose human operator writes the team is admitted, by 392's
  INSERT policy, but only a writer of the team patches or retires the link. NEW SECURITY DEFINER
  `epigraph_add_plan_claim_link`: a workflow edit's link out of a plan claim its caller does not write
  for. It re-checks 435's edit authority (`WFO07`), takes only two public claims in force in that plan
  (`WFO08`) whose source is the plan's own (else `LNK01`) and a relationship from its list, stamps the
  source claim's group and writes one `workflows.plan_claim_link_write` audit row. NEW SECURITY DEFINER
  `epigraph_remove_plan_step_link`: its twin for the `step_follows` link a mid-chain insert replaces,
  under the same authority and source rule. It deletes only links the source claim's group owns, never
  a pair another workflow row executes too, withdraws the belief rows keyed on the link, and writes one
  `workflows.plan_step_link_remove` audit row per link. Unchanged: a world-owned source claim (the writer's
  group, as 120), who may edit a workflow, that by any other path only a link's owner retires it,
  every edge with an evidence, synthesis or workflow end, `epigraph_edge_source_owned`, `writer_group_id`,
  and every visibility. **No backfill**: no row is rewritten. Pinned by
  `epigraph-db/tests/claim_link_source_owned_482.rs` and `workflow_plan_claim_link_482.rs`. **Deploy
  order:** migrate, then the binary: a 482 binary's privatization apply and revert, and some workflow
  edits, call the new functions (`42883` without them); an older binary on
  a 482 database answers `LNK01` without its class and fails a whole document ingest that meets it.
  Undo: `docs/runbooks/482-undo.sql`, after rolling the binaries back and BEFORE `455-undo.sql` and
  `413-undo.sql`, which refuse (55000) while 482 stands. **Validated on throwaway databases only.**

- **483**: `drop_analyses_input_evidence_ids` (backlog 93184de6). Drops
  `analyses.input_evidence_ids` (001), the older record of an analysis's inputs; the `evidence
  --interpreted_by--> analysis` edges are the only one. Refuses (55000, nothing changed) while an
  array names an id that exists as evidence or as a claim and has no `interpreted_by` edge, current
  or retired, onto that analysis, and names the first; an id that names no row is dropped and
  counted in a NOTICE. Refuses (42501) a role that cannot read every row. Pinned by
  `epigraph-db/tests/analyses_inputs_column_483.rs`. Undo: `docs/runbooks/483-undo.sql` (the column
  comes back EMPTY, so save the arrays to a private file before 483; run it BEFORE rolling back to a
  binary that names the column). **Deploy order:** at least one deploy AFTER the binaries that
  stopped using the column, the installed `experiment` CLI included (`docs/deploy.md`, row 483).
  **Validated on a throwaway database when written.**

- **484**: `operator_team_attach_lock` (backlog burndown M1222-179). An attach by an operated agent
  on a claim of a team its human operator writes (392) takes the claim row lock 479 has a direct
  member's attach take, and is decided on the locked row: evidence, BBAs, reasoning traces,
  challenges and frame assignments. `epigraph_attach_writer_owner()` and
  `epigraph_claim_frame_attach_lock()` (479), both md5-guarded (55000), are re-stated; they call NEW
  `epigraph_lock_operator_claim_for_attach(uuid)` (a public claim, or one of a group the session or
  its operator writes) when 479's locks find no claim of theirs. A claim that is private once locked
  never reaches the arms that stamp the writer's own group. Which rows are admitted, a direct
  member's attach and a maintenance session are unchanged. No row is changed. Pinned by
  `epigraph-db/tests/operated_attach_lock_484.rs`. **Deploy order:** after 479, whose
  order against the binaries it shares. Undo: `docs/runbooks/484-undo.sql` (md5-guarded, idempotent), BEFORE `479-undo.sql`.
  **Validated on throwaway databases only.**
- **485**: `tasks_maintenance_only` (backlog f4d3d65f, part of 75d6dd3c). `tasks` (001) names no
  owner, and none can be derived for a row. Its routes and repository are deleted and nothing else
  writes it, so, like `experiment_entities` (442), it is MAINTENANCE-ONLY: ENABLE and FORCE row
  security with one bypass-only policy, `tasks_bypass_only`. The application role loses INSERT,
  UPDATE and DELETE (118 section 6's rule for a table without a writer) and keeps SELECT, reading
  zero rows, because `validate_edge_reference` runs as the caller. So an application session can no
  longer insert or update an edge with a `task` end (23503). Existing edges stay and keep their
  readers, but their owner can no longer retract or patch them: count them before the deploy. No
  row, column or `tenancy_exempt` entry changes. Refuses (55000) over another policy or a tenancy
  column on the table. A writer needs a new migration that gives the table an owner. **Two
  corrections to the file's header:** `workflow_id` is a foreign key, to `workflow_executions`; and
  there is a third reader, `epigraph-api/src/routes/edges.rs::entity_exists`, which asks on the
  caller's own session whether the task an edge names exists.
  Registered in `state.rs` (`FORCE_PROTECTED_SET`), `docs/runbooks/079-undo.sql` and the
  row-security ratchets. Pinned by `epigraph-db/tests/tasks_maintenance_only_485.rs`. Undo:
  `docs/runbooks/485-undo.sql` (roll the binary back FIRST; it shares no object with another undo).
  **Deploy order:** migrate before, or with, the binary, which refuses to serve where the table is
  not FORCEd; an older binary keeps serving. **Validated on a throwaway database when written.**

- **486**: `public_restatement_log` (backlog 8c1cd095, first step). NEW table
  `public_restatement_log`: one row per `decomposes_to` or `derived_from` link written between two
  claims of which exactly one is public (ids, owners, which end is the group's, the session
  principal, the login role; never content). Filled by NEW definer
  `epigraph_edges_record_public_restatement()` on two AFTER ROW triggers on `edges`,
  `edges_record_public_restatement` (INSERT) and `edges_record_public_restatement_repoint` (an
  UPDATE that moves an end or changes the type). It refuses nothing: a record that fails is dropped
  with a server-log line, and the link stands. The application role holds no privilege on the table.
  Links between public claims, and other relationships, do not call the function. No function is
  re-stated and no row changed. Pinned by `epigraph-db/tests/public_restatement_log_486.rs`.
  **Deploy order:** none against the binaries or the other open migrations; `CREATE TRIGGER` waits
  for open writers of `edges` (`lock_timeout` 3s; re-run on a timeout). Undo:
  `docs/runbooks/486-undo.sql`, in any order; it keeps the table. **Validated on throwaway databases
  only.**

- **488**: `membership_removal_clears_community_folds` (backlog 8d720490, part 3). NEW trigger
  `community_members_clear_folds` (AFTER DELETE, per row) and its body
  `epigraph_community_member_clear_folds()`, owned by `epigraph_maintenance` and executable by nobody
  else: when a community membership ends, the community's stored scoped beliefs
  (`ds_combined_beliefs`) on every (claim, frame) where that perspective holds a live BBA go with
  it, whichever group owns the claim. The community's mass override, keys only other members back,
  and the perspective's own row stay. An error inside the cleanup is a WARNING and never keeps the
  membership. No row is changed by the file: a row that went stale before it is not looked for.
  Pinned by `epigraph-api/tests/community_membership_scope_test.rs` and
  `epigraph-api/tests/scoped_beliefs_follow_their_inputs.rs`. **Deploy order:** before the binary of
  the same change, which has no cleanup of its own; an older binary keeps working on the migrated
  database. Undo: `docs/runbooks/488-undo.sql` (idempotent), after rolling that binary back.
  **Validated on a throwaway database when written.**
- **489**: `retirement_cause_operator_provenance` (backlog de65d02f, partial). Completes 398's typed
  retirement record with three nullable columns on `claims`. `retired_cause`: a revision is a
  `correction`, an `update` or a `restatement`; a withdrawal was `withdrawn`, `refuted`, `expired`
  or `deprecated`; no other kind has one (CHECK). `retired_on_behalf_of`: the operator the retirer
  acted for by a live operator link, as it was at the act. `retired_provenance`: `live` or
  `backfilled`. The last two are the database's word on an application session: 398's guard (440's
  body) stamps them in the statement that retires the claim and later statements keep them; a
  privileged session keeps what it supplies. 446's two functions cover the three as they do the
  other four: SR02, SR04, the clearing on a reopen, and the reopen's audited prior record. Refuses
  (55000, nothing changed) unless the three functions have 440's and 446's bodies. No row is
  changed: a claim retired before 489 keeps the three NULL. The three CHECKs are NOT VALID.
  Pinned by `epigraph-db/tests/retirement_record_489.rs`. **Deploy order:** BEFORE the binary built
  with it (a supersession names `retired_cause`); an older binary keeps working. Undo:
  `docs/runbooks/489-undo.sql`, before `446-undo.sql`, `440-undo.sql` and `398-undo.sql`.
  **Validated on throwaway databases only.**

- **491**: `last_definers_pg_catalog_path` (backlog 368ce622, after 447). The last 14 SECURITY
  DEFINER functions whose path listed `public` run on `search_path = pg_catalog, pg_temp`, so the
  ratchet's `PUBLIC_PATH_REGISTER` is empty (`HIGH_WATER` 14 -> 0). Ten move by `ALTER FUNCTION`
  alone. Four are re-stated from their latest body with a name written out:
  `epigraph_foreign_belief_cache` (267's) names `public.evidence`, `public.edges` and
  `public.claims`; `epigraph_inherit_tenancy_stmt` (168's) and `epigraph_propagate_tenancy` (420's)
  build `public.%I`; `epigraph_register_agent_identity` (459's) drops the `public.` a rendered
  `regclass` gains, so AID09 reads as before. No owner, grant, signature or behaviour changes. A
  precondition checks the md5 of every body and the path it has (55000, nothing changed, over
  anything else). **A later migration that re-states one of the 14 writes `SET search_path =
  pg_catalog, pg_temp`.** Pinned by `epigraph-db/tests/definer_search_path_ratchet.rs`
  (`the_491_bodies_do_not_depend_on_public`, `migration_491_changes_only_its_paths_and_four_bodies`,
  `migration_491_refuses_another_body_or_path`, `the_491_precheck_lists_five_functions_before_459`,
  `the_491_undo_restores_the_bodies_and_paths_below_it`,
  `the_role_attach_counts_with_the_built_in_from_491`). **Measure first:**
  `docs/runbooks/491-precheck.sql` (read-only) returns one row per function 491 would refuse, and
  one per trigger function that pins no path. With 459 applied, expect none. Before 459 (a database
  at 440 to 458), expect exactly the five 459 re-states: `epigraph_agent_prompt_history`,
  `epigraph_record_legacy_succession`, `epigraph_register_agent_identity`,
  `epigraph_role_agents_follow_lineage` and `epigraph_role_derived_memberships`. Any other name is
  drift and stops the deploy. Undo: `docs/runbooks/491-undo.sql` (md5-guarded, idempotent), BEFORE 459-undo, 420-undo,
  271-undo, 267-undo and the older undos its header lists. **Deploy order:** after 459; no binary
  depends on it. **Validated on throwaway databases only.**

- **493**: `external_identifiers_doi_case` (backlog 16f30831, K9). A DOI is one external identity
  whatever its letter case. Re-states `epigraph_sync_external_identifiers` (md5 precondition on
  429's body, 55000 otherwise; owner and ACL unchanged) to key an id of scheme `doi` on its
  ASCII-lower-cased form; every other scheme stays case-exact and `properties.external` is never
  rewritten. Re-derives the crosswalk rows of the records holding an unfolded `doi` row (a record
  declaring two spellings of one DOI keeps one row, its first entry's) and adds CHECK
  `external_identifiers_doi_folded`. Refused 23505, nothing changed, when two CURRENT records of
  one owner group declare one DOI in different case; the header has the query that lists them.
  Refused 55000, nothing changed, when a record's rows cannot be re-derived (a migrating role
  that does not read it): apply as a superuser or a maintenance login.
  Pinned by `epigraph-db/tests/external_identifiers_doi_case_493.rs`. Undo:
  `docs/runbooks/493-undo.sql` (md5-guarded, idempotent; re-derives the rows as written; refused
  55000, nothing changed, under a role that row security filters: run it as a superuser or a
  maintenance login), before `429-undo.sql`. **Deploy order:** migrate, then the binaries at once:
  a binary without it looks a DOI up as typed. Run the listing query first. **Validated on throwaway databases only.**
- **494**: `run_columns` (backlog 4e639884, the columns that need no plan pin). An `experiments` row
  can describe a run: `kind`, `parent_run_id`, `conditions`, `operator_agent_ids`,
  `controller_agent_id`, `outcome`, `outcome_details`, an `idempotency_key` unique per owner group,
  and the current `revision` with its hash and signature. `hypothesis_id` may be NULL: such a run is
  gated on its OWN `owner_group_id` / `visibility`, which its writer must state (RUN01, 23502); one
  with a hypothesis carries its claim's pair as before. NEW `epigraph_run_guard()` (BEFORE INSERT OR
  UPDATE): a parent the session does not read is a missing one (RUN02, 23503), one it may not write
  is RUN03 (42501), kind, parent and key never change (RUN04, 42501), and the recorded columns change
  only with the next revision (RUN05 and RUN06, 55000); a run that moves to a group already using its
  key loses the key. Each revision is one `provenance_log` row (record type `experiment`, action
  `revise`) holding the whole record: NEW `epigraph_run_revision_guard()` admits only the record of
  the current revision (RUN07, 55000), and NEW `epigraph_run_revision_recorded()`, at COMMIT, refuses
  a revision without one (RUN08, 55000). `epigraph_experiment_inherit_tenancy` (426's body),
  `epigraph_provenance_record_tenancy` (472's) and `epigraph_agent_principal_reason` (475's, with
  478's `source_artifacts` arm), all md5-guarded, gain the run arms; `experiments_provenance_log_inherit_tenancy` has the ledger rows
  follow the run (457's function). No row is changed: existing rows read `experiment` at revision 0.
  Registered in `state.rs` (the marker-gated `TENANCY_TRIGGERS_494` boot check) and the operator
  CLI's `tables::RunsFollow` census. Pinned by `epigraph-db/tests/run_columns_494.rs` and
  `epigraph-api/tests/runs_app_role.rs`. **Deploy order:** before the binary that reads the columns.
  Undo: `docs/runbooks/494-undo.sql` (roll the binary back FIRST), before 478's, 475's, 472's, 457's,
  426's and 421's; it refuses (55000) while a run without a hypothesis exists. **Validated on throwaway
  databases only.**

- **496**: `restore_edge_checks`. An `edges` table created before migration 001 was written can lack
  two CHECKs that 001 defines, while the ledger records 001 as applied: `edges_no_self_loop` and
  `edges_relationship_not_empty`. 496 adds each one that is missing, with 001's name and rule,
  `NOT VALID`: every later INSERT and UPDATE is checked, the rows already there are neither read nor
  changed. A row that breaks a rule can still be deleted, but not updated (23514), so retire it first
  if it is to be retired. Where both stand (every database built from 001) it does nothing and takes
  no lock on `edges`; otherwise ACCESS EXCLUSIVE for a catalog change, waiting at most 3 s. Count the
  rows and validate by hand as `docs/deploy.md`, row 496, says. Pinned by
  `epigraph-db/tests/edge_checks_restored_496.rs`. **Deploy order:** none; no binary depends on it.
  Undo: `docs/runbooks/496-undo.sql` drops only what 496 added (it marks them with a comment).
  **Validated on a throwaway database when written.**

- **498**: `revoke_claim_signature` (backlog 02962931).
  `POST /api/v1/claims/:id/revoke-signature` cleared the signature on an unstamped application
  transaction, which `claims_tenancy` refuses, so on the application role it revoked nothing. Adds
  `epigraph_revoke_claim_signature(client, jti, claim, reason, superseded_by, expected_prefix)`,
  111's template (SECURITY DEFINER, OWNER `epigraph_maintenance`, `pg_catalog, pg_temp`, EXECUTE to
  `epigraph_app`, none to PUBLIC). The revoker is the session principal (`SGR01`, 42501, when absent
  or elevated); the `claims:revoke-signature` grant is re-checked on the token's client record
  (`SGR02`, 42501); a claim, or a `superseded_by`, the session does not read is answered as a missing
  id. It locks the claim (`FOR NO KEY UPDATE`, so two revocations that name each other's claim do not
  deadlock), writes the `claim_signature_revocations` row, nulls `signature` and
  `signer_id`, and appends a `claims.revoke_signature` security event, all or nothing. The act stays
  a scope act: it does not ask for write authority over the claim's owning group. **Residual:** the
  principal is a session setting, as for every rule keyed on it. No table, policy or existing
  function changes. Pinned by `epigraph-api/tests/revoke_signature_app_role.rs`,
  `epigraph-db/tests/revoke_claim_signature_443.rs`, `revoke_claim_signature_elevated.rs` and
  `schema_contract.rs::migration_498_revoke_signature_definer_is_owned_and_granted`. Undo:
  `docs/runbooks/498-undo.sql` (roll the binary back FIRST). **Deploy order:** migrate, then the
  binary; the binary on a database below 498 fails each revocation (42883), nothing written.
  **The scope must be granted explicitly.** 498 grants it to no one: a caller revokes only when its
  client record's `granted_scopes` hold `claims:revoke-signature`. 014 was a one-time backfill of the
  human clients of its day, and it may not have taken effect on a given database, so do not rely on
  it. **Predeploy check:** list the active `oauth_clients` that hold the scope.
  **Validated on a throwaway database when written.**
- **499**: `events_written_xact` (backlog 5dbfa597). `events.written_xact xid8 NOT NULL DEFAULT
  pg_current_xact_id()`, the top-level transaction that wrote the event, and
  `idx_events_written_xact (written_xact, graph_version, id)`. `EventRepository::list_after` (the
  `after` cursor of `GET /api/v1/events` and MCP `list_events`) pages in that order below
  `pg_snapshot_xmin(pg_current_snapshot())`, so an event that commits late is never behind a cursor.
  Existing rows take 499's own transaction id from the catalog, with no table rewrite, and page in
  `graph_version` order. No grant, policy, function or trigger. **Lock:** ACCESS EXCLUSIVE on
  `events` for one index build (`lock_timeout` 3s to acquire it). **Predeploy check:** `SELECT
  count(*), pg_size_pretty(pg_total_relation_size('events')) FROM events` sizes that build.
  **Residual:** a login that may INSERT into `events` can name the column and so misplace its own
  event; no code does. A restore that loses commits voids every `after` cursor (consumers restart
  from `after=start`), and a logical restore into another cluster needs the steps in the header.
  Pinned by `epigraph-db/tests/event_log_after_cursor.rs`, `epigraph-mcp/tests/list_events_cursor.rs`
  and `epigraph-api/tests/events_after_cursor.rs`. Undo: `docs/runbooks/499-undo.sql` (roll the
  binary back first). **Deploy order:** before the binary that serves `after`; without it only
  `after` requests fail. **Validated on a throwaway database when written.**
- **500**: `relation_registry_agent_links` (backlog 0bd0d926, partial). The SQL mirror of the Rust
  relation registry (416) gains `OPERATED_BY` and `MANUFACTURED_BY` (agent -> agent, belief-neutral,
  no PROV-O term, structural verbs, enforced on write), and `associated_with` and `tests_hypothesis`
  become enforced with the types 416 gave them. No `edges` row is changed. It refuses (55000, nothing
  changed) while an edge of one of the four, retired or not, has other ends, naming the relation, the
  types and the count (its header has the query that lists them), and refuses (42501) a role that
  does not read every row of `edges`; the role must also own `relation_registry`, or be a superuser.
  Pinned by `epigraph-db/tests/relation_registry_500.rs`,
  `relation_registry_416.rs` and `relation_types_on_write.rs`. **Deploy order:** none against the
  binaries, which read the Rust registry. Undo: `docs/runbooks/500-undo.sql`, in any order.
  **Validated on a throwaway database when written.**

- **503**: `author_merge_reason_codes` (backlog 34864fb5, in part). Three rules of 476's author
  merge. REASONS: `epigraph_merge_authors` and `epigraph_revert_agent_merge` take one of the codes
  of NEW `epigraph_author_merge_reasons('merge' | 'undo')` (maintenance only, SECURITY INVOKER)
  and refuse anything else with `AGM02` (22023), which lists the codes and does not repeat what
  was given. The merge of a publicize or a share is recorded as `same_orcid`; the act's own reason
  is not touched. A person's `same_orcid` is refused (`AGM02`) unless both records carry the same
  recorded ORCID. RELATIONS: `epigraph_author_move_edges` closes a moved edge the survivor already
  held only when it is an authorship of a claim or a document (a name of
  `epigraph_author_credit_names` but `amplified_by` and `interpreted_by`, which say that the agent
  repeated or interpreted the work); any other relation is kept beside the one it resembles. UNDO:
  `epigraph_revert_agent_merge` no longer leaves the survivor without a credit that a later standing
  merge into it gave as well: for each edge in force it takes away, it reopens one that such a merge
  closed as its repeat, unless one in force still says the same, and lists it in the report
  (`reopened_for_survivor`). 371's identity link follows the same rule (`links_for_survivor`), and
  after a chain of merges it goes back one step with each undo (`merge_links_renewed`). Re-states those three and
  `epigraph_merge_author_node`, md5-guarded (55000 over any body but 476's); signatures, owners
  and grants are unchanged. No row is changed: a merge recorded before it keeps its text and can
  be undone, which restores what it closed. The codes are no CHECK on the tables, since a CHECK
  would refuse that later update. No migration from 477 to 500 re-states one of the four.
  `epigraph-operator merge-authors` lists the same codes. Pinned by section 9 of
  `epigraph-db/tests/author_widening_476.rs` and by
  `epigraph-cli/tests/operator_merge_authors.rs`. Undo: `docs/runbooks/503-undo.sql`, before
  476's, which refuses (55000) while 503 is in place. **Deploy order:** after 476, none against
  the binaries. **Validated on throwaway databases only.**

- **504**: `groups_reseal_overdue_count`. NEW definer `epigraph_groups_reseal_overdue()`: how many
  groups of the instance have a `reseal_required_at` more than seven days old, the number the
  `epigraph_groups_reseal_required` gauge shows. It counts every group and returns that one number:
  no id, no per-group answer, and no argument (the seven days are in the body and do not depend on
  session settings). It returns NULL, not a count, when its owner is not a member of
  `epigraph_maintenance`; the gauge shows that, and a failed read, as `-1`. The NULL does not cover a
  later change to the policies on `groups`. EXECUTE for `epigraph_app` only. No row is changed. Pinned by
  `epigraph-db/tests/groups_reseal_overdue_504.rs` and `epigraph-api/tests/tenancy_gauge.rs`.
  **Deploy order:** none; a new API below 504 serves and shows `-1`, an older API never calls it.
  Undo: `docs/runbooks/504-undo.sql` (idempotent), in any order. **Validated on a throwaway database
  when written.**
- **505**: `plan_claim_link_relationships` (follow-up to 482, backlog 63018764). Re-states 482's
  `epigraph_add_plan_claim_link` alone, md5-guarded (55000), with three changes. A public link
  already stored between two of the plan's claims is the answer whatever its relationship, so a new
  generation may repeat every link its reused steps have. `alternative_of` and `shifted_to` join the
  relationships it writes out of another group's step; a stored `alternative_of` is found in either
  direction (042 and 091 hold one per pair), and the reverse of a stored `shifted_to` stays refused by
  358's pair index. `WFO08` names the relationship and the accepted ones. Who may call it, which
  claims it takes, who owns the link and the audit row are 482's, and the link tools stay refused
  (`LNK01`). No table lock, no row change. Pinned by
  `epigraph-db/tests/plan_claim_link_relationships_505.rs` and `workflow_plan_claim_link_482.rs`.
  **No order against the binaries.** Undo: `docs/runbooks/505-undo.sql`, BEFORE `482-undo.sql`.
  **Validated on throwaway databases only.**

- **506**: `workflow_executions_no_app_delete` (backlog f4d3d65f, a follow-up of 485). The
  application role loses DELETE on `workflow_executions`, because no code deletes an execution; it
  keeps SELECT, INSERT and UPDATE. The maintenance role never had DELETE there, so a later job that
  removes old executions needs its own grant. No row, policy or function changes. Pinned by
  `epigraph-db/tests/tasks_maintenance_only_485.rs` and `app_role_table_lockdown.rs`. Undo:
  `docs/runbooks/506-undo.sql`, in any order. **Deploy order:** none. **Validated on a throwaway
  database when written.**

- **507**: `restatement_log_quiet_failure` (backlog 8c1cd095, a follow-up of 486). Re-states 486's
  `epigraph_edges_record_public_restatement()`: a record that fails is reported with a WARNING, so
  the statement's text stays out of the server log at the default `log_min_error_statement`, and
  `client_min_messages = error` on the function keeps it from the client. Which links are recorded,
  the triggers, the table, the owner and the grants do not change; each recorded row still takes one
  subtransaction, and the header says why. Refuses (55000) over a body that is neither 486's nor its
  own; where 486 was undone it changes nothing. Pinned by
  `epigraph-db/tests/public_restatement_log_486.rs`. Undo: `docs/runbooks/507-undo.sql`, before or
  after 486's. **Deploy order:** after 486, in the same run or later; none against the binaries.
  **Validated on throwaway databases only.**

- **508**: `membership_cleanup_conflict_undoes_removal` (backlog 8d720490, part 3). Re-states 488's
  `epigraph_community_member_clear_folds()` with one arm more: a deadlock, a serialization failure
  or an unavailable lock (40P01, 40001, 55P03) in the cleanup is raised again, so the whole removal
  is undone and can be repeated, as a cancelled statement (57014) already is. Any other error stays
  a WARNING and the membership ends. What the cleanup deletes, the trigger, the owner and the ACL
  are 488's. Refuses (55000, nothing changed) unless the live body is 488's. No row is changed.
  Pinned by `epigraph-db/tests/membership_cleanup_conflict_508.rs` and
  `epigraph-api/tests/community_membership_scope_test.rs`. **Deploy order:** none against the
  binaries. Undo: `docs/runbooks/508-undo.sql`, before `488-undo.sql`. **Validated on throwaway
  databases only.**

- **514**: `widening_repair_record_maintenance_only` (backlog wave M1222-245). The maintenance
  replay of a publicize, a share or a privatization plan's revert keeps the ids of the claims
  downstream in two unattributed `security_events` rows: `cascade.widening_continued`, and
  `cascade.belief_rederived_ids` of cause `widening`. Adds one RESTRICTIVE policy and re-states
  none: `security_events_widening_repair_read` (SELECT of these rows needs `epigraph_bypass()`, the
  maintenance session, whose replay is their one reader; no definer arm, as in 445). Rows of every
  other cause, and the counts of a widening repair, read as before. Pinned by
  `epigraph-api/tests/privatization_revert_beliefs.rs` (the readers of what a revert and a publicize
  leave, and the undo) and `epigraph-db/tests/elevated_arms.rs` (an elevated custodian). Undo:
  `docs/runbooks/514-undo.sql`. **Deploy order:** before, or with, the binary. Policy DDL under
  `lock_timeout = '3s'` (a busy table fails the migration fast; re-run it). **Validated on a
  throwaway database when written.**
- **516**: `take_back_hides_authors` (backlog 34864fb5). `epigraph_narrow_claims` (455's body plus
  three statements; md5 precondition, 55000) takes the author records and organizations that 476
  had opened with the claims back to the group they came from, each only while nothing else names it
  to that audience (475's count, `epigraph_agent_foreign_references`): `hidden`, or `kept` with
  `still_named` or `principal`. Only listed, `kept`: a record the group opened that only a document
  still with that audience names (`still_named`). A record that was public from the start, or that an
  act opened before 516, never moves; merges and kept-distinct marks are untouched, and a record another group's was merged into
  stays. A trigger on `agents` (`agents_scope_left`) keeps the group and the group key a widening
  takes from a record in one unattributed `author.scope_left` audit row, so that the group's next
  ingest finds it again; `security_events_author_act_privileged` (RESTRICTIVE) keeps the three
  `author.*` types to the definers, and only rows written under it are read:
  `share_settings.author_events_trusted_from` is when 516 was applied, `author_events_untrusted` the
  rows that were there already with a later date. The answer is the transaction setting
  `epigraph.author_narrowing_report`; one `author.narrowed` audit row per act. **Locks:** after the
  claims (479's order) the `readable_set_epochs` rows it will write (452's order), then `edges`
  against writers, then the records, 3 s at most, else AGM12 (retry). It lets go of the epoch rows
  whenever `edges` is not free, so a writer that needs them the other way round goes first. A
  rehearsal (`epigraph.narrowing_rehearsal`) takes neither lock, and a deferred trigger on
  `security_events` refuses its commit (AGM13).
  Not covered: a document published or shared with its claims stays so (406) and goes on naming its
  authors; an administrator's narrowing moves no author. The eight helpers are INVOKER functions
  registered in `tenancy_backfill`. Pinned by `epigraph-db/tests/author_take_back_516.rs` and, as
  the application role, `epigraph-mcp/tests/author_widening_app_role.rs` and
  `epigraph-api/tests/claim_visibility_http.rs`. Undo: `docs/runbooks/516-undo.sql`, before 476's
  (which refuses while 516 stands), 475's and 455's. **Deploy order:** none against the binaries.
- **517**: `public_author_merge_and_paper_codes` (backlog 34864fb5, in part). PUBLIC AUTHORS:
  `epigraph_merge_authors` takes a public duplicate when the canonical record is public too and a
  public authorship of each records one ORCID; else `AGM07` (22023), which until now refused every
  public duplicate. An ORCID that only a private document records does not do, since the merge
  shows everybody that the two are one, nor does a value without an ORCID's form and check digit.
  The merge first takes, alone, the advisory lock (`epigraph:author-merge:public:...`) that a public
  ingest holds shared on every author it looks up, so no credit is written to the merged row
  meanwhile. Every other refusal is unchanged. The merged row keeps its
  scope, name and key; `agent_merges.from_group_id`, `old_scoped_name_key` and
  `retired_scoped_name_key` become nullable and are NULL together for such a merge
  (`agent_merges_public_check`). `epigraph_revert_agent_merge` undoes it like any other and also
  keeps every other public record of that ORCID distinct from the survivor. The undo of an
  author merge now gives back a credit that ANY standing merge closed as a repeat after the undone
  one was made, not only a later author merge: also a late write that was recorded with an older
  merge, and what a merge of two paper records closed. It is reopened for the
  survivor (`paper_merge_id` in `reopened_for_survivor`) or for the record that comes back, unless
  a credit that says the same is in force or was retracted. PAPERS: NEW
  `epigraph_paper_merge_reasons('merge' | 'undo')` (maintenance only, SECURITY INVOKER). The merge
  that a publicize or a share makes (`epigraph_widen_act_papers`) is recorded as
  `same_document_key`, in `paper_merges` and in the key correction; the act's own reason stays in
  its events. `epigraph_revert_paper_merge` takes a code of `undo` and refuses anything else with
  `PTM02` (22023), which lists the codes and does not repeat what was given. It locks the rows of
  `readable_set_epochs` before anything else, the order of a narrowing (516). The codes are 503's
  where they can be true of a document. Re-states those four and `epigraph_merge_author_node`,
  md5-guarded (55000 over any body but those of 503, 476 and 406); signatures, owners and grants
  are unchanged. No row is changed, and a merge recorded with a text can still be undone.
  `epigraph-operator merge-papers` lists the same codes. Pinned by
  `epigraph-db/tests/public_author_merge_517.rs` and by `epigraph-cli/tests/operator_merge_authors.rs`
  and `operator_merge_papers.rs`. Undo: `docs/runbooks/517-undo.sql`, before 503's (which refuses
  while 517 is in place), 476's and 406's; it refuses while a merge of a public record is not
  undone. **Deploy order:** after 503, none against the binaries; join no public records while an
  ingesting binary from before this runs an ingest. **Validated on throwaway databases only.**

- **518**: `neutral_relations_mint_no_factor`. `epigraph_mint_edge_factor(edges)`
  (417) returns early for a `refines` or `derived_from` edge, as it does for `decomposes_to`: both
  are neutral, so neither the INSERT trigger nor a candidate's commit mints a factor for one. The
  match is exact: `DERIVED_FROM` is a different relationship and still mints, and so did
  `derives_from` until 572.
  `edge_to_factor_type` keeps both rows (graph views read it for weights), and
  `REGENERATE_EDGE_FACTORS_SQL` and the operator tools' `mints_factor_sql` change with it. No table,
  policy, grant or row changes; existing factors stay until `factor-audit --class D2`, then `--class C2`, re-keys or removes them.
  **Precondition** (`55000`, nothing changed): 417's body, `f081aa665438adec8835ea4e416ce80a`.
  Pinned by `epigraph-db/tests/neutral_relations_mint_no_factor_518.rs`. Undo:
  `docs/runbooks/518-undo.sql` (518 before 417). **Deploy order:** none against the binaries.
  **Validated on a throwaway database when written.**

- **519**: `ledger_rows_of_sealed_claims`. A seal covers the `provenance_log` rows about the claim
  and about its sealed evidence that the claim's owner group holds: `patch_payload` and
  `content_hash` travel in the claim's encrypted properties, the row keeps a placeholder of each
  (its sealed form, a function of the row id), and an unseal restores both. Re-states 421's
  `epigraph_provenance_log_append_only()` (md5-guarded) to admit that one change of those two
  columns, into or out of the sealed form, while the record has a `claim_encryption` or
  `evidence_encryption` row; DELETE and every other UPDATE stay refused. Each admitted change writes
  one `security_events` row (`provenance_log.sealed_form`) with no payload and no digest. The new
  trigger `provenance_log_not_sealed_at_insert` refuses an INSERT of a row in its sealed form. No row
  is read or changed; no grant or policy. **Lock:** SHARE ROW EXCLUSIVE on `provenance_log`
  (`lock_timeout` 3s): ledger writers wait, readers do not. Pinned by
  `epigraph-db/tests/seal_ledger_rows.rs` and `epigraph-cli/tests/privatize_real_routes.rs`.
  **Deploy order:** before the binaries built with it; without it such a binary fails the seal of a
  claim that has ledger rows (P0001), nothing written. Undo: unseal the sealed claims with a binary
  built with 519, then roll the binary back, then `docs/runbooks/519-undo.sql`, then 421's; it refuses
  (55000) while a ledger row is in its sealed form. **Validated on throwaway databases only.**

- **523**: `plan_claim_link_source_team` (follow-up to 482 and 505, backlog 63018764). Re-states
  505's `epigraph_add_plan_claim_link` and 364's `epigraph_plan_step_skeleton`, md5-guarded (55000).
  The plan's own order and nesting (thesis over phase, phase over step, phase after phase, step after
  step, no properties), judged by the level and kind of both claims and their level in this plan, are
  written on the plan's authority as before. Every other new link out of a plan claim takes a live
  writer of the team that owns the source claim or the audited `claims:admin` arm; anyone else is
  refused `LNK01` (HTTP 403), nothing written. So does an order or nesting between two claims that a
  live generation of the source's team, or another team's under the plan's name, executes, unless that
  generation has it: its own chain leads from the first to the second (a bounded search), or the
  nesting is stored. Who owns a link, the stored link as the answer, the
  accepted relationships and the audit row are 505's. The skeleton names the `step_follows`
  successors that are committed and in force only, as the plan readers do. Only a committed link
  counts as stored. No table lock, no row change. Pinned by
  `epigraph-db/tests/plan_claim_link_source_team_523.rs`, `workflow_plan_claim_link_482.rs`,
  `plan_step_skeleton_definer.rs` and `epigraph-mcp/tests/workflow_plan_links_app_role.rs`. **No
  order against the binaries**, but one built before 523 does not name the admin act for a NEW
  generation, so a `claims:admin` caller's is refused where it states such a link out of a reused
  claim, and it refuses a step removal whose gap link takes that authority. Undo:
  `docs/runbooks/523-undo.sql`, BEFORE `505-undo.sql` and `364-undo.sql`. **Validated on throwaway
  databases only.**

- **524**: `workflow_rows_follow_share` (backlogs 159c1462, b40a1dfc). A workflow's rows move with
  its plan claims. NEW `epigraph_workflow_plan_claims(uuid[])` (SECURITY INVOKER) states what a plan
  is: the claims a row executes over an edge in force and the other versions of its steps, with
  level-3 operation atoms marked. NEW `epigraph_share_workflow_rows(uuid[], uuid, text)`, a
  maintenance-owned definer, moves whole lineages from the caller's home group into a team under
  456's gate, and only once the team can read every plan claim the caller reads; a lineage that may
  not move is an outcome with its reason, not an error. NEW `epigraph_return_workflow_rows(uuid[],
  text)` is its undo: the caller's own share, within `share_settings.undo_window` or while no reader
  loses the row, refused once the workflow was built on (a generation, a step or another link; an
  edge that is unsigned, or signed by an agent that does not read the home group, counts whoever
  drew it), or once it has a run record, an outcome report or a link the caller reads that the
  share's audit row does not list. Each writes one audit
  row (`workflow.shared_with_team`, `workflow.returned_from_team`), reserved to the
  definers by the RESTRICTIVE policy `security_events_workflow_share_privileged`. Edges, execution
  records and outcome reports follow the row by the triggers of 368, 240 and 363. No existing body is
  re-stated and no row is changed. **Locks:** the caller takes the home group's share lock, the
  rows, the claims and the edges in that order; both definers take rows and claims `SKIP LOCKED`
  and answer VIS04 for one that is held. It refuses
  (55000) a database that already holds either event, or that lacks a function or column its bodies
  use, and (42501) a role that `security_events`' row security filters. Pinned by
  `epigraph-db/tests/workflow_share_migration_524.rs` and
  `epigraph-mcp/tests/workflow_share_app_role.rs`. **Deploy order:** before the binaries,
  which call it. Undo: `docs/runbooks/524-undo.sql`, before 396's, 363's, 240's and 183's.
  **Validated on throwaway databases only.**

- **525**: `idx_claims_candidate_queue` (backlog d24e7189, `-- no-transaction`). The partial index
  `claims (created_at, id) WHERE candidate_state = 'candidate'`, which serves the claims arm of the
  review queue's page, as 526 serves the edge arm. Undo: `docs/runbooks/525-undo.sql`.
  **Deploy order:** after 417; no binary depends on it. **Validated on a throwaway database when
  written.**

- **526**: `idx_edges_candidate_queue` (backlog d24e7189, `-- no-transaction`). The partial index
  `edges (created_at, id) WHERE candidate_state = 'candidate'`, which serves the edge arm of the
  review queue's page (`CandidateStateRepository::list_queue`). It holds only the edges waiting for
  review. The claims arm's index is 525's: an index file holds one statement (below). Undo:
  `docs/runbooks/526-undo.sql`. **Deploy order:** after 417; no binary depends on it. **Validated on
  a throwaway database when written.**

- **527**: `bug_report_dedup_lock` (backlog 5ff7a0c9, in part). `epigraph_submit_bug_report` (272's
  body) takes the claim dedup lock of its `(content_hash, author)` pair, on the keys of
  `ClaimRepository::lock_content_hash_agent` (the author's in shared mode, then the pair's), once
  the input is checked and before the per-reporter lock; so a create of the same text by the same
  agent that runs beside a report waits for it. The row is private, so it takes no lock on the text
  alone. The lock is all it adds: the signature, the answer (a repeated report is filed again),
  every check, the owner, the grants and the `search_path` are unchanged. A change of the Rust helper's keys re-states
  this function. Refuses (55000) over any body but 272's. Pinned by
  `epigraph-db/tests/bug_report_takes_the_dedup_lock.rs`, which compares the locks both sides take.
  Undo: `docs/runbooks/527-undo.sql` (md5-guarded, idempotent), BEFORE `272-undo.sql`. **Deploy
  order:** after 272; none against the binaries. **Validated on throwaway databases only.**
- **530**: `edge_update_checks_changed_ends` (backlog 75d6dd3c, a part of it). Re-states 001's
  `trigger_validate_edge_refs()`, the function of `edges_validate_refs`: an UPDATE of an edge looks
  up an end only when its id or type changes, and both ends when it changes the edge's declaration
  (`declared_owner_group_id`, `declared_co_owner_group_id`), or its audience (`visibility`,
  `owner_group_id`, `co_owner_group_id`) by more than adding a co-owner to a private edge. So an
  edge with an end the session does not read, or whose row is gone, can be ended and edited (not a
  held one, 470, whose private end was deleted), and undoing an author merge (503) takes one back
  with the rest unless the move would take an owner away. The audience arm stays because
  `epigraph_node_tenancy` counts a missing end as public: without it an edge whose private end was
  deleted would lose that end's group when its audience is next computed. An INSERT checks both ends
  as before, the row an upsert proposes included; its update half follows the rule for an UPDATE. Still SECURITY INVOKER, on 271's path; the trigger
  does not change. Refuses (55000) over a body that is neither 001's nor its own. Pinned by
  `epigraph-db/tests/edge_update_checks_changed_ends_530.rs`. Undo: `docs/runbooks/530-undo.sql`,
  before `271-undo.sql` when both run. **Deploy order:** none against the binaries. No row is read or
  changed and `edges` is not locked. **Validated on throwaway databases only.**
- **531**: `drop_same_source_papers` (backlog wave M1222-268). Drops 041's
  `same_source_papers(uuid, uuid)`: nothing calls it, and its walk follows retired lateral edges
  (`same_source` and the like), which the matcher's own
  (`epigraph-engine::matching::source_key::derive_source_key`) does not. No
  CASCADE, so an object with a recorded dependency (a view) refuses the drop (2BP01). A call inside
  a PL/pgSQL body is not recorded: look for callers first (query in `docs/deploy.md`). Pinned by
  `epigraph-db/tests/drop_same_source_papers_531.rs`. Undo: `docs/runbooks/531-undo.sql`. **Deploy
  order:** none. **Validated on throwaway databases only.**

- **532**, **533**, **534**, **535**: `claim_neighborhood_membership (neighborhood_id)` and
  `(claim_id)`, `neighborhood_edges (neighborhood_a)` and `(neighborhood_b)` (backlog wave
  M1222-268), each a single-statement `-- no-transaction` `CREATE INDEX CONCURRENTLY IF NOT EXISTS`.
  The foreign keys of 026's tables cascade by one column, and each existing index started with
  `run_id`. On a throwaway database with 60,000 neighbourhoods, 900,000 memberships and 600,000
  links, a delete of 50 themes went from 179 s to 0.11 s, a claim's lookup of its memberships from
  58 ms to under 1 ms, and each index took under half a second to build.
  `graph_neighborhoods (theme_id)` was measured too and left out: 3 ms of those 0.11 s. Pinned by
  `epigraph-db/tests/neighborhood_fk_indexes.rs` and `tenancy_migration_shape.rs`. Undo:
  `docs/runbooks/532-undo.sql` to `535-undo.sql`, in any order. **Deploy order:** none; no binary
  needs them. **Validated on throwaway databases only.**

- **537**: `source_artifacts_maintenance_activity_grants` (backlog 75d6dd3c, a part of it).
  `source_artifacts` (001) names no owner and nothing in this repository writes it, so it gets 485's
  class: ENABLE and FORCE row security with one bypass-only policy, `source_artifacts_bypass_only`.
  The application role keeps SELECT, reading zero rows, for the two checks that ask whether an edge's
  end exists. So an application session can no longer insert an edge with a `source_artifact` end or
  re-point one onto an artifact (23503); an existing edge keeps its readers and its owner can still
  end, edit or re-point it (530). On `activities` the role loses DELETE and the table-wide UPDATE and
  gets UPDATE on `ended_at` and `properties`, what `ActivityRepository::complete` sets; the table has
  no row security, because its rows have no owner yet. Refuses (55000) over another policy or a
  tenancy column on `source_artifacts`. Names no column of that table, so the other shape (478) is
  classified too. `FORCE_PROTECTED_SET` lists the table, so the binary requires 537. Pinned by
  `epigraph-db/tests/source_artifacts_activities_537.rs`. Undo: `docs/runbooks/537-undo.sql` (roll
  the binary back FIRST), before `530-undo.sql`. **Deploy order:** after 530; migrate before, or
  with, the binary; an older binary keeps serving. **Validated on throwaway databases only.**

- **538**: `event_log_row_security` (backlog wave M1222-266). ENABLE+FORCE row security on `events`
  and `learning_events`, which name no owner: a row is read with the records it names. `events`: a
  restrictive `events_session_kind` (a `tool.invoked` row is its actor's only, an `edge.*` row needs
  its edge to exist) and the permissive `events_read` (every claim and edge a uuid in the payload
  names is readable by the session) or `events_elevated_read`; a row that names neither is read by
  every session. `learning_events`: its challenge, the challenged claim and each conflict claim are
  readable. INSERT on both stays open to every session (an elevated one writes no lesson), UPDATE and
  DELETE stay with maintenance. NEW functions: `epigraph_event_subjects_readable`,
  `epigraph_event_edge_exists` (both INVOKER), and the definers `epigraph_events_latest_version()` and
  `epigraph_event_log_bounds(xid8, bigint, uuid)`, the two answers about the whole log. The application
  role's UPDATE on `workflow_executions` (506) becomes the four columns its repository updates. The
  policies and `EventRepository`'s predicates are measured against each other in
  `epigraph-db/tests/event_log_row_security_538.rs`. Undo: `docs/runbooks/538-undo.sql`. **Deploy
  order:** after 530 (an edge with an `event` end its writer does not read can be ended only with it),
  before the binaries built with it, and replace every older binary in the same window. Policy DDL
  under `lock_timeout = '3s'` (a busy table fails the migration fast; re-run it). **Validated on
  throwaway databases only.**
- **544**: `link_ends_are_locked` (backlog wave e9). `epigraph_edges_tenancy` (482's body) first locks the
  rows that decide a link's tenancy (`epigraph_lock_edge_ends`): the workflows among them in id order, then
  the claims, and the claims of evidence ends, in id order, then the others, all `FOR KEY SHARE`. The BEFORE UPDATE trigger
  `zz_waits_for_links` on the twelve tables a link's end can be in takes the row `FOR UPDATE` when its owner
  or visibility changes; it asks again and again, never inside `FOR UPDATE` (which waits for one
  link writer after another and which no `lock_timeout` ends), for 5 s or the session's `lock_timeout`, and
  then fails (55P03). An author's
  record is waited for by 475's guard first, without that limit, as before. So of a link and
  a change of its end that run at once, the second sees the first. `FOR SHARE` was measured and rejected
  (two writers that link one claim and then write it deadlock), and so was an advisory lock per end (an
  entry of the lock table for each). The lock adds about 0.3 ms to a link (2.6 ms without it) and no lock
  table entry. `edges_tenancy_no_widening` refuses an application session's UPDATE that makes a private link
  public (`TEN11`, 42501); `epigraph_edges_tenancy` refuses an INSERT of a link stated private between
  public ends that names no group (`TEN12`, 23514). `edges_ends_exist` runs 530's check before
  `edges_tenancy`, so a hidden end is answered as a missing one before anything is locked. **Lock order of a
  link writer:** its advisory locks, then this lock (inside the INSERT: workflows, claims, other ends), then
  the claim rows it writes. A plan edit holds the plan's row while it waits for a step's lineage key, which
  a writer of an `executes` link holds when it gets here, so 237's two locks of that row become `FOR NO KEY
  UPDATE`: no writer of links waits for a plan edit, every other plan edit and every act does. A writer that re-points stored links (a
  mark, its un-mark, a supersession) locks the plans and the claims at their other ends before the first link
  row (`EdgeRepository::lock_plans_of_links_conn`, `lock_claims_of_links_conn`), because the trigger would otherwise wait for a claim while
  the link is held. Refuses (55000) over any body but 482's and 237's. A new type of end needs an arm in
  `epigraph_node_tenancy` and in `epigraph_lock_edge_ends`, and the trigger. Pinned by
  `epigraph-db/tests/edge_visibility_lock_544.rs`. Undo: `docs/runbooks/544-undo.sql`, after 545's and
  before 482's and 237's. **Deploy order:** with 545. **Validated on throwaway databases only.**
- **545**: `acts_wait_for_link_writers` (backlog wave e9). `epigraph_lock_claims_for_share` (479),
  `epigraph_publicize_claims` (482) and `epigraph_narrow_claims` (516) lock the claims they move through
  `epigraph_lock_claims_for_audience_change`: `FOR UPDATE`, all or none, in turns of at most 400 ms
  (less than `deadlock_timeout`) that ask again and again, for 5 s in all; then `VIS04` (40001) says to
  retry. With 544 alone the acts would take a weaker lock first and wait for a link writer while they
  hold it. A take-back that hides author records takes 516's lock on `edges` in the same turn, before the
  claims (`epigraph_lock_claims_for_narrowing`). The plans that run the claims are locked before them, by
  `epigraph_lock_workflows_for_audience_change`: the rows the session reads, in the same turns. 524's
  `epigraph_share_workflow_rows` and `epigraph_return_workflow_rows`, which look for free rows, look for up to
  1 s instead of once. A take-back judges by the links there were before its first lock
  (`epigraph_links_before_take_back`, kept for the transaction; `epigraph_take_back_built_on` is 396's
  question with them given): one that lands while it waits is narrowed with the claim and does not refuse,
  the next request finds it, and late evidence, challenges and belief entries still refuse. Only these
  statements of the five functions change: the file edits their definitions, so a later migration that re-states one starts from
  `pg_get_functiondef` at 545, not from the text of 479, 482, 516 or 524. Refuses (55000) over any other body.
  Pinned by `epigraph-db/tests/edge_visibility_lock_544.rs` and `author_take_back_516.rs`. Undo:
  `docs/runbooks/545-undo.sql`, first of all. **Deploy order:** before the binaries of the same build.
  Apply 546 in the same run: it holds the rule for the links of a claim's experiments, results and
  analyses. **Validated on throwaway databases only.**

- **541**: `privatization_guards_count_live_admins` (follow-up audit row 4). 081's two guards on
  `privatization_plans` (`epigraph_privatization_plan_guard`, `epigraph_privatization_approver_guard`)
  read 273's `epigraph_group_live_roster(target_group_id)`, the roster the API route and the dispatch
  check read, so an admin row that is still stored but has lapsed counts for neither the two other
  admins nor the approver. The roster is a subset of the rows read before, so nobody gains a right.
  Every other check, its order, the texts, the codes, the owners and the grants are unchanged; the
  `search_path` is `pg_catalog, pg_temp`. Refuses (55000) over any bodies but 081's. Pinned by
  `epigraph-db/tests/privatization_live_admins.rs`. Undo: `docs/runbooks/541-undo.sql` (md5-guarded,
  idempotent), BEFORE `273-undo.sql` and `271-undo.sql`. **Deploy order:** after 271 and 273; none
  against the binaries. **Validated on throwaway databases only.**

- **542**: `matcher_words_of_sealed_claims` (follow-up audit row 250d). A BEFORE trigger on
  `match_candidates` (`epigraph_match_candidate_sealed_words`, a definer body owned by
  `epigraph_maintenance`) stores a candidate without the verifier's rationale and without the text
  digests in its notes when either claim is sealed, after waiting for a seal in progress; one UPDATE
  does the same to the candidates of claims sealed already, and changes nothing on a second run.
  `declined_basis` and `failed_basis` stay, with an empty digest, so a promotion is refused as before.
  The write itself goes through: verdict, score, status and the scorer's features are stored. A seal
  clears the words itself
  (`MatchCandidateRepo::clear_words_of_sealed_conn`). Pinned by
  `epigraph-db/tests/matcher_text_of_sealed_claims.rs`. Undo: `docs/runbooks/542-undo.sql`
  (md5-guarded, idempotent); it brings no words back. **Deploy order:** none against the binaries;
  after a seal by an older binary, run the UPDATE again. **Validated on throwaway databases only.**

- **543**: `papers_update_owner_writes` (backlog 9491240b). 246's `papers_update` policy with its
  `WITH CHECK` on the groups the session WRITES, the rule `papers_insert` and `papers_delete_owner`
  already have. `USING` stays on the groups it reads, because row security applies it to
  `SELECT ... FOR UPDATE` too: a second team's ingest of a public document must find and lock the
  shared row, and changes nothing in it. `PaperRepository::get_or_create_stored` fills a missing
  title or journal, and `set_source_digest_if_null` records a digest, only where the session writes
  the owner group; elsewhere they return the row as it is, still locked. A paper owned by the world
  group has no writer but a maintenance session. The definers that write papers (255, 376, 406, 517)
  keep the maintenance arm. Refuses (55000) over any policy but 246's. Pinned by
  `epigraph-db/tests/papers_update_policy_543.rs` (each kind of session against each kind of paper,
  the lock, the list of SQL functions that write papers, the undo) and
  `epigraph-mcp/tests/paper_tenancy_app_role.rs`. Undo: `docs/runbooks/543-undo.sql` (idempotent),
  BEFORE `246-undo.sql`. **Deploy order:** the binaries first or together; an older one's public
  ingest onto another group's paper is refused (42501, nothing written). **Validated on throwaway
  databases only.**
- **560**: `maintenance_delete_cluster_centroids` (backlog wave M1222-F5). `GRANT DELETE ON
  public.cluster_centroids TO epigraph_maintenance`, role-guarded like 247, and nothing else, for
  `delete_empty_centroids --apply`. The role could already overwrite every centroid (070); it gains
  no DELETE on `claim_clusters`, so `purge-sealed-centroids --apply` still needs the table owner.
  Pinned by `epigraph-cli/tests/delete_empty_centroids.rs` (a dry run and an apply on a real
  maintenance login, and the undo). Undo: `docs/runbooks/560-undo.sql`. **Deploy order:** none.
  Where `epigraph_maintenance` is created after migrating, check `has_table_privilege(
  'epigraph_maintenance', 'public.cluster_centroids', 'DELETE')`. **Validated on throwaway databases
  only.**

- **546**: `links_follow_both_ends` (follow-up audit rows 71 and 221). `epigraph_propagate_tenancy`
  (491's body) also meets the pair of an `analysis`, `experiment` and `experiment_result` end, and
  re-meets the links of every analysis that concludes on a changed claim, of every experiment whose
  hypothesis it is and of their results; it still only narrows. A private link with no declaration
  and with a group neither end was private to before the move keeps its own groups and is asked for
  its ends' too (held, 470, when that is more than two); a privatization plan's job notes such a link in the new
  table `plan_kept_links` (maintenance only) and its revert gives it back from there.
  This is the rule for the links the trigger re-meets, not for those of a claim's evidence (396, 516). A new
  BEFORE UPDATE trigger on `edges`, `edges_tenancy_source_link_hold` (definer body
  `epigraph_edges_source_link_hold`), lets a publish make a claim or workflow link public only when the
  person who publishes, or the person who stated the link, writes for the group of its source;
  otherwise the link keeps its pair and the publish goes through. An agent also writes for the teams
  its live human operator writes (392), and while 370's scopes are armed an agent needs a live
  `edge_write` scope in the group. A session with no principal is not asked; a plan's revert asks
  for itself (`give_back_boundary_meet_conn`: the links its apply recorded as public, `edge.apply`,
  also when another standing plan had already taken them out; the links it found private, `edge.found`,
  when their own team has published the other end since; and those its target group or their writer
  would own). Refuses (55000) over a propagation body but 491's. Pinned by
  `epigraph-db/tests/links_follow_both_ends_546.rs`. Undo: `docs/runbooks/546-undo.sql` (md5-guarded,
  idempotent), BEFORE `491-undo.sql`, `482-undo.sql`, `472-undo.sql` and `426-undo.sql` (which refuse
  until then). **Deploy order:** after 472, 482 and 491, and before the binaries built with it (their
  privatization jobs read the new table). To undo: stop the servers, revert the
  plans whose links are in the table with the `epigraph-operator` and `drain_jobs` built with it, run
  the undo, which refuses while the table has a row (`epigraph.undo_546_drop_kept_links = 'on'` drops
  them), and only then install the older binaries (steps in its header). No row is changed.
  **Validated on throwaway databases only.**

- **547**: `revert_order_and_sealed_refusal` (follow-up audit rows 66 and 73). A BEFORE INSERT trigger
  on `security_events` numbers the event of a publish, share or take back (`details.audit_order`) from
  `privatization_audit`'s own sequence, and a plan's revert compares the numbers instead of
  transaction start times; an event with no number is compared by time. 238's refusal to make a sealed
  claim public opens with `PRV02` (still 42501), which the binaries answer as a state refusal, so the
  plan's job ends as `failed` and the plan can be reverted again. Refuses (55000) over a body but 238's.
  Pinned by `epigraph-db/tests/revert_order_and_sealed_refusal_547.rs` and
  `epigraph-api/tests/privatization_revert.rs`. Undo: `docs/runbooks/547-undo.sql` (md5-guarded,
  idempotent), BEFORE `238-undo.sql`. **Deploy order:** after 238 and 396; none against the binaries.
  **Validated on throwaway databases only.**

- **554**: `named_evidence_owner` (backlog burndown E-12). A writer can record evidence for a team on
  a public claim the team does not own. An INSERT into `evidence` with `owner_group_id` and without
  `visibility` NAMES the owner: `epigraph_attach_writer_owner()` (md5-guarded, 55000), re-stated from
  484, stores the row as the group's (`writer_owned`, public) on another group's public claim and
  lets it inherit on a claim of the group. The session needs a principal, and the group must be in its
  write set or be a team 392 lets an operated agent add evidence for; it is judged before the claim is
  read. Evidence on a team's claim is the team's: a session that can add evidence for that team names
  no other group there. Every refusal of a name is one text (42501). A row that names nothing or gives the whole pair, the other attached tables
  and a maintenance session are unchanged. `EvidenceRepository::create_for_owner` is the caller and
  reads the owner back. No row is changed. Pinned by
  `epigraph-db/tests/named_evidence_owner_554.rs`. **Deploy order:** after 484, before any client
  that calls `create_for_owner`. Undo: `docs/runbooks/554-undo.sql` (md5-guarded, idempotent), BEFORE
  `484-undo.sql`. **Validated on throwaway databases only.**
- **555**: `widening_feeders_definer` (follow-up audit row 140, a part of it).
  `epigraph_unfollowed_feeders(uuid[], uuid[])` (SECURITY DEFINER, owner `epigraph_maintenance`)
  names, for the claims an act gives new readers, the claims feeding them for which another such act
  is not followed up yet, so that the act derives those edges' BBAs anew itself. The maintenance
  session gets every pair; any other session only pairs whose holder it may write and whose source,
  edge and BBA it may read. 514's policy `security_events_widening_repair_read` gains one arm: a
  body running as `epigraph_maintenance` reads the `cascade.widening_continued` rows. Refuses
  (55000) over any policy but 514's. No row changes. The function is in the tenancy backfill's
  definer register: under an owner that is not a member of `epigraph_maintenance` it raises nothing
  and an application session misses other acts. Pinned by
  `epigraph-db/tests/widening_feeders_555.rs` (who is told what, how long an act counts, the owner,
  the undo). Undo: `docs/runbooks/555-undo.sql`, once the binaries are rolled back, BEFORE
  `514-undo.sql`. **Deploy order:** after 415 and 514, BEFORE the binaries: without it a publicize,
  a share and a plan's revert fail (42883, nothing changed), and the operator's commands and the
  replay work as before 555. **Validated on throwaway databases only.**
- **564**: `blanked_resolution_labels` (wave F1, item 239). A seal that blanks a resolution (471's
  `epigraph_resolution_scrub()`) blanks its labels with its content and properties, as the labels of
  the sealed claim itself go, except the server's own two: `resolution` and `telemetry` are what it
  keeps, so the marker body stays out of embeddings (so of recall by meaning) and decomposition.
  Re-stated from 471 (md5-guarded, 55000), delta one column in one UPDATE.
  A resolution with ciphertext of its own is still left to its own seal. No row changes: one that was
  blanked before keeps the labels it has. Pinned by
  `epigraph-service/tests/resolutions_are_claims.rs` (`a_seal_takes_the_labels_of_the_resolutions_it_blanks`,
  `a_blanked_resolution_is_not_embedded_decomposed_or_recalled`,
  `the_564_undo_restores_471s_body_and_564_re_applies`). **Deploy order:** after 471, none against the
  binaries. Undo: `docs/runbooks/564-undo.sql` (md5-guarded, idempotent), BEFORE `471-undo.sql`, which
  drops the function. **Validated on throwaway databases only.**
- **565**: `matcher_words_on_links_of_sealed_claims` (wave F1, item E-5). One UPDATE of `edges`: the
  matcher's links about claims sealed when it runs lose the verifier's rationale and the text digests in
  `features`, and the signature, signer and digest made over them. A link counts by its ends or by the
  candidate it names, so one that a supersession or a merge moved is included. A seal does the same
  (`match_candidate.rs::clear_link_words_conn`). No DDL; safe to run again. Pinned by
  `epigraph-db/tests/matcher_words_on_sealed_links.rs`. **Deploy order:** none; after a seal by an
  older binary, run the file again. Undo: `docs/runbooks/565-undo.sql` changes nothing, since the
  words cannot be restored. **Validated on throwaway databases only.**
- **568**: `publicize_workflow_rows`. NEW
  `epigraph_publicize_workflow_rows(uuid[], text)`, a maintenance-owned definer, makes the rows of
  whole workflow lineages public for a registered person who is a live admin of their group, once
  every plan claim the caller reads is public (operation atoms aside, as 524 counts them). A lineage
  that may not is an outcome with its reason. The rows' links whose tuple was their endpoint meet
  and whose two ends are public now become public; a declared one stays. Execution records and
  outcome reports follow by the triggers of 240 and 363. It writes one audit row
  (`workflow.publicized`), reserved to the definer by the RESTRICTIVE policy
  `security_events_workflow_publicize_privileged`. The act calls it only for the workflows the caller
  names; publicizing claims alone moves no row, as before. No existing body is re-stated and no row
  is changed. **Locks:** the rows, then their links, both `SKIP LOCKED` with VIS04 for one that is
  held. It refuses (55000) a database that lacks a function or column its body uses. Pinned by
  `epigraph-db/tests/workflow_publicize_migration_568.rs` and
  `epigraph-mcp/tests/workflow_share_app_role.rs`. **Deploy order:** after 524, before the binaries.
  Undo: `docs/runbooks/568-undo.sql`, before 524's, 363's and 240's. **Validated on throwaway
  databases only.**
- **569**: `take_back_read_committed`. The first statement of `epigraph_narrow_claims` and of
  `epigraph_return_workflow_rows` refuses any isolation level but READ COMMITTED (`VIS03`, 22023,
  nothing changed): since 545 a take-back waits for open writes to what it takes back and then asks
  what they wrote, which an older snapshot would not show. The services run every act under READ
  COMMITTED. Each body is read with `pg_get_functiondef` and edited, as 545 does; refuses (55000)
  over any other body. No row changes. Pinned by `epigraph-db/tests/take_back_569_570.rs`. Undo:
  `docs/runbooks/569-undo.sql`, before 545's. **Deploy order:** after 545; none against the binaries.
  **Validated on throwaway databases only.**
- **570**: `documents_go_back_with_claims`. A document that `publicize_claims` or
  `share_claims_with_team` opened together with its claims goes back when `narrow_claims` takes them
  back, unless something outside the group relies on it; its authors are asked after it. NEW
  `epigraph_paper_take_back_candidates`, `epigraph_lock_documents_for_narrowing` and
  `epigraph_narrow_act_papers`, INVOKER bodies of the maintenance-owned narrowing; no other role
  executes them. `epigraph_narrow_claims`, `epigraph_lock_claims_for_narrowing` (545),
  `epigraph_author_take_back_candidates` and `epigraph_narrow_act_authors` (516; both get one more
  argument) are edited in place; refuses (55000) over any other body of the four. The audit rows
  `paper.widened` and `paper.narrowed` are reserved to the definers (RESTRICTIVE policy
  `security_events_paper_act_privileged`), and those that were there before are not believed
  (two columns of `share_settings`), so a document opened before 570 stays where it is. No row of
  `papers` changes. **Locks:** `security_events` and `share_settings`, briefly. Start from 570's
  bodies, read with `pg_get_functiondef`, when you edit one of the four. Pinned by
  `epigraph-db/tests/take_back_569_570.rs` and `epigraph-mcp/tests/author_widening_app_role.rs`.
  Undo: `docs/runbooks/570-undo.sql`, first of all. **Deploy order:** after 569, in the same run;
  none against the binaries (an older one does not list the documents). **Validated on throwaway
  databases only.**

- **556**: `correct_ingested_author_name` (backlog wave M1222, E-14). A definer,
  `epigraph_correct_author_name(agent, name, reason)`, with which a live instance admin corrects the
  name of a PUBLIC author record that a document ingest recorded. It writes one
  `platform.custodial_act` row, act `agent.name_correct`, with both names. While admin scopes are
  armed it asks for an elevated session, and an elevated session of the servers writes nothing: the
  route and the tool then correct nothing. The key, the ORCID, the edges and the ingest's record
  stay, so a document finds the same record as before; one that gives the corrected name and no
  ORCID, the same document ingested again too, may get a record of its own. An author with an ORCID
  stays listed on each paper under the spelling that paper's ingest recorded. A blank-looking name,
  or one with an invisible character its script does not need, is refused, and so is a reason over
  2000 characters or with control or bidi characters (`AIL02`). A group's own record is answered
  like an unknown id (`AIL02`); a principal (every record whose `key_kind` is not `seed-derived`), an
  organization, a record of two ORCIDs and a merged record are refused (`AIL03`), and the refusal
  gives no reason that the caller could not read. Pinned by
  `epigraph-db/tests/author_name_correction_556.rs` and
  `epigraph-mcp/tests/ingest_author_orcid.rs`. Undo: `docs/runbooks/556-undo.sql` (idempotent);
  corrected names stay. **Deploy order:** after 476, before the binaries whose route and tool call
  it. **Validated on throwaway databases only.**

- **572**: `derives_from_mints_no_factor`. `epigraph_mint_edge_factor(edges)` (518) also returns
  early for a `derives_from` edge: it says how a claim came to be, as `derived_from` does, and no
  BBA is written for it. `edge_to_factor_type` keeps the row, and `REGENERATE_EDGE_FACTORS_SQL` and
  `mints_factor_sql` change with it, as for 518. No table, policy, grant or row changes; existing
  factors stay until `factor-audit --class D2`, then `--class C2`, re-keys or removes them.
  **Precondition** (`55000`, nothing changed): 518's body, `4f078c39ab4c00dd74f30702db712fb1`.
  Pinned by `epigraph-db/tests/neutral_relations_mint_no_factor_518.rs` and, for what belief
  propagation gives, `epigraph-api/tests/bp_atom_level_retire_apply.rs`. Undo:
  `docs/runbooks/572-undo.sql`, before `518-undo.sql`. **Deploy order:** none against the binaries.
  **Validated on throwaway databases only.**

- **573**: `alternative_views_in_force`. The view `alternative_set` (042, `security_invoker` since
  077) groups two claims only by an `alternative_of` link in force; `alt_set_decisions` (043) reads
  it and follows. `FactorRepository::bp_alternative_sets` already left a retired link out, so the
  view and belief propagation now agree on it. The columns, the owner and the pair's unique index
  stay: a retired link still occupies its pair. No table, policy, grant or row changes. Pinned by
  `epigraph-db/tests/alternative_views_573.rs`. Undo: `docs/runbooks/573-undo.sql`, in any order.
  **Deploy order:** none against the binaries. **Validated on throwaway databases only.**

## `-- no-transaction` migrations

Migration `063_idx_claims_group_current.sql` is the **first `-- no-transaction`
migration in this repo's history**. Before it, `013_code_review_hardening.sql:8-10`
and `030_atom_embedding_partial_index.sql:11` documented a manual DBA pre-step
for `CREATE INDEX CONCURRENTLY` because the team believed it impossible inside a
migration. It is not: sqlx-core 0.8.6 honours a leading `-- no-transaction` line
(`src/migrate/source.rs:127`) and sqlx-macros-core propagates the flag into the
compile-time `migrate!()` literal, so `epigraph-migrate` honours it too.

### THE RULE: one statement per `-- no-transaction` INDEX file

(A second, different shape exists for per-table policy DDL: see "Per-table
policy files" below. It applies to `126_elevated_arms.sql` only.)

Not style. sqlx-postgres 0.8.6's `execute_migration` runs
`conn.execute(&*migration.sql)` (`src/migrate.rs:280`) — the **simple query
protocol over the whole file**. PostgreSQL wraps a multi-statement simple query
in an *implicit transaction block*, and `CREATE INDEX CONCURRENTLY` inside one
fails with SQLSTATE **25001**, `CREATE INDEX CONCURRENTLY cannot run inside a
transaction block`. Interleaving `COMMIT;` between statements does not help;
that was tested. The four index statements PR-04 needed are therefore four
files, 063–066.

`crates/epigraph-db/tests/tenancy_migration_shape.rs::no_transaction_files_contain_exactly_one_statement`
is the ratchet on this. Without it, the next person merges the files back
together and the whole workspace suite goes red at once, with an error naming
sqlx rather than the edit.

Two further constraints:

* `-- no-transaction` must be the **literal first bytes of the file** — no BOM,
  no blank line, no `-- <name>.sql` header above it (every other migration in
  this tree opens with one; these four must not).
* A `-- no-transaction` file's `_sqlx_migrations` bookkeeping is **not atomic**
  with its DDL (`sqlx-postgres/src/migrate.rs:214`). Keep such files to index
  statements only, all `IF NOT EXISTS`, so a failure can never strand a column
  (or to the idempotent per-table policy shape below).

### Per-table policy files (`126_elevated_arms.sql`)

`CREATE POLICY` takes ACCESS EXCLUSIVE on its table, so a file arming many
tables in one transaction holds every one of those locks until the end. The
implicit block above is the trap: a multi-statement `-- no-transaction` file
is STILL one transaction unless it commits along the way. Unlike `CREATE INDEX
CONCURRENTLY`, a `DO` block does not refuse the implicit block, and an
interleaved `COMMIT;` DOES end it (measured on the test cluster: with a
`COMMIT;` after each table's block, a later table's lock timeout left the
earlier tables' policies in place; without it, it rolled all of them back).
PostgreSQL answers each such `COMMIT` with `WARNING: there is no transaction
in progress`; that is expected and the COMMIT commits. The shape, pinned by
`tenancy_migration_shape.rs::a_policy_arm_no_transaction_file_commits_each_table`:

* every statement is a `DO $$ … $$` block followed by its own `COMMIT;`;
* every block bounds its lock wait with `set_config('lock_timeout', '3s',
  true)` (transaction-local; a plain `SET` would outlive the file on the
  migrator's connection and apply to the next migration in the same run);
* every `CREATE POLICY` is preceded by its `DROP POLICY IF EXISTS`, so a rerun
  after a lock timeout is a no-op on the armed tables and resumes at the
  first unarmed one.

A failure leaves no `_sqlx_migrations` row and the tables before it armed;
rerun the migration.

### Recovery from a failed `CREATE INDEX CONCURRENTLY`

There is no transaction, so a failure leaves an **INVALID index** behind and no
`_sqlx_migrations` row. An operator must drop it BEFORE running the migrator
again: `IF NOT EXISTS` skips the invalid index, so a re-run without the drop
builds nothing and still records the migration as applied. If that has happened,
drop the index and apply the file by hand. To find one:

```sql
SELECT c.relname FROM pg_class c JOIN pg_index i ON i.indexrelid = c.oid
 WHERE NOT i.indisvalid;
```

```sql
DROP INDEX CONCURRENTLY <name>;   -- only then re-run the migration
```

### Production window

On a live cluster, `CREATE INDEX CONCURRENTLY` waits for every transaction older
than itself in the same database. `bin/server.rs` sets the background job pool's
`statement_timeout` to **2 700 000 ms (45 minutes)** by default, so a single
long clustering job can stall 063–066 for that long. `SET LOCAL lock_timeout` in
a `-- no-transaction` file is *legal* but useless: outside a transaction block it
is a silent no-op that emits only `WARNING: SET LOCAL can only be used in
transaction blocks`, and it would not bound this wait even if it applied. Run
these during a quiet window, or after confirming
`SELECT max(now() - xact_start) FROM pg_stat_activity WHERE state <> 'idle'` is
small.

## Tombstones

Tables that exist in the field but have no owning code. Scheduled for an
explicit `DROP TABLE IF EXISTS` inside the reserved 060–090 range — not dropped
opportunistically, because on the databases where they exist they hold key
material.

- **`ownership`** — DROPPED by migration **084** (PR-22). The pre-tenancy ACL
  table: one row per node, naming an agent and a coarse partition. Migration 071
  demoted it to a write-through shim, PR-14 deleted its whole API surface, and
  084 removed the relation, its view, its two triggers and 071's definer body.
  Listed here so a `DROP TABLE ownership` in a later migration is recognised as a
  duplicate rather than written afresh. `tenancy_transcription_log` (062)
  survives and is the only record of what the dropped rows declared;
  `docs/runbooks/084-undo.sql` is honest about what that does and does not
  recover.

- **`embedding_shares`**, **`re_encryption_keys`** — created by
  `epigraph-enterprise/migrations/001_initial_schema.sql`, never created by any
  public migration (060 deliberately skips both). Their repositories
  (`EmbeddingShareRepository`, `ReEncryptionKeyRepository`) and the MPC/PRE code
  paths that used them were deleted in PR-01 of the tenancy series. On an
  enterprise-lineage database both survive with `ON DELETE CASCADE` FKs to
  `groups` and zero readers; PR-21's corpus-wide seal verification must not
  mistake the MPC share material for live ciphertext.

## Provisioning lineage

Migration `060_group_tenancy_tables.sql` opens with a **drift guard**: it
`RAISE`s if any of seven group-tenancy tables already exists in a shape it did
not create (`pattern_templates`, the eighth, is identical in both lineages and
carries no sentinel). This is deliberate. Seven of its eight tables also exist in the
`epigraph-enterprise` schema with different columns, CHECK constraints and
`ON DELETE` actions, and `CREATE TABLE IF NOT EXISTS` is silent about that — the
migration would report success while applying none of its guarantees. If you hit
that error, reconcile the tables to the 060 shape by hand and re-run; do not
hand-insert a `_sqlx_migrations` row.

### Why 091 and not 060

`alternative_of_uniq_ignores_retracted` was written as `060` and merged to
`main` in #411 while this table still ended at "039+: public next" — nothing
recorded that #408 had already claimed `060`. Git does not catch it: the two
files have different names, so they merge cleanly and the collision only
appears when sqlx sees version 60 already applied under a different checksum
and panics the api binary on startup.

It was renumbered to `091` rather than renumbering #408's 21 migrations,
because it was applied to **no** database at the time (prod `_sqlx_migrations`
max was 59) and because #408 reserved the range first. That window existed only
because #411 had not yet been deployed; had it shipped first, moving it would
itself have been the panic scenario and #408 would have had to shift instead.

**The lesson for this table:** a reservation that lives only on an unmerged
branch protects nothing. Record the range here, on `main`, when the branch is
opened — not when it lands.

### The epigraph-internal overlap

`epigraph-internal` allocated `060`–`112` (110 migration files, `060_prov_o_agent_typing`
onward) long before the tenancy series reserved `060`–`090`, so the two ranges
overlap outright. This is recorded rather than fixed, because internal no
longer shares a deployed database's `_sqlx_migrations`: on 2026-09-02 no row
of the long-lived database matched an internal migration's description.

That is a dated measurement of one database. Check any other database before
assuming it holds there. If a database is ever found that
ran internal *and* is targeted by public migrations, `060`–`112` is a minefield
there and public must allocate above `112` for that database.

**The 092–099 tenancy block sits inside internal's 060–112, and that is a known
consequence of the reservation, not an oversight.** It rests on exactly the
measurement above and on nothing else; it was not re-run when 092 was claimed
on 2026-09-16. If a database is found that ran internal, the whole `092`–`099` reservation is void for that database and the rule in the
paragraph above applies instead.

Note also that `crates/epigraph-api/src/migrate.rs::embedded_migrator` sets
`migrator.set_ignore_missing(true)`, so a *gap* is tolerated but a *checksum
mismatch* is not. Prod's missing version 35 is the benign case: there is no
public `035_*.sql` at all, 035 belongs to internal, and prod's 036/037/038
descriptions match the public filenames.

Since issue #492 the flag no longer hides a database that carries migrations
the binary does not embed: `run_migrations` refuses, before applying anything,
when `_sqlx_migrations` holds a successful version the binary does not embed,
unless `--allow-db-ahead` / `EPIGRAPH_MIGRATE_ALLOW_DB_AHEAD=1` opts in to a
rollback. That covers versions above the binary's head AND versions that fill a
gap below it — a newer build's file in this README's reserved headroom
(`093`–`099`) or held block (`102`–`104`) sits below a head-`106` binary's head
and is exactly as unknown to it. The only tolerated unknown is internal's
`035`, listed in `crates/epigraph-api/src/migrate.rs::KNOWN_FOREIGN_VERSIONS`
on the strength of the 2026-09-02 measurement above; any other version found on
a deployed database must be identified and either added there with its
provenance or dealt with by the opt-in. Consequences, all deliberate:

* a database that ever ran internal's `060`–`112` trips the refusal (see the
  paragraph above);
* a database migrated by a `feat/operator-scoped-ownership` build (`102`/`103`)
  is refused by a `main` build that does not embed them, until that branch
  lands.

## Migration Order

The migrator applies the files in version order, from an empty database to
this directory's head.

- **`001_initial_schema.sql`** is one file collapsed from the pre-split
  repository's migrations 001–097 (kernel subset, per its header): agents,
  claims, evidence, reasoning traces, edges and their indexes among its 60
  `CREATE TABLE` statements. The seven per-table files an earlier revision
  of this section listed (`001_create_extensions.sql` through
  `007_create_indexes.sql`) do not exist. `001` itself runs
  `CREATE EXTENSION IF NOT EXISTS` for `pg_trgm`, `uuid-ossp` and `vector`.
- **`002` onward** are incremental; each is described in "Version range
  coordination with epigraph-internal" above. The version space has gaps and
  that list is not in numeric order, so read the head from the directory
  (`ls migrations/*.sql | tail -1`).

## Schema Overview

### Core Tables

| Table | Purpose | Key Columns |
|-------|---------|-------------|
| `agents` | Cryptographic identities | `id`, `public_key` (32 bytes Ed25519) |
| `claims` | Epistemic assertions | `id`, `content`, `truth_value` [0.0, 1.0], `embedding` vector(1536) |
| `evidence` | Supporting materials | `id`, `content_hash`, `evidence_type`, `signature` (64 bytes) |
| `reasoning_traces` | Reasoning provenance | `id`, `claim_id`, `reasoning_type`, `confidence` [0.0, 1.0] |
| `trace_parents` | DAG edges (reasoning dependencies) | `trace_id`, `parent_id` |
| `edges` | LPG-style relationships | `source_id`, `target_id`, `relationship` |

### Label Property Graph (LPG) Features

All core tables include:
- **labels** (`TEXT[]`) - Categorization tags (e.g., `['verified', 'scientific']`)
- **properties** (`JSONB`) - Flexible key-value metadata

### Key Design Decisions

#### 1. UUID Primary Keys
- Matches Rust `Uuid` type in `epigraph-core`
- Uses `gen_random_uuid()` from uuid-ossp extension
- Enables distributed ID generation without coordination

#### 2. Bounded Truth Values
- `truth_value DOUBLE PRECISION CHECK (>= 0.0 AND <= 1.0)`
- Matches `TruthValue` type in `crates/epigraph-core/src/truth.rs`
- 0.0 = definitely false, 0.5 = uncertain, 1.0 = definitely true

#### 3. Cryptographic Integrity
- `content_hash` BYTEA(32) - BLAKE3 hashes
- `public_key` BYTEA(32) - Ed25519 public keys
- `signature` BYTEA(64) - Ed25519 signatures
- CHECK constraints ensure correct byte lengths

#### 4. Vector Embeddings
- `embedding vector(1536)` - OpenAI text-embedding-3-small
- HNSW index for fast approximate nearest neighbor search
- Enables semantic search with cosine similarity

#### 5. DAG Structure for Reasoning
- `trace_parents` junction table represents reasoning dependencies
- Prevents circular reasoning (cycles detected at application layer)
- Enables lineage queries via recursive CTEs

#### 6. Circular FK Resolution
- `claims.trace_id` FK (`claims_trace_id_fkey`) is added after both tables exist, at the end of `001_initial_schema.sql`
- Allows claims and traces to reference each other
- Uses `ON DELETE SET NULL` to prevent cascade issues

#### 7. LPG Edges Table
- Generic `edges` table for flexible graph relationships
- Complements fixed schema FKs
- Supports typed, property-decorated edges between any entities
- Example: claim "supports" claim, agent "endorses" claim

## Index Strategy

### Vector Similarity
- **HNSW** index on `claims.embedding` (fast for < 1M vectors)
- For larger datasets, consider migrating to IVFFlat with `lists = sqrt(num_rows)`

### GIN Indexes
- All `labels` columns (array containment queries)
- All `properties` columns (JSONB key/value queries)

### B-tree Indexes
- Primary keys (automatic)
- Foreign keys (forward and reverse lookups)
- `truth_value` (filtering and sorting)
- Composite indexes for common query patterns

### Partial Indexes
- High-truth claims (`truth_value >= 0.7`) for verified queries
- Low-truth claims (`truth_value <= 0.3`) for disputed queries
- Non-null embeddings for semantic search

## Running Migrations

Use the `epigraph-migrate` binary. It applies every migration embedded in the
build, records each in `_sqlx_migrations`, and verifies the schema head before
and after (`crates/epigraph-api/src/migrate.rs`):

```bash
# The migration login needs DDL privilege; see docs/deploy.md.
MIGRATION_DATABASE_URL="postgres://user:pass@localhost:5432/epigraph" \
  cargo run -p epigraph-api --bin epigraph-migrate
```

For a test database, create a fresh one whose name ends in `_test` and migrate
it from empty (the repository's `CLAUDE.md`, "Test database").

Two things an earlier revision of this section recommended do not apply:

- **`sqlx migrate revert`** has nothing to run: this directory holds no
  `.down.sql` files. A migration that can be reversed says how in its own
  header or ships a script in `docs/runbooks/` (`NNN-undo.sql`).
- **A `psql -f` loop over `migrations/*.sql`** writes no `_sqlx_migrations`
  rows, so the checksum ledger the top of this file describes is bypassed and
  a database prepared that way then fails every `sqlx::migrate!` run. No script
  in the repo does this any more: build test databases with `epigraph-migrate`
  (see "Test database" in `CLAUDE.md`).

## Schema Validation

### Critical Invariants

The following invariants MUST be maintained:

1. **Truth values bounded**: `0.0 <= truth_value <= 1.0`
2. **No cycles in reasoning DAG**: Application layer must validate before insert
3. **Hash lengths correct**: BLAKE3 = 32 bytes, Ed25519 keys = 32 bytes, Ed25519 sigs = 64 bytes
4. **Signatures require signers**: `signature IS NOT NULL` implies `signer_id IS NOT NULL`
5. **No self-referencing traces**: `trace_id != parent_id` in `trace_parents`

### Test Queries

```sql
-- Verify no truth values out of bounds
SELECT COUNT(*) FROM claims WHERE truth_value < 0.0 OR truth_value > 1.0;
-- Should return 0

-- Verify all signed evidence has a signer
SELECT COUNT(*) FROM evidence WHERE signature IS NOT NULL AND signer_id IS NULL;
-- Should return 0

-- Verify no self-referencing traces
SELECT COUNT(*) FROM trace_parents WHERE trace_id = parent_id;
-- Should return 0

-- Verify hash lengths
SELECT COUNT(*) FROM claims WHERE octet_length(content_hash) != 32;
SELECT COUNT(*) FROM evidence WHERE octet_length(content_hash) != 32;
-- Both should return 0
```

## Performance Monitoring

```sql
-- Index usage statistics
SELECT schemaname, tablename, indexname, idx_scan, idx_tup_read
FROM pg_stat_user_indexes
WHERE schemaname = 'public'
ORDER BY idx_scan ASC;

-- Table sizes
SELECT
    tablename,
    pg_size_pretty(pg_total_relation_size('public.'||tablename)) AS size
FROM pg_tables
WHERE schemaname = 'public'
ORDER BY pg_total_relation_size('public.'||tablename) DESC;

-- Vector index performance (claims)
EXPLAIN ANALYZE
SELECT id, content, truth_value
FROM claims
WHERE embedding IS NOT NULL
ORDER BY embedding <=> '[0.1, 0.2, ...]'::vector
LIMIT 10;
```

## Future Considerations

### Partitioning
For very large datasets (> 100M claims), consider partitioning:
- `claims` by `created_at` (monthly or yearly)
- `evidence` by `claim_id` hash
- `edges` by `source_type`

### Archival
Low-activity claims can be archived to cold storage:
- Move claims with `truth_value < 0.1` and no recent updates
- Maintain lineage in archived state

### Replication
For high availability:
- PostgreSQL logical replication for read replicas
- pgvector indexes rebuild automatically on replicas

## References

- [pgvector Documentation](https://github.com/pgvector/pgvector)
- [HNSW Algorithm](https://arxiv.org/abs/1603.09320)
- [PostgreSQL GIN Indexes](https://www.postgresql.org/docs/current/gin.html)
- [TruthValue Type](../crates/epigraph-core/src/truth.rs)
