//! PR-17: does row-level security actually filter, and does the application
//! still work under it?
//!
//! # THE VACUITY PROBLEM, WHICH IS THE WHOLE DESIGN CONSTRAINT OF THIS FILE
//!
//! `DATABASE_URL` is `epigraph` in CI (`.github/workflows/ci.yml`) and on every
//! developer host. That role is `rolsuper` and `rolbypassrls`, and it OWNS every
//! protected table. In PostgreSQL a policy filters every role except the owner
//! and `BYPASSRLS` holders, so **a test that connects on `DATABASE_URL` and
//! asserts anything about row visibility passes vacuously** — a completely wrong
//! policy set, or none at all, is invisible to it.
//!
//! `epigraph_app` is `NOLOGIN` (migration 060) and there is no second
//! login-capable non-bypass role, so there is no second DSN to open either. The
//! only lever is `SET SESSION AUTHORIZATION`, which is superuser-only and is
//! exactly what `viewer_fixture::as_role` wraps. **Every behavioural test in
//! this file goes through it**, and each one carries a calibration assertion
//! showing the instrument can fail — a negative-only suite is satisfied by a
//! policy that returns nothing to anybody.
//!
//! `grant_app_privileges` is called first in each, because migration 060 issues
//! no GRANT of its own and a bare `as_role` block dies on
//! `42501 permission denied for table claims` — a plausible-looking error that
//! has nothing to do with tenancy and would mask the assertion under test.
//! (Migration 077 now issues those grants too; the fixture call is kept because
//! it is what makes the test independent of that.)
//!
//! # The three classes here
//!
//! * **Catalog** — the `pg_policy.polcmd` per-command coverage table. Plan §0.2
//!   D4 requires it to be enumerated FROM THE CATALOG, never from the migration
//!   text; that is what would have caught the `agents` FOR-SELECT-only trap.
//!   A catalog check proves a policy EXISTS per command; it never proves the
//!   policy FILTERS. That is why it is only part of the file.
//! * **Behavioural** — the named regressions and the acceptance items, each run
//!   as a non-owner, non-bypass role against real repository code wherever one
//!   exists.
//! * **Unstamped-negative, and the predicate-shape ratchet** — added after
//!   review found three policy arms that referenced only ROW columns and
//!   therefore filtered nothing. The first two classes were both green through
//!   that, and the reason is worth stating: the catalog half scores `USING
//!   (true)` as full SELECT coverage, and every behavioural test stamped the
//!   session GUCs before asserting, so none of them constructed the state a
//!   request-path connection is actually in. See the section header further
//!   down.

mod viewer_fixture;

use sqlx::PgPool;
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;
use viewer_fixture as fixture;

/// Commands a policy can cover, as `pg_policy.polcmd` spells them.
///
/// `'*'` is `FOR ALL` and covers all four.
const COMMANDS: &[(char, &str)] = &[
    ('r', "SELECT"),
    ('a', "INSERT"),
    ('w', "UPDATE"),
    ('d', "DELETE"),
];

/// Commands deliberately left uncovered, with the reason, as
/// `(table, command, why)`.
///
/// **This is an exact-set ratchet.** A table/command pair that stops being
/// covered and is not listed here fails the build, and a pair listed here that
/// IS covered fails it too — so the register cannot rot in either direction.
/// Plan §0.2 D4 asks for exactly this shape: "every table with `visibility` has
/// an RLS policy for each of SELECT/INSERT/UPDATE/DELETE, **or a recorded
/// exemption**".
///
/// Every entry is a default-deny. An absent policy in PostgreSQL denies the
/// command outright; none of these is a permissive gap.
const DELIBERATELY_UNCOVERED: &[(&str, &str, &str)] = &[
    (
        "agents",
        "DELETE",
        "Agents are never deleted through the app role. An agent row IS a \
         principal and is referenced by claims.agent_id; deletion is a \
         maintenance operation on the maintenance pool, where epigraph_bypass() \
         admits it.",
    ),
    (
        "security_events",
        "UPDATE",
        "The actor log is append-only. Default-deny is now one of three \
         controls, not the whole of it: PR-18a's migration 082 adds the \
         `security_events_no_mutate` BEFORE UPDATE OR DELETE trigger and \
         REVOKEs UPDATE and DELETE from epigraph_app. The pair stays HERE and \
         not deleted because a trigger is not a `pg_policy` row — the command \
         is still uncovered, which is what this register measures.",
    ),
    (
        "security_events",
        "DELETE",
        "Same as UPDATE: an actor must not be able to erase its own audit \
         trail. The plan put the trigger 'in 078'; under migrations/README.md \
         that is PR-18's 082, which now ships it. The trigger is the control \
         that also binds the TABLE OWNER, which RLS does not; the REVOKE and \
         this default-deny are the other two.",
    ),
    // ---- PR-18a: the four D4 tables. -------------------------------------
    //
    // 080 creates `privatization_plans` and `privatization_plan_items` with
    // ENABLE + FORCE and NO POLICY AT ALL, which is full default deny on all
    // four commands. That is deliberate and it is the honest posture for
    // PR-18a, which ships no reader and no writer of either table: the preview
    // routes are 18b and the apply/revert handlers are 18c. A read policy with
    // no consumer is a grant nobody asked for.
    //
    // Because this register is exact in BOTH directions, a slice cannot add a
    // policy to either table without deleting the matching row here in the same
    // commit — which is the property that makes the eight rows worth their
    // weight rather than boilerplate.
    //
    // AMENDED THREE TIMES. The first amendment recorded that 18b's SECOND slice
    // did not do what the paragraph above predicts: it shipped the selection
    // pass as a repo-layer computation with no route, no persisted plan and
    // therefore no policy, because adding one needs a migration and no number
    // was assigned to it. THE THIRD SLICE CLAIMED 087 AND DID. The four
    // SELECT/INSERT pairs the paragraph above predicted are gone from this
    // register, deleted in the same commit as
    // `migrations/087_privatization_plan_policies.sql`.
    //
    // THE FOURTH SLICE CLAIMED 088 AND TOOK BOTH UPDATE PAIRS. They were
    // assigned here by name — "State transitions (approve, dispatch, cursor
    // advance) are 18c's apply/revert handlers, on the maintenance pool" and
    // "Per-item state (applied/skipped/failed/reverted) is 18c's handler" — and
    // `migrations/088_privatization_plan_state_policies.sql` is that slice
    // arriving. Both rows are deleted in the same commit as the migration,
    // which is the property that makes this register worth its weight rather
    // than being a comment style.
    //
    // What is left is DELETE on both tables, and their owners are unchanged.
    // Migration 080's header states the whole-slice expectation and is FROZEN by
    // the applied-checksum rule, so it cannot be corrected there; that
    // disagreement is recorded rather than resolved by silence, which is this
    // register's own culture rule.
    (
        "privatization_plans",
        "DELETE",
        "A plan is the record that a privatization was attempted and is never \
         deleted. Nothing is expected to claim this pair.",
    ),
    (
        "privatization_plan_items",
        "DELETE",
        "Items cascade with their plan and are never deleted individually; the \
         FK carries ON DELETE CASCADE, which does not consult a policy.",
    ),
    (
        "privatization_audit",
        "UPDATE",
        "Append-only, by the same three controls as security_events: 082's \
         `privatization_audit_no_mutate` trigger, its REVOKE of UPDATE and \
         DELETE from epigraph_app, and this default-deny. The trigger is the \
         only one of the three that also binds the table owner.",
    ),
    (
        "privatization_audit",
        "DELETE",
        "Same as UPDATE. The audit trail of a privatization outlives the plan \
         it describes; the FK to privatization_plans is ON DELETE RESTRICT \
         precisely so a plan cannot take its own record with it.",
    ),
    (
        "instance_admins",
        "DELETE",
        "Revocation is a `revoked_at` stamp, never a DELETE: the row is the \
         record that the authority once existed. 083 grants INSERT and UPDATE \
         to a bypass-only policy pair so the operator CLI can grant and revoke \
         on the maintenance role, and deliberately stops short of FOR ALL, \
         which would have covered DELETE too.",
    ),
    // `(operator_links, UPDATE)` was listed here until migration 191 (backlog
    // 4dec90c2) gave the retire verb a definer-only UPDATE policy; the
    // retire-only guard keeps every other change refused.
    (
        "operator_links",
        "DELETE",
        "The row is the record that the link was declared (107), written once \
         and only ever retired in place (191's retire-only guard). Re-pointing \
         an agent to a different operator is a deliberate superuser act, never \
         an application path. Under FORCE the absent policy default-denies \
         every non-superuser role, which is the control.",
    ),
    (
        "evidence_visibility_pins",
        "UPDATE",
        "A pin (110) is written and removed, never edited: `hide-evidence \
         --apply` INSERTs it and `reown-reverse` DELETEs it, both on a \
         maintenance session (the bypass-only INSERT and DELETE policies). \
         Under FORCE the absent UPDATE policy default-denies every non-superuser \
         role, and 110 grants UPDATE to nobody.",
    ),
    (
        "platform_roles",
        "DELETE",
        "The custodian role's catalog (123) is never shrunk: an assignment names its \
         role by key (ON DELETE RESTRICT), and the audit trail names roles that must keep \
         resolving. Under FORCE the absent DELETE policy default-denies every \
         non-superuser role, and 123 grants DELETE to nobody.",
    ),
    (
        "role_assignments",
        "DELETE",
        "An assignment is ended by its `revoked_at` stamp, never deleted: the row is the \
         record that the authority existed, from when to when (123). The bypass-only \
         INSERT and UPDATE pair stops short of FOR ALL on purpose (083's instance_admins \
         pair is the template), 123 grants DELETE to nobody, and the update guard admits \
         only the one revoke.",
    ),
    (
        "group_role_bindings",
        "DELETE",
        "A role-to-group binding (165) is ended by its `revoked_at` stamp, never deleted: \
         the row is the record that a role conferred a group's membership, from when to \
         when. The bypass-only INSERT and UPDATE pair stops short of FOR ALL on purpose \
         (123's role_assignments pair is the template), 165 grants DELETE to nobody, its \
         update guard admits only the one end, and its delete guard refuses every role.",
    ),
    (
        "passkey_enrollments",
        "DELETE",
        "An enrollment ticket (124) is never deleted: it ends by expiring or by its one \
         consumption, and the passkey it admitted names it (ON DELETE RESTRICT). Under FORCE \
         the absent DELETE policy default-denies every non-superuser role, and 124 grants \
         DELETE to nobody.",
    ),
    (
        "person_authenticators",
        "DELETE",
        "A passkey (124) is ended by its revoke stamp, never deleted: the row is the record \
         of what the human could assert with, and later ceremonies' evidence names it. Under \
         FORCE the absent DELETE policy default-denies every non-superuser role, and 124 \
         grants DELETE to nobody.",
    ),
    (
        "elevation_tickets",
        "DELETE",
        "An elevation ticket (125) is never deleted: it ends by expiring or by its one \
         assertion (confirmed or refused), and a confirmed ticket's session names it (ON DELETE \
         RESTRICT). Under FORCE the absent DELETE policy default-denies every non-superuser \
         role, and 125 grants DELETE to nobody.",
    ),
    (
        "elevation_sessions",
        "DELETE",
        "An elevation session (125) is ended by its one end stamp, never deleted: the row is \
         the record of who read elevated, when, under which assignment and passkey. Under FORCE \
         the absent DELETE policy default-denies every non-superuser role, and 125 grants \
         DELETE to nobody.",
    ),
    (
        "elevated_access",
        "UPDATE",
        "The log of elevated reads (127) is append-only: a row is the subject's record of who \
         read their group's rows, when and why, and nothing edits it. Under FORCE the absent \
         UPDATE policy default-denies every non-superuser role, 127 grants UPDATE to nobody, and \
         its change guard refuses (ELV03) even a superuser.",
    ),
    (
        "elevated_access",
        "DELETE",
        "The log of elevated reads (127) is append-only, as for UPDATE. Under FORCE the absent \
         DELETE policy default-denies every non-superuser role, 127 grants DELETE to nobody, and \
         its change guard refuses (ELV03) even a superuser.",
    ),
    (
        "pending_admin_acts",
        "DELETE",
        "A pending admin act (130) is never deleted: a proposed, confirmed, refused or \
         consumed act is the record the offline verifier re-checks. Under FORCE the absent \
         DELETE policy default-denies every non-superuser role, and 130 grants DELETE to \
         nobody.",
    ),
    // ---- Migration 459: a prompt snapshot's named parts. ---------------------
    (
        "agent_prompt_snapshot_parts",
        "UPDATE",
        "A prompt snapshot's part (459) is the record of what an agent ran; a changed prompt is \
         a new snapshot. Under FORCE the absent UPDATE policy default-denies every \
         non-superuser role, 459 grants UPDATE to nobody, and its append-only guards refuse \
         UPDATE, DELETE and TRUNCATE for every role, a superuser included, short of disabling \
         triggers.",
    ),
    (
        "agent_prompt_snapshot_parts",
        "DELETE",
        "A prompt snapshot's part (459) is never deleted, as its snapshot (161). Under FORCE \
         the absent DELETE policy default-denies every non-superuser role, 459 grants DELETE to \
         nobody, and its append-only guards refuse UPDATE, DELETE and TRUNCATE for every role, \
         a superuser included, short of disabling triggers.",
    ),
    // ---- Migration 161: agent identity lineage. -----------------------------
    (
        "agent_prompt_blobs",
        "UPDATE",
        "A prompt blob (161) is content-addressed by the BLAKE3 of its raw bytes, so the \
         content under a hash must never change. Under FORCE the absent UPDATE policy \
         default-denies every non-superuser role, 161 grants UPDATE to nobody, and its \
         append-only guards refuse UPDATE, DELETE and TRUNCATE for every role, \
         a superuser included, short of disabling triggers.",
    ),
    (
        "agent_prompt_blobs",
        "DELETE",
        "A prompt blob (161) is referenced by the snapshots that ran it and is never \
         deleted. Under FORCE the absent DELETE policy default-denies every non-superuser \
         role, 161 grants DELETE to nobody, and its append-only guards refuse UPDATE, \
         DELETE and TRUNCATE for every role, a superuser included, short of disabling \
         triggers.",
    ),
    (
        "agent_prompt_snapshots",
        "DELETE",
        "A prompt snapshot (161) is the record of what an agent ran and when; it is never \
         deleted. Under FORCE the absent DELETE policy default-denies every non-superuser \
         role, 161 grants DELETE to nobody, and its guards refuse DELETE and TRUNCATE for \
         every role, a superuser included, short of disabling triggers.",
    ),
    (
        "agent_succession",
        "UPDATE",
        "A succession row (161) is a host attestation recorded once; nothing edits it. Under \
         FORCE the absent UPDATE policy default-denies every non-superuser role, 161 grants \
         UPDATE to nobody, and its append-only guards refuse UPDATE, DELETE and TRUNCATE \
         for every role, a superuser included, short of disabling triggers.",
    ),
    (
        "agent_succession",
        "DELETE",
        "A succession row (161) is the lineage record the history read walks; it is never \
         deleted. Under FORCE the absent DELETE policy default-denies every non-superuser \
         role, 161 grants DELETE to nobody, and its append-only guards refuse UPDATE, \
         DELETE and TRUNCATE for every role, a superuser included, short of disabling \
         triggers.",
    ),
    // ---- Migration 240: a workflow's recorded runs. --------------------------
    (
        "behavioral_executions",
        "DELETE",
        "A recorded run (240) is never deleted by the application: 118 revoked its DELETE \
         grant, and no route or tool removes a run. Under FORCE the absent permissive \
         DELETE policy default-denies every non-superuser role, and 240's restrictive \
         `behavioral_executions_delete_owner` would hold a delete to the owner group's \
         writers if one were ever added.",
    ),
    // ---- Migration 421: the provenance ledger. -------------------------------
    // (UPDATE is covered by `provenance_log_maintenance_update`, the follow
    // arms' write path; the application role holds no UPDATE.)
    (
        "provenance_log",
        "DELETE",
        "A provenance row (421) is never deleted: 118 revoked the application's DELETE \
         grant, and 421's append-only trigger refuses every DELETE whoever issues it. \
         Under FORCE the absent permissive DELETE policy default-denies every \
         non-superuser role, and 421's restrictive `provenance_log_delete_owner` would \
         hold a delete to the owner group's writers if one were ever admitted.",
    ),
    // ---- Migration 221: hierarchical outcome reports. ----------------------
    // (UPDATE is covered since 363 by `workflow_outcome_reports_maintenance_update`,
    // the follow trigger's write path; the application role holds no UPDATE.)
    (
        "workflow_outcome_reports",
        "DELETE",
        "An outcome report (221) is never deleted by the application; it goes with its \
         workflow row (ON DELETE CASCADE). Under FORCE the absent permissive DELETE \
         policy default-denies every non-superuser role, 221 grants the application \
         SELECT and INSERT only, and 363's restrictive \
         `workflow_outcome_reports_delete_owner` would hold a delete to the owner group's \
         writers if one were ever added.",
    ),
    (
        "workflows",
        "DELETE",
        "A workflow row (183) is never deleted by the application: deprecation lowers its \
         truth value, and no route or tool removes a row. Under FORCE the absent permissive \
         DELETE policy default-denies every non-superuser role, and 183's restrictive \
         `workflows_delete_owner` would hold a delete to the owner group's writers if one \
         were ever added.",
    ),
    (
        "role_agents",
        "DELETE",
        "A role attachment (166) is ended by its detach stamp, never deleted: the row is the \
         record that the agent belonged to the role, from when to when. Under FORCE the \
         absent DELETE policy default-denies every non-superuser role, 166 grants DELETE to \
         nobody, and its guards refuse DELETE and TRUNCATE for every role, a superuser \
         included, short of disabling triggers.",
    ),
    (
        "group_invitations",
        "DELETE",
        "A team-group invitation (263) is answered, never deleted: an accepted or declined \
         row is the record of who invited whom and what was decided. Under FORCE the absent \
         DELETE policy default-denies every non-superuser role, and 263 grants DELETE to \
         nobody.",
    ),
    (
        "agent_scopes",
        "DELETE",
        "A declared agent scope (356) is ended by its revoke stamp, never deleted: the row is \
         the record of what the agent was declared to do, where and from when to when. Under \
         FORCE the absent DELETE policy default-denies every non-superuser role, 356 grants \
         DELETE to nobody, and its guard refuses DELETE and TRUNCATE for every role, a \
         superuser included, short of disabling triggers.",
    ),
    (
        "paper_ingest_records",
        "UPDATE",
        "A recorded paper ingest (366) is written once, at the ingest, and never changed: it \
         is the record of who ran that ingest, for whom, with which snapshot and workflow. \
         Under FORCE the absent UPDATE policy default-denies every non-superuser role, and \
         366 grants UPDATE to nobody (the application role holds no privilege on the table).",
    ),
    (
        "paper_ingest_records",
        "DELETE",
        "A recorded paper ingest (366) is never deleted by a session: it goes only with its \
         paper or its agent, by the foreign keys' cascade. Under FORCE the absent DELETE \
         policy default-denies every non-superuser role, and 366 grants DELETE to nobody.",
    ),
    (
        "agent_identity_links",
        "DELETE",
        "An agent identity link (371) is ended by its revoke stamp, never deleted: the row is \
         the record that an admin linked an ingest author record to a person, and when it \
         was unlinked. Under FORCE the absent DELETE policy default-denies every \
         non-superuser role, 371 grants DELETE to nobody, and its guard refuses DELETE and \
         TRUNCATE for every role, a superuser included, short of disabling triggers.",
    ),
    // ---- Migration 380: packet-submit idempotency records. ----------------
    (
        "submit_idempotency_records",
        "UPDATE",
        "A submit's idempotency record (380) is written once, on the submit's own \
         transaction, and answers every repeat of its key; nothing edits it. Under FORCE \
         the absent UPDATE policy default-denies every non-superuser role, and 380 grants \
         the application SELECT and INSERT only.",
    ),
    (
        "submit_idempotency_records",
        "DELETE",
        "A submit's idempotency record (380) is never deleted by the application; no \
         retention runs yet (380's header). Under FORCE the absent DELETE policy \
         default-denies every non-superuser role, and 380 grants the application SELECT \
         and INSERT only.",
    ),
    // ---- Migration 425: workflow runs. -------------------------------------
    (
        "workflow_runs",
        "UPDATE",
        "A workflow run (425) records the generation it locked when it was started; \
         nothing edits it. Under FORCE the absent UPDATE policy default-denies every \
         non-superuser role, and 425 grants the application SELECT and INSERT only.",
    ),
    (
        "workflow_runs",
        "DELETE",
        "A workflow run (425) is never deleted by the application; it goes only with its \
         workflow row (FK cascade) and no retention runs yet (425's header). Under FORCE \
         the absent DELETE policy default-denies every non-superuser role, and 425 grants \
         the application SELECT and INSERT only.",
    ),
    // ---- Migration 439: recorded claims:admin borrows. --------------------
    (
        "admin_borrow_acts",
        "UPDATE",
        "A recorded claims:admin borrow (439) is written once, by its recorder definer on \
         the borrowed transaction, and is the record the claims trigger reads; nothing edits \
         it. Under FORCE the absent UPDATE policy default-denies every non-superuser role, \
         and 439 grants the application no privilege on the table.",
    ),
    (
        "admin_borrow_acts",
        "DELETE",
        "A recorded claims:admin borrow (439) is never deleted by a session: it is the \
         record of which admin borrowed the server agent's stamp for which claim. Under \
         FORCE the absent DELETE policy default-denies every non-superuser role, and 439 \
         grants DELETE to nobody.",
    ),
];

/// Every relation the migrations FORCE.
///
/// Transcribed, not derived: a test that asked the catalog which relations are
/// protected and then checked that those relations are protected would pass
/// whatever the migration did. `rls_canary` is absent because 078 FORCEs it at
/// creation and 079's array omits it.
///
/// # It was "079's array" until PR-18a
///
/// 079 flips thirty-five relations in one file. The four D4 tables are FORCEd by
/// the migrations that CREATE them — 080, 082 and 083 — because 079 is applied
/// and frozen, so this constant's referent is now the catalog's FORCEd set
/// rather than any one file's transcription.
/// `locked_decisions.rs::d4_the_force_array_is_tier_a_plus_the_control_tables`
/// is what pins the two together, and it is a TOTAL comparison against
/// `pg_class.relforcerowsecurity`.
const PROTECTED: &[&str] = &[
    "claims",
    "evidence",
    "edges",
    "triples",
    "entity_mentions",
    "claim_versions",
    "mass_functions",
    "ds_combined_beliefs",
    "ds_bayesian_divergence",
    "claim_frames",
    "challenges",
    "reasoning_traces",
    "experiment_triples",
    "experiment_entity_mentions",
    "claim_clusters",
    "claim_cluster_membership",
    "claim_neighborhood_membership",
    "claim_signature_revocations",
    "frames",
    "contexts",
    "perspectives",
    "communities",
    "recall_events",
    "groups",
    "group_memberships",
    "group_key_epochs",
    "agents",
    "jobs",
    "security_events",
    "claim_encryption",
    "claim_version_encryption",
    "evidence_encryption",
    "edge_encryption",
    "privatization_plans",
    "privatization_plan_items",
    "privatization_audit",
    "instance_admins",
    "operator_links",
    "evidence_visibility_pins",
    "platform_roles",
    "role_assignments",
    "passkey_enrollments",
    "person_authenticators",
    "elevation_tickets",
    "elevation_sessions",
    "elevated_access",
    "pending_admin_acts",
    "agent_prompt_blobs",
    "agent_prompt_snapshots",
    // The parts of a snapshot (459), as 161's three.
    "agent_prompt_snapshot_parts",
    "agent_succession",
    "group_role_bindings",
    "role_agents",
    "workflows",
    "readable_set_epochs",
    "atlas_map_runs",
    "atlas_map_levels",
    "workflow_outcome_reports",
    "behavioral_executions",
    "group_invitations",
    // The five harvester tables (062's two, 173's two, 347's one) left this
    // list when migration 354 dropped them.
    // Migration 356 (backlog d7ee64a6): 166's posture, privileged policies only.
    "agent_scopes",
    // Migration 366 (backlog b7354adc): the same posture, privileged policies only.
    "paper_ingest_records",
    // Migration 371 (backlog 44146638): 356's posture, privileged policies only.
    "agent_identity_links",
    // Migration 380 (backlog 7849aac6): each principal's own rows only.
    "submit_idempotency_records",
    // Migration 421 (backlog 95c3f4fc): each row carries its record's tenancy.
    "provenance_log",
    // Migration 423 (backlog 16f30831): a row is readable when its record is;
    // writes are the maintenance-owned sync trigger's and maintenance's only.
    "external_identifiers",
    // Migration 425 (backlog e85a6d5f): 380's posture, each principal's own runs.
    "workflow_runs",
    // Migration 426 (backlog 75d6dd3c): an experiment carries its hypothesis's
    // tenancy, a result its experiment's.
    "experiments",
    "experiment_results",
    // Migration 472 (backlog 75d6dd3c): an analysis carries the tenancy of the
    // claims it concludes on.
    "analyses",
    // Migration 439 (backlog 96c04e99): 356's posture, privileged policies only.
    "admin_borrow_acts",
    // Migration 442 (backlog 15fc940e): maintenance-only, one bypass-only policy
    // for every command.
    "experiment_entities",
    // Migration 485 (backlog f4d3d65f): 442's posture.
    "tasks",
    // Migration 537 (backlog 75d6dd3c): 442's posture.
    "source_artifacts",
    // Migration 538: a row is read with the records it names.
    "events",
    "learning_events",
    // Migration 449 (backlog 770e32e0): a vector carries its evidence row's
    // tenancy.
    "evidence_embeddings",
    // Migration 471 (backlog 915dc064): the record of a resolution claim
    // carries that claim's tenancy.
    "claim_resolutions",
];

// ===========================================================================
// Catalog: the polcmd coverage table
// ===========================================================================

/// Every protected relation carries ENABLE **and** FORCE.
///
/// Both flags, not one. `repos/entity_type.rs` already pins the converse trap
/// in `force_without_enable_is_not_satisfied` — "with `relrowsecurity = false`
/// it applies NO policy at all" — and migration 079 refuses to run against a
/// table 077 missed, for the same reason.
#[sqlx::test(migrations = "../../migrations")]
async fn every_protected_relation_is_enabled_and_forced(pool: PgPool) {
    let rows: Vec<(String, bool, bool)> = sqlx::query_as(
        "SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity \
           FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
          WHERE n.nspname = 'public' AND c.relname = ANY($1) AND c.relkind IN ('r','p')",
    )
    .bind(PROTECTED)
    .fetch_all(&pool)
    .await
    .expect("catalog probe");

    assert_eq!(
        rows.len(),
        PROTECTED.len(),
        "PROTECTED names {} relations but only {} exist as ordinary tables. 079 RAISEs on a \
         missing name among its own thirty-five, and 080/082/083 create the four they FORCE, \
         so reaching this means the array and the schema disagree.",
        PROTECTED.len(),
        rows.len()
    );

    let bad: Vec<String> = rows
        .iter()
        .filter(|(_, en, fo)| !en || !fo)
        .map(|(t, en, fo)| format!("{t}(enable={en},force={fo})"))
        .collect();
    assert!(
        bad.is_empty(),
        "these protected relations are not fully armed: {bad:?}. ENABLE without FORCE leaves \
         the owner unfiltered; FORCE without ENABLE applies NO policy at all and denies every \
         row to every non-owner."
    );
}

/// **The per-command coverage table**, enumerated from `pg_policy`.
///
/// This is the assertion that would have caught the `agents` trap: with only a
/// `FOR SELECT` policy PostgreSQL default-denies INSERT and UPDATE, so
/// `AgentRepository::ensure_for_client` — and therefore every token mint —
/// would have been refused the day 079 landed, while a "policies exist" check
/// stayed green.
///
/// Read from the catalog, never from the migration text. A test that parsed
/// `077_rls_policies.sql` would agree with the migration by construction,
/// including when the migration is wrong.
///
/// Only PERMISSIVE policies count as coverage. A RESTRICTIVE policy grants
/// nothing (PostgreSQL ANDs it onto the permissive ones, and a command with no
/// permissive policy stays default-denied), so counting one would report a
/// default-denied command as covered. Migration 126 is what made this exact:
/// its `agents_elevated_no_delete` refusal is a RESTRICTIVE delete policy on a
/// table whose deletes are default-denied on purpose (`DELIBERATELY_UNCOVERED`).
#[sqlx::test(migrations = "../../migrations")]
async fn every_protected_relation_covers_every_command_or_records_why(pool: PgPool) {
    let rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT c.relname, p.polname, p.polcmd::text \
           FROM pg_policy p JOIN pg_class c ON c.oid = p.polrelid \
           JOIN pg_namespace n ON n.oid = c.relnamespace \
          WHERE n.nspname = 'public' AND p.polpermissive",
    )
    .fetch_all(&pool)
    .await
    .expect("pg_policy probe");
    assert!(
        !rows.is_empty(),
        "pg_policy is empty: migration 077 did not run, and every assertion below would be \
         vacuously satisfied"
    );

    // table -> set of covered command letters.
    let mut covered: BTreeMap<String, BTreeSet<char>> = BTreeMap::new();
    for (relname, _polname, cmd) in &rows {
        let c = cmd.chars().next().unwrap_or('?');
        let entry = covered.entry(relname.clone()).or_default();
        if c == '*' {
            for (letter, _) in COMMANDS {
                entry.insert(*letter);
            }
        } else {
            entry.insert(c);
        }
    }

    let exempt: BTreeSet<(&str, &str)> = DELIBERATELY_UNCOVERED
        .iter()
        .map(|(t, c, _)| (*t, *c))
        .collect();

    let mut gaps: BTreeSet<(String, String)> = BTreeSet::new();
    for table in PROTECTED {
        let have = covered.get(*table).cloned().unwrap_or_default();
        for (letter, name) in COMMANDS {
            if !have.contains(letter) {
                gaps.insert(((*table).to_string(), (*name).to_string()));
            }
        }
    }

    let declared: BTreeSet<(String, String)> = exempt
        .iter()
        .map(|(t, c)| ((*t).to_string(), (*c).to_string()))
        .collect();

    let undeclared: Vec<_> = gaps.difference(&declared).cloned().collect();
    assert!(
        undeclared.is_empty(),
        "these (table, command) pairs have NO policy and are therefore DEFAULT-DENIED, and \
         none of them is recorded in DELIBERATELY_UNCOVERED: {undeclared:?}. A silently \
         uncovered write command is how the agents FOR-SELECT-only trap (sec-F13) would have \
         broken every authentication. Either add the policy in a migration or add the pair \
         here with a reason."
    );

    let stale: Vec<_> = declared.difference(&gaps).cloned().collect();
    assert!(
        stale.is_empty(),
        "DELIBERATELY_UNCOVERED claims these pairs are uncovered, but a policy now covers \
         them: {stale:?}. Drop the entries — an exemption register that is not exact is a \
         comment style, not a control."
    );
}

/// `oauth_clients` must have NO policy: the other half of sec-F13.
///
/// The token mint's `UPDATE oauth_clients SET agent_id = $2` runs on an
/// unauthenticated endpoint where no principal, and therefore no principal GUC,
/// can exist. The table carries neither `visibility` nor `owner_group_id`, so
/// any tenancy-shaped policy on it would match zero rows and the whole OAuth
/// flow would die. Its absence from migration 079's array is load-bearing and
/// is pinned here so a later PR cannot "complete the set" by accident.
#[sqlx::test(migrations = "../../migrations")]
async fn oauth_clients_is_deliberately_unprotected(pool: PgPool) {
    let (policies, rls): (i64, bool) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM pg_policy p WHERE p.polrelid = 'public.oauth_clients'::regclass), \
                (SELECT c.relrowsecurity FROM pg_class c WHERE c.oid = 'public.oauth_clients'::regclass)",
    )
    .fetch_one(&pool)
    .await
    .expect("oauth_clients catalog probe");
    assert_eq!(
        policies, 0,
        "oauth_clients has {policies} policy/policies. It carries no tenancy columns, and the \
         token mint updates it with no principal GUC set — a policy here matches zero rows and \
         breaks every authentication (sec-F13)."
    );
    assert!(
        !rls,
        "oauth_clients has row security ENABLEd; with no policy that denies every row to every \
         non-owner, which is the same outage by a different route"
    );
}

// ===========================================================================
// Behavioural — all under `as_role("epigraph_app")`
// ===========================================================================

/// Bind the three session GUCs on a connection, the way `ScopedPool` does.
///
/// `acquire_as` cannot be used here: it takes a `ScopedPool`, and these tests
/// need a connection whose `session_user` has already been switched, which is a
/// property of the connection rather than of the pool.
async fn set_gucs(conn: &mut sqlx::PgConnection, groups: &str, writable: &str, principal: &str) {
    sqlx::query(
        "SELECT set_config('epigraph.group_ids', $1, false), \
                        set_config('epigraph.writable_group_ids', $2, false), \
                        set_config('epigraph.principal_id', $3, false)",
    )
    .bind(groups)
    .bind(writable)
    .bind(principal)
    .execute(&mut *conn)
    .await
    .expect("set session gucs");
}

/// **sec-F1, the positive class.** A `Scoped` viewer reads its own
/// group-private rows under FORCE.
///
/// Plan §0.5 and §8.4 P1: the suite is written entirely as "assert a stranger
/// CANNOT read", so **an over-restricting policy passes every existing case**.
/// This is the assertion that fails on a policy that filters too much — the
/// defect the whole of §4.5 exists to prevent, and the one that "would have
/// failed on the previous revision's design".
///
/// Both directions are asserted on the SAME connection, so the negative half
/// doubles as the calibration for the positive half: if the private row were
/// visible with no GUCs set, RLS would not be filtering at all and the second
/// assertion would prove nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn a_scoped_principal_reads_its_own_group_private_rows_under_force(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "secf1").await;
    let private = fixture::seed_group_claim(&pool, agent, group, "sec-F1 private").await;
    let public = fixture::seed_public_claim(&pool, agent, "sec-F1 public").await;
    fixture::grant_app_privileges(&pool, "epigraph_app").await;

    let (unstamped, stamped, public_seen) =
        fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
            // No GUCs: the policy collapses to `visibility = 'public'`.
            set_gucs(&mut conn, "", "", "").await;
            let unstamped: i64 = sqlx::query_scalar("SELECT count(*) FROM claims WHERE id = $1")
                .bind(private)
                .fetch_one(&mut *conn)
                .await
                .expect("unstamped read");

            set_gucs(
                &mut conn,
                &group.to_string(),
                &group.to_string(),
                &agent.to_string(),
            )
            .await;
            let stamped: i64 = sqlx::query_scalar("SELECT count(*) FROM claims WHERE id = $1")
                .bind(private)
                .fetch_one(&mut *conn)
                .await
                .expect("stamped read");
            let public_seen: i64 = sqlx::query_scalar("SELECT count(*) FROM claims WHERE id = $1")
                .bind(public)
                .fetch_one(&mut *conn)
                .await
                .expect("public read");
            (conn, (unstamped, stamped, public_seen))
        })
        .await;

    assert_eq!(
        unstamped, 0,
        "CALIBRATION: with no session GUCs a group-private claim must be invisible. Seeing it \
         means RLS is not filtering this connection at all and the positive assertion below \
         proves nothing."
    );
    assert_eq!(
        stamped, 1,
        "sec-F1: a Scoped principal must read its OWN group-private claim under FORCE. Zero \
         here is the fail-closed defect — the row is invisible to its own owner, silently, \
         and it is indistinguishable from data loss."
    );
    assert_eq!(public_seen, 1, "a public claim stays readable");
}

/// **The `Viewer::resolve` chicken-and-egg**, which is sec-F1 one layer up.
///
/// `GroupMembershipRepository::list_live_for_agent` runs BEFORE any GUC is set,
/// because `acquire_as` needs the very `Viewer` it is constructing. Read
/// directly, `group_memberships` returns zero rows to an unstamped connection
/// and every viewer in the system resolves to an empty group set.
///
/// The two counts here are the entire argument: same connection, same
/// principal, same instant — one path returns the membership and the other does
/// not.
///
/// # The membership under test is in a TEAM group, deliberately
///
/// A team membership is reachable by no policy arm other than the session ones,
/// so the `direct == 0` calibration below is unambiguous. (An earlier draft of
/// 077 admitted `role = 'admin' AND epigraph_is_personal_group(…)` in USING, so
/// a PERSONAL membership was readable unstamped and would have made the
/// calibration fail for a correct-looking reason. That arm is gone — see
/// `no_policy_arm_is_session_independent` — but the team group is kept because
/// it is the stricter control either way.)
#[sqlx::test(migrations = "../../migrations")]
async fn viewer_resolve_still_sees_memberships_on_an_unstamped_connection(pool: PgPool) {
    let (agent, _personal) = fixture::seed_agent_with_group(&pool, "resolve").await;
    let group = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO groups (id, display_name, did_key, public_key, kind, created_by_agent_id) \
         VALUES ($1, 'resolve-team', 'did:probe:resolve-team', $2, 'team', $3)",
    )
    .bind(group)
    .bind(vec![7u8; 32])
    .bind(agent)
    .execute(&pool)
    .await
    .expect("seed team group");
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'writer')",
    )
    .bind(group)
    .bind(agent)
    .execute(&pool)
    .await
    .expect("seed team membership");
    fixture::grant_app_privileges(&pool, "epigraph_app").await;

    let (via_function, direct) = fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
        set_gucs(&mut conn, "", "", "").await;
        // Since migration 236 the definer answers only for the session
        // principal, so this reads it the way `list_live_for_agent` does: the
        // statement stamps the agent as its own principal for itself, and
        // the connection is otherwise unstamped (the direct read below).
        let via_function: i64 = sqlx::query_scalar(
            "SELECT count(*) \
               FROM (SELECT set_config('epigraph.principal_id', $1::text, true)::uuid AS p) s \
              CROSS JOIN LATERAL public.epigraph_live_memberships(s.p)",
        )
        .bind(agent)
        .fetch_one(&mut *conn)
        .await
        .expect("definer read");
        let direct: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM group_memberships WHERE group_id = $1 AND revoked_at IS NULL",
        )
        .bind(group)
        .fetch_one(&mut *conn)
        .await
        .expect("direct read");
        (conn, (via_function, direct))
    })
    .await;

    assert_eq!(
        direct, 0,
        "CALIBRATION: a DIRECT read of group_memberships on an unstamped connection must be \
         filtered to nothing. If it is not, the policy is not filtering and the assertion \
         below proves nothing."
    );
    assert_eq!(
        via_function, 2,
        "Viewer::resolve reads through epigraph_live_memberships() precisely so it keeps \
         working here, and must return BOTH the personal and the team membership. Zero means \
         every viewer in the system resolves to group_ids = [] and the whole corpus narrows \
         to visibility='public' for its own owners."
    );
}

/// **sec-F13.** A token mint succeeds under FORCE as `epigraph_app`.
///
/// Goes through the REAL `AgentRepository::ensure_for_client`, not a
/// transcription of its SQL — the plan's own words are "without it, PR-17
/// breaks every authentication", and a transcription would drift.
///
/// The mint runs on an unauthenticated endpoint, so **no principal GUC is set**
/// — that is not an omission in this test, it is the defining condition of the
/// path. It exercises four separate policy decisions that the plan's sketch
/// denied: the `agents` upsert (both branches), the `groups` personal-group
/// upsert, and the `group_memberships` admin upsert.
///
/// Called TWICE. The second call takes every `ON CONFLICT DO UPDATE` branch,
/// which is the case that fails when a provisioning arm is present in
/// `WITH CHECK` but missing from `USING` — `INSERT … ON CONFLICT` is checked
/// against the SELECT-side policy, and on a `FOR ALL` policy that is the USING
/// clause. A single call passes with the bug still present.
#[sqlx::test(migrations = "../../migrations")]
async fn sec_f13_a_token_mint_succeeds_under_force_as_the_app_role(pool: PgPool) {
    let client_row_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO oauth_clients (id, client_id, client_name, client_type, \
                                    allowed_scopes, granted_scopes, status, \
                                    legal_entity_name, legal_contact_email) \
         VALUES ($1, $2, 'probe', 'service', ARRAY['claims:read'], ARRAY['claims:read'], \
                 'active', 'Probe Ltd', 'probe@example.invalid')",
    )
    .bind(client_row_id)
    .bind(client_row_id.to_string())
    .execute(&pool)
    .await
    .expect("seed oauth client");
    // `client_type = 'service'`, not `'agent'`: the latter requires `owner_id`
    // (`agents_must_have_owner`) and would send `ensure_for_client` down its
    // real-signer branch, which is a plain SELECT. The DERIVED branch is the one
    // that runs `INSERT INTO agents … ON CONFLICT DO UPDATE`, which is the
    // statement sec-F13 is about. `services_must_have_legal_entity` is why the
    // two legal columns are bound.
    fixture::grant_app_privileges(&pool, "epigraph_app").await;

    let (first, second) = fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
        set_gucs(&mut conn, "", "", "").await;
        let first = epigraph_db::AgentRepository::ensure_for_client(&mut conn, client_row_id).await;
        let second =
            epigraph_db::AgentRepository::ensure_for_client(&mut conn, client_row_id).await;
        (conn, (first, second))
    })
    .await;

    let first = first.expect(
        "sec-F13: the first token mint must succeed as epigraph_app under FORCE. A failure \
         here means agents/groups/group_memberships deny provisioning and EVERY \
         authentication is broken.",
    );
    let second = second.expect(
        "sec-F13: the SECOND mint must succeed too — it takes the ON CONFLICT DO UPDATE \
         branches, which are checked against each policy's USING clause and not only its \
         WITH CHECK.",
    );
    assert_eq!(
        first, second,
        "ensure_for_client is idempotent: the same client must resolve to the same principal"
    );
}

/// **The canary**, both directions.
///
/// One integer is the whole posture, so it is asserted from both sides: zero on
/// a non-bypass connection, one on a bypassing one. Without the positive
/// control, a dropped table or a policy denying everybody would satisfy the
/// first assertion perfectly.
#[sqlx::test(migrations = "../../migrations")]
async fn the_canary_is_invisible_to_the_app_role_and_visible_under_bypass(pool: PgPool) {
    fixture::grant_app_privileges(&pool, "epigraph_app").await;

    let under_bypass: i64 = sqlx::query_scalar("SELECT count(*) FROM rls_canary")
        .fetch_one(&pool)
        .await
        .expect("canary read as owner");
    assert_eq!(
        under_bypass, 1,
        "POSITIVE CONTROL: migration 078 seeds exactly one canary row and the test connection \
         is a BYPASSRLS superuser, so it must see it. Zero means the row is missing and the \
         negative assertion below would pass on an empty table."
    );

    let as_app = fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
        let n: i64 = sqlx::query_scalar("SELECT count(*) FROM rls_canary")
            .fetch_one(&mut *conn)
            .await
            .expect("canary read as app");
        (conn, n)
    })
    .await;
    assert_eq!(
        as_app, 0,
        "the canary MUST be invisible to epigraph_app. A visible row means row-level security \
         is not protecting this database — it is the single integer AppState::assert_rls_posture \
         refuses to boot on."
    );
}

/// A `recall_events` row with `agent_id IS NULL` is not visible to a session
/// whose principal GUC is unset.
///
/// Named on PR-17's *Acceptance* line. Without the `IS NOT NULL` conjunct the
/// predicate degenerates to `agent_id IS NOT DISTINCT FROM NULL`, which is TRUE
/// for every NULL-`agent_id` row — the exact inverse of the leak the policy
/// closes. The owned row is the calibration: it proves the principal arm works,
/// so a zero on the NULL row is filtering rather than a broken policy.
#[sqlx::test(migrations = "../../migrations")]
async fn a_null_agent_recall_event_is_invisible_without_a_principal(pool: PgPool) {
    let (agent, _group) = fixture::seed_agent_with_group(&pool, "recall").await;
    sqlx::query(
        "INSERT INTO recall_events (agent_id, tool, query_text, visibility, owner_group_id) \
         VALUES (NULL, 'probe', 'orphan', 'public', '00000000-0000-0000-0000-000000000000')",
    )
    .execute(&pool)
    .await
    .expect("seed null-agent recall event");
    sqlx::query(
        "INSERT INTO recall_events (agent_id, tool, query_text, visibility, owner_group_id) \
         VALUES ($1, 'probe', 'owned', 'public', '00000000-0000-0000-0000-000000000000')",
    )
    .bind(agent)
    .execute(&pool)
    .await
    .expect("seed owned recall event");
    fixture::grant_app_privileges(&pool, "epigraph_app").await;

    let (orphan_unstamped, owned_stamped, orphan_stamped) =
        fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
            set_gucs(&mut conn, "", "", "").await;
            let orphan_unstamped: i64 =
                sqlx::query_scalar("SELECT count(*) FROM recall_events WHERE query_text='orphan'")
                    .fetch_one(&mut *conn)
                    .await
                    .expect("orphan unstamped");

            set_gucs(&mut conn, "", "", &agent.to_string()).await;
            let owned_stamped: i64 =
                sqlx::query_scalar("SELECT count(*) FROM recall_events WHERE query_text='owned'")
                    .fetch_one(&mut *conn)
                    .await
                    .expect("owned stamped");
            let orphan_stamped: i64 =
                sqlx::query_scalar("SELECT count(*) FROM recall_events WHERE query_text='orphan'")
                    .fetch_one(&mut *conn)
                    .await
                    .expect("orphan stamped");
            (conn, (orphan_unstamped, owned_stamped, orphan_stamped))
        })
        .await;

    assert_eq!(
        orphan_unstamped, 0,
        "a NULL-agent_id recall event must NOT be visible to a session with no principal GUC. \
         Without the `IS NOT NULL` conjunct this reads 1 and every orphan row is world-readable."
    );
    assert_eq!(
        owned_stamped, 1,
        "CALIBRATION: with the principal GUC set, an agent must read its OWN recall events. \
         Zero here would mean the policy denies everybody and the assertions above are vacuous."
    );
    assert_eq!(
        orphan_stamped, 0,
        "a NULL-agent_id row is nobody's, so it stays invisible even to a stamped session"
    );
}

/// The `group_memberships` policy must not recurse.
///
/// Named on PR-17's *Acceptance* line. A policy ON `group_memberships` whose
/// `WITH CHECK` selects FROM `group_memberships` re-applies the policy to the
/// inner scan and raises `42P17 infinite recursion detected in policy for
/// relation "group_memberships"`. The `SECURITY DEFINER` helper closes it, and
/// the closure is real rather than relocated because the USING clause carries no
/// self-reference — so the inner scan is admitted by a constant.
///
/// A recursion failure is an ERROR, not a wrong row count, so the assertion is
/// that the statements complete at all. The INSERT is what matters: `WITH CHECK`
/// is not evaluated on a SELECT.
#[sqlx::test(migrations = "../../migrations")]
async fn group_memberships_policy_does_not_recurse(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "recurse").await;
    let (other, _) = fixture::seed_agent_with_group(&pool, "recurse2").await;
    fixture::grant_app_privileges(&pool, "epigraph_app").await;

    let (read, write) = fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
        set_gucs(
            &mut conn,
            &group.to_string(),
            &group.to_string(),
            &agent.to_string(),
        )
        .await;
        let read = sqlx::query("SELECT count(*) FROM group_memberships")
            .execute(&mut *conn)
            .await;
        // `agent` is an admin of `group`, so `epigraph_is_group_admin` — the
        // self-referencing arm — is the disjunct that has to be evaluated.
        let write = sqlx::query(
            "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
             VALUES ($1, $2, ''::bytea, 0, 'reader')",
        )
        .bind(group)
        .bind(other)
        .execute(&mut *conn)
        .await;
        (conn, (read, write))
    })
    .await;

    read.expect("a SELECT on group_memberships must not raise 42P17 infinite recursion");
    write.expect(
        "an INSERT into group_memberships must not raise 42P17 infinite recursion. WITH CHECK \
         is where the self-referencing predicate lives and it is not evaluated on a SELECT, so \
         this statement is the one that actually tests it.",
    );
}

/// The four ownerless registries accept `TenancyDecl::instance_wide()`.
///
/// `('public', <world group>)` is the ONLY legal declaration for `frames`,
/// `contexts`, `perspectives` and `communities`, and the world group is
/// memberless by design — so it is in nobody's `epigraph_writable_groups()`,
/// ever. The plan deletes the world arm from every `WITH CHECK` on a rationale
/// that is correct for `claims` and wrong for these four; under the strict form
/// every frame, context, perspective and community write raises `42501`.
///
/// `claims` is the calibration and the guard: it must STILL refuse a world-owned
/// row, because §8.2 acceptance query A4 requires
/// `count(*) FROM claims WHERE owner_group_id = <world>` to stay at zero. If
/// this test passed on both, the arm would have been added far too widely.
#[sqlx::test(migrations = "../../migrations")]
async fn the_ownerless_registries_accept_instance_wide_but_claims_does_not(pool: PgPool) {
    let (agent, _group) = fixture::seed_agent_with_group(&pool, "registry").await;
    fixture::grant_app_privileges(&pool, "epigraph_app").await;

    let (frame, ctx, claim) = fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
        set_gucs(&mut conn, "", "", &agent.to_string()).await;
        let frame = sqlx::query(
            "INSERT INTO frames (id, name, description, hypotheses, visibility, owner_group_id) \
             VALUES (gen_random_uuid(), 'rls-probe', 'd', ARRAY['h1','h2'], 'public', \
                     '00000000-0000-0000-0000-000000000000')",
        )
        .execute(&mut *conn)
        .await;
        let ctx = sqlx::query(
            "INSERT INTO contexts (id, name, context_type, visibility, owner_group_id) \
             VALUES (gen_random_uuid(), 'rls-probe-ctx', 'probe', 'public', \
                     '00000000-0000-0000-0000-000000000000')",
        )
        .execute(&mut *conn)
        .await;
        let claim = sqlx::query(
            "INSERT INTO claims (content, content_hash, truth_value, agent_id, is_current, \
                                 visibility, owner_group_id) \
             VALUES ('world-owned', $1, 0.5, $2, true, 'public', \
                     '00000000-0000-0000-0000-000000000000')",
        )
        .bind(vec![9u8; 32])
        .bind(agent)
        .execute(&mut *conn)
        .await;
        (conn, (frame, ctx, claim))
    })
    .await;

    frame.expect(
        "frames is an ownerless instance-wide registry: TenancyDecl::instance_wide() is its \
         ONLY legal declaration and repos/frame.rs binds it at two production sites. A refusal \
         here is a total outage on frame creation.",
    );
    ctx.expect("contexts is the same shape as frames; repos/context.rs binds instance_wide()");
    assert!(
        claim.is_err(),
        "claims must STILL refuse a world-owned row. §8.2 acceptance query A4 requires that \
         count to stay at zero, and TenancyDecl::instance_wide()'s own doc says it 'is not \
         available for claims'. Accepting it here would mean the registry arm was added to \
         the generic policy instead of only to the four registries."
    );
}

/// Group creation and the first admin membership succeed on the app pool.
///
/// The bootstrap is circular: at the instant the `groups` row is written the
/// creator is a member of nothing, so `epigraph_is_group_admin` is false and
/// `epigraph_session_groups()` cannot contain an id that did not exist when the
/// connection was stamped. `routes/groups.rs::create_group` and
/// `routes/community.rs` are live HTTP paths on the app pool, and both are
/// denied at three consecutive statements without the creator arm.
///
/// The negative half is the point of the arm being keyed on
/// `created_by_agent_id` rather than being permissive: you may bootstrap a group
/// you declare YOURSELF the creator of, and no other.
#[sqlx::test(migrations = "../../migrations")]
async fn a_principal_can_create_a_group_and_enrol_itself_but_not_impersonate(pool: PgPool) {
    let (agent, _g) = fixture::seed_agent_with_group(&pool, "creator").await;
    let (victim, _v) = fixture::seed_agent_with_group(&pool, "victim").await;
    fixture::grant_app_privileges(&pool, "epigraph_app").await;

    let (created, enrolled, impersonated) =
        fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
            set_gucs(&mut conn, "", "", &agent.to_string()).await;
            let new_group = Uuid::new_v4();
            let created = sqlx::query(
                "INSERT INTO groups (id, display_name, did_key, public_key, kind, \
                                     created_by_agent_id) \
                 VALUES ($1, 'boot', 'did:probe:' || $1::text, $2, 'team', $3)",
            )
            .bind(new_group)
            .bind(vec![3u8; 32])
            .bind(agent)
            .execute(&mut *conn)
            .await;
            let enrolled = sqlx::query(
                "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, \
                                                role) \
                 VALUES ($1, $2, ''::bytea, 0, 'admin')",
            )
            .bind(new_group)
            .bind(agent)
            .execute(&mut *conn)
            .await;
            let impersonated = sqlx::query(
                "INSERT INTO groups (id, display_name, did_key, public_key, kind, \
                                     created_by_agent_id) \
                 VALUES (gen_random_uuid(), 'evil', 'did:probe:evil', $1, 'team', $2)",
            )
            .bind(vec![4u8; 32])
            .bind(victim)
            .execute(&mut *conn)
            .await;
            (conn, (created, enrolled, impersonated))
        })
        .await;

    created.expect(
        "GroupRepository::create_with_admin writes this row on the APP pool from \
         routes/groups.rs::create_group; a refusal is a total outage on group creation",
    );
    enrolled.expect(
        "the creator's own first admin membership is written in the same transaction, before \
         any membership-keyed predicate can be true",
    );
    assert!(
        impersonated.is_err(),
        "the bootstrap arm is keyed on created_by_agent_id = the principal. Creating a group \
         attributed to somebody else must be refused, or the arm would be a permissive hole \
         rather than a bootstrap."
    );
}

/// Migration 092: the whole three-statement bootstrap still succeeds, including
/// the `RETURNING` and the epoch-0 insert the test above omits.
///
/// This is the OVER-SUPPRESSION guard for 092, and it is a distinct test from
/// [`a_principal_can_create_a_group_and_enrol_itself_but_not_impersonate`]
/// because that one issues plain `INSERT`s and therefore exercises `WITH CHECK`
/// only. `GroupRepository::create_with_admin` writes
/// `INSERT INTO groups … RETURNING id`, and MEASURED on PostgreSQL 16.13 an
/// `INSERT … RETURNING` is refused when the USING clause rejects the new row —
/// so the `groups` USING arm is load-bearing for group creation and a narrowing
/// that got it wrong would take group creation down entirely. 077's frozen
/// header attributes the USING arm to `community.rs`'s `ON CONFLICT` instead;
/// an UNTARGETED `ON CONFLICT DO NOTHING`, which is what `community.rs` writes
/// on `groups`, does not consult the SELECT side at all. 092's header carries
/// the correction, which is the only place it can live.
///
/// All three statements run on ONE connection with the GUCs an app connection
/// has at group-creation time: no groups, no writable groups, a principal.
#[sqlx::test(migrations = "../../migrations")]
async fn the_three_statement_bootstrap_still_succeeds_under_the_roster_bound_arm(pool: PgPool) {
    let (agent, _g) = fixture::seed_agent_with_group(&pool, "bootstrap").await;
    fixture::grant_app_privileges(&pool, "epigraph_app").await;

    let (returned, epoch, enrolled) =
        fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
            set_gucs(&mut conn, "", "", &agent.to_string()).await;
            let returned: Result<Uuid, _> = sqlx::query_scalar(
            "INSERT INTO groups (display_name, did_key, public_key, kind, created_by_agent_id) \
             VALUES ('boot', 'did:probe:' || gen_random_uuid()::text, $1, 'team', $2) \
             RETURNING id",
        )
        .bind(vec![7u8; 32])
        .bind(agent)
        .fetch_one(&mut *conn)
        .await;
            let Ok(new_group) = returned else {
                return (conn, (returned, None, None));
            };
            let epoch = sqlx::query(
                "INSERT INTO group_key_epochs (group_id, epoch, wrapped_key, status) \
             VALUES ($1, 0, NULL, 'active')",
            )
            .bind(new_group)
            .execute(&mut *conn)
            .await;
            let enrolled = sqlx::query(
            "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
             VALUES ($1, $2, ''::bytea, 0, 'admin')",
        )
        .bind(new_group)
        .bind(agent)
        .execute(&mut *conn)
        .await;
            (conn, (returned, Some(epoch), Some(enrolled)))
        })
        .await;

    returned.expect(
        "`INSERT INTO groups … RETURNING id` is `GroupRepository::create_with_admin`'s first \
         statement and it consults the USING clause. A refusal here is a total outage on group \
         creation — the roster conjunct must be TRUE while the group has no roster.",
    );
    epoch
        .expect("epoch-0 was not reached")
        .expect("the epoch-0 insert runs in the same transaction, before the creator is a member");
    enrolled
        .expect("enrolment was not reached")
        .expect("the creator's own first admin membership is the third statement");
}

/// **Migration 092, the positive direction.** A creator who is STILL a live
/// member reads the group it created, its roster and its key epochs — with no
/// group GUCs at all, so the reads are carried by the bootstrap arm alone.
///
/// Over-suppression is silent and permanent (plan §0.5, §8.4 P1): a narrowing
/// that refused every creator would satisfy any negative test. The GUCs are
/// deliberately `("", "", agent)` rather than the group's id, so
/// `epigraph_session_groups()` is empty and this test cannot pass through the
/// membership disjunct by accident.
#[sqlx::test(migrations = "../../migrations")]
async fn a_live_creator_still_reads_the_group_its_roster_and_its_epochs(pool: PgPool) {
    let f = creator_arm_fixture(&pool, "live-creator").await;
    fixture::grant_app_privileges(&pool, "epigraph_app").await;

    let seen = read_as_creator(&pool, &f).await;

    assert_eq!(
        seen,
        (1, 1, 1),
        "a creator who is still a live member must keep the identity row, the OTHER member's \
         roster row and the key epoch. Got (groups, other-member rows, epochs) = {seen:?}. If \
         this is (0, 0, 0) the 092 narrowing over-suppresses and group administration is \
         broken for everybody, which no negative test would report."
    );
}

/// **Migration 092, the negative direction.** The bootstrap arm ends where the
/// creator's own membership ends.
///
/// `groups.created_by_agent_id` is never rewritten, so before 092 the arm had no
/// end: the three policies that carry it — on the identity row, the roster and
/// the key epochs — kept admitting a creator whose membership in the group was
/// over. Recorded as `D-PR17-creator-arm-outlives-membership`.
///
/// **The calibration is the third assertion.** The creator still reads its OWN
/// membership row afterwards, through `group_memberships_tenancy`'s
/// `agent_id = epigraph_principal_id()` disjunct, which 092 does not touch. If
/// that read were also empty the instrument would be reporting "RLS refuses
/// everything" rather than "this arm stopped", and the first two assertions
/// would prove nothing.
///
/// **The fourth assertion is the WRITE direction**, and it is a different kind
/// of evidence from the three reads. `epigraph_is_group_creator` gates four
/// clauses — USING *and* WITH CHECK on both `group_memberships_tenancy` and
/// `group_key_epochs_tenancy` — and a USING clause FILTERS silently while a
/// WITH CHECK clause RAISES. The reads above can only ever observe the filter,
/// so a future re-issue that narrowed the read side and left the write side as
/// 077 wrote it would keep them green. The enrolment pair below (admitted
/// before, refused after, same fixture, same connection shape) is what pins the
/// gate.
#[sqlx::test(migrations = "../../migrations")]
async fn the_creator_arm_ends_with_the_creators_own_membership(pool: PgPool) {
    let f = creator_arm_fixture(&pool, "ex-creator").await;
    let (newcomer_before, _) = fixture::seed_agent_with_group(&pool, "ex-creator-before").await;
    let (newcomer_after, _) = fixture::seed_agent_with_group(&pool, "ex-creator-after").await;
    fixture::grant_app_privileges(&pool, "epigraph_app").await;

    // Calibration: the arm admits while the membership is live. Same connection
    // shape as the assertion below, so a policy that filtered everything would
    // fail HERE first.
    assert_eq!(
        read_as_creator(&pool, &f).await,
        (1, 1, 1),
        "the fixture must be visible BEFORE the revocation, or the negative below is vacuous"
    );
    enrol_as_creator(&pool, &f, newcomer_before).await.expect(
        "CALIBRATION for the write direction: while the creator's own membership is live the \
         enrolment is admitted. A refusal here would make the WITH CHECK assertion below \
         vacuous — it would be reporting that this connection may never write at all.",
    );

    sqlx::query(
        "UPDATE group_memberships SET revoked_at = now() WHERE group_id = $1 AND agent_id = $2",
    )
    .bind(f.group)
    .bind(f.creator)
    .execute(&pool)
    .await
    .expect("revoke the creator's own membership");

    let seen = read_as_creator(&pool, &f).await;
    assert_eq!(
        seen,
        (0, 0, 0),
        "after the creator's own membership ends, the bootstrap arm must no longer admit the \
         group's identity row, the rest of its roster or its key epochs. Got (groups, \
         other-member rows, epochs) = {seen:?}."
    );

    let own: i64 = fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
        set_gucs(&mut conn, "", "", &f.creator.to_string()).await;
        let n = sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM group_memberships WHERE group_id = $1 AND agent_id = $2",
        )
        .bind(f.group)
        .bind(f.creator)
        .fetch_one(&mut *conn)
        .await
        .expect("own membership count");
        (conn, n)
    })
    .await;
    assert_eq!(
        own, 1,
        "CALIBRATION: the principal still reads its OWN membership row through \
         `group_memberships_tenancy`'s agent_id disjunct, which 092 does not touch. Zero here \
         means the connection sees nothing at all and the assertions above are vacuous."
    );

    let refused = enrol_as_creator(&pool, &f, newcomer_after).await;
    let code = refused
        .as_ref()
        .err()
        .and_then(|e| e.as_database_error())
        .and_then(|e| e.code())
        .map(|c| c.to_string());
    assert_eq!(
        code.as_deref(),
        Some("42501"),
        "THE WRITE DIRECTION. After the creator's own membership ends, enrolling a further \
         member must be REFUSED BY THE POLICY, not silently filtered and not failing for some \
         unrelated reason — 42501 is the row-level-security refusal, and asserting it rather \
         than `is_err()` is what keeps a constraint violation or a privilege slip from standing \
         in for the control. `group_memberships_tenancy`'s WITH CHECK offers this statement \
         `epigraph_is_group_admin` (false — the admin row is revoked) or \
         `epigraph_is_group_creator` (false under 092), so the row has no clause left to \
         satisfy. This is the half the three read assertions above cannot see. Got: {refused:?}"
    );
}

/// The creator enrolling a further member: `group_memberships_tenancy`'s WITH
/// CHECK, on the same connection shape [`read_as_creator`] uses.
///
/// A plain `INSERT` with no `RETURNING` and no `ON CONFLICT` on purpose —
/// measured on PostgreSQL 16.13, those two forms also consult the USING clause,
/// which would make a refusal here ambiguous between the read side and the write
/// side. This statement can only be refused by WITH CHECK.
async fn enrol_as_creator(
    pool: &PgPool,
    f: &CreatorArmFixture,
    newcomer: Uuid,
) -> Result<(), sqlx::Error> {
    let (group, creator) = (f.group, f.creator);
    fixture::as_role(pool, "epigraph_app", |mut conn| async move {
        set_gucs(&mut conn, "", "", &creator.to_string()).await;
        let r = sqlx::query(
            "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
             VALUES ($1, $2, ''::bytea, 0, 'writer')",
        )
        .bind(group)
        .bind(newcomer)
        .execute(&mut *conn)
        .await;
        (conn, r.map(|_| ()))
    })
    .await
}

/// A creator, a second live member, a key epoch — the state the creator arm
/// spans across all three policies it appears in.
struct CreatorArmFixture {
    creator: Uuid,
    group: Uuid,
    other: Uuid,
}

async fn creator_arm_fixture(pool: &PgPool, label: &str) -> CreatorArmFixture {
    let (creator, _) = fixture::seed_agent_with_group(pool, &format!("{label}-creator")).await;
    let (other, _) = fixture::seed_agent_with_group(pool, &format!("{label}-other")).await;
    let group: Uuid = sqlx::query_scalar(
        "INSERT INTO groups (display_name, did_key, public_key, kind, created_by_agent_id) \
         VALUES ($1, 'did:probe:' || gen_random_uuid()::text, $2, 'team', $3) RETURNING id",
    )
    .bind(label)
    .bind(vec![9u8; 32])
    .bind(creator)
    .fetch_one(pool)
    .await
    .expect("seed the created group");
    for (agent, role) in [(creator, "admin"), (other, "writer")] {
        sqlx::query(
            "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
             VALUES ($1, $2, ''::bytea, 0, $3)",
        )
        .bind(group)
        .bind(agent)
        .bind(role)
        .execute(pool)
        .await
        .expect("seed membership");
    }
    sqlx::query(
        "INSERT INTO group_key_epochs (group_id, epoch, wrapped_key, status) \
         VALUES ($1, 0, NULL, 'active')",
    )
    .bind(group)
    .execute(pool)
    .await
    .expect("seed epoch 0");
    CreatorArmFixture {
        creator,
        group,
        other,
    }
}

/// `(groups, other-member roster rows, key epochs)` visible to the creator on an
/// `epigraph_app` connection stamped with a principal and NO group ids.
///
/// The roster count deliberately excludes the creator's own row: that row is
/// admitted by a different disjunct, so counting it would make the probe
/// insensitive to the arm under test.
async fn read_as_creator(pool: &PgPool, f: &CreatorArmFixture) -> (i64, i64, i64) {
    let (group, creator, other) = (f.group, f.creator, f.other);
    fixture::as_role(pool, "epigraph_app", |mut conn| async move {
        set_gucs(&mut conn, "", "", &creator.to_string()).await;
        let g = sqlx::query_scalar::<_, i64>("SELECT count(*) FROM groups WHERE id = $1")
            .bind(group)
            .fetch_one(&mut *conn)
            .await
            .expect("group count");
        let m = sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM group_memberships WHERE group_id = $1 AND agent_id = $2",
        )
        .bind(group)
        .bind(other)
        .fetch_one(&mut *conn)
        .await
        .expect("roster count");
        let e = sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM group_key_epochs WHERE group_id = $1",
        )
        .bind(group)
        .fetch_one(&mut *conn)
        .await
        .expect("epoch count");
        (conn, (g, m, e))
    })
    .await
}

// ===========================================================================
// The unstamped-negative class, and the predicate-shape ratchet
//
// WHY THIS SECTION EXISTS. An earlier draft of 077 shipped three arms that
// referenced only ROW columns — a personal group's `did_key` matching its own
// `created_by_agent_id`, and the corresponding `role='admin'` membership. Each
// was argued as "structural, self-certifying, so it can be checked without
// trusting session state". Each was in fact an UNCONDITIONAL GRANT, because a
// predicate over the row alone is satisfied by every well-formed row; and
// because an `INSERT … ON CONFLICT` needs the SELECT side, they were in USING
// and therefore granted READ.
//
// The whole suite was green through that. Nothing here constructed the state an
// app connection is actually in — no principal, no group GUCs — and asserted a
// NEGATIVE. The catalog half cannot help: it proves a policy EXISTS per command
// and would score `USING (true)` on `claims` as full SELECT coverage.
// ===========================================================================

/// Every arm of every 077 policy must reference session-derived state.
///
/// This is the general form of the defect, promoted to a ratchet so the specific
/// instances cannot come back in a new spelling. The helpers below are the only
/// things that read the session; an arm mentioning none of them filters nothing.
///
/// The allowlist is deliberately tiny and literal. `visibility = 'public'` is a
/// row-only predicate ON PURPOSE — that is what "public" means — and the
/// world-group constant is the same idea for ownerless registries. Everything
/// else must key on the session.
#[sqlx::test(migrations = "../../migrations")]
async fn no_policy_arm_is_session_independent(pool: PgPool) {
    const SESSION_HELPERS: &[&str] = &[
        "epigraph_bypass",
        "epigraph_definer_bypass",
        "epigraph_session_groups",
        "epigraph_writable_groups",
        "epigraph_principal_id",
        "epigraph_is_group_admin",
        "epigraph_is_group_creator",
        // 083's roster predicate. It belongs here on the same ground as
        // `epigraph_is_group_admin`: its body binds its subject to
        // `epigraph_principal_id()` (or `epigraph_bypass()`), so an arm naming it
        // IS session-derived however the argument is spelled. Today 083's two
        // arms pass only incidentally — they happen to spell
        // `epigraph_is_instance_admin((SELECT public.epigraph_principal_id()))`,
        // and it is the NESTED helper the substring match finds. An arm written
        // `epigraph_is_instance_admin(agent_id)` would be reported as an
        // unconditional grant while being strictly session-bound, and the natural
        // repair — a `ROW_ONLY_BY_DESIGN` entry — would genuinely weaken this
        // ratchet by excusing an arm rather than recognising a helper.
        "epigraph_is_instance_admin",
        // 092's roster predicate, on the same ground as the two entries above:
        // its body binds its subject to `epigraph_principal_id()`, which
        // `locked_decisions.rs::d4_the_group_creation_bootstrap_arm_is_bounded_by_the_roster`
        // asserts, so an arm naming it IS session-derived however the argument is
        // spelled. Today 092's arm passes only via the ADJACENT
        // `created_by_agent_id = (SELECT public.epigraph_principal_id())` in the
        // same fragment — the incidental shape the 083 comment above criticises.
        // Listing the helper is what lets a future arm spell the bound without
        // that neighbour and still be recognised instead of false-flagged.
        "epigraph_group_roster_admits_principal",
        // 115's writability predicate for the world-owned `edges` DELETE arm.
        // Its body compares the node's owner with `epigraph_writable_groups()`,
        // i.e. the CALLER's writable set, so an arm naming it is session-derived.
        "epigraph_session_writes_node",
        // 125's elevation predicate, read by 126's elevated read arms and
        // write refusals. Its body binds the session row it looks up to
        // `epigraph_principal_id()` and to the two elevation settings
        // (`epigraph.elevation_id`, `epigraph.family_id`), and answers false
        // when the elevation setting is empty, so an arm naming it is
        // session-derived (`elevation_sessions.rs` pins that body).
        "epigraph_is_elevated",
        // 127's subject-read helper (`elevated_access_subject_read`). Argument-free
        // and principal-bound: it returns the groups `epigraph_principal_id()` is
        // a live ADMIN member of, so an arm naming it is session-derived
        // (`elevated_access.rs` pins who reads through it).
        "epigraph_admin_group_ids",
        // 392's operator arm (`*_operator_team_insert` / `*_update`).
        // Principal-bound (its one argument is a constant list of 370 scope
        // classes, never an agent): it returns the teams the live human
        // operator of `epigraph_principal_id()` writes, through that
        // principal's own live operator link, so an arm naming it is
        // session-derived (`operated_agent_team_writer_grant.rs` pins who it
        // admits).
        "epigraph_session_operator_teams",
    ];
    // ARMS — not policies — that are row-only BY DESIGN, each with the reason.
    //
    // The allowlist is keyed on `(policy, substring OF THE ARM)`, deliberately.
    // Allowlisting a whole POLICY would skip every arm it has, present and
    // future, so a bad arm added later to `agents_identity`, `agents_provision`,
    // `jobs_app` or `security_events_append` would never be reported — which is
    // the same "the exemption is broader than the thing exempted" mistake the
    // policies themselves made. An entry here excuses exactly one arm.
    const ROW_ONLY_BY_DESIGN: &[(&str, &str, &str)] = &[
        (
            "events_insert",
            "true",
            "538: every session files an event (stamped, unstamped, elevated, maintenance) and \
             reads nothing back. INSERT only; 250's trigger and the grant refuse the rest.",
        ),
        (
            "events_session_kind",
            "<> 'tool.invoked'",
            "538: a RESTRICTIVE policy grants nothing. This arm leaves a row that is not a tool \
             call to `events_read`; a tool call needs the sibling arm keyed on \
             `epigraph_principal_id()`.",
        ),
        (
            "events_session_kind",
            "epigraph_event_edge_exists",
            "538: the same restrictive policy: an `edge.*` row needs its edge to exist, for \
             every application session. Who may read that edge is `events_read`'s question.",
        ),
        (
            "learning_events_insert",
            "true",
            "538: a lesson is written beside the challenge the same transaction resolves, whose \
             own policies decide; `learning_events_elevated_no_insert` refuses an elevated one.",
        ),
        (
            "learning_events_read",
            "challenges ch",
            "538: the subquery runs as the session, so the policies of `challenges` and `claims` \
             key it; the split cannot see through the join.",
        ),
        (
            "learning_events_read",
            "FROM claims a",
            "538: as the arm above, for the first conflict claim. `claims` policies key it.",
        ),
        (
            "learning_events_read",
            "FROM claims b",
            "538: as the arm above, for the second conflict claim. `claims` policies key it.",
        ),
        (
            "mass_functions_operator_team_insert",
            "truth_value_seed",
            "392's attribution arm: it says WHOSE id a BBA the operator arm admits may carry \
             (the claim author's truth-value seed, beside the sibling `source_agent_id = \
             epigraph_principal_id()` arm), and grants nothing alone. The whole attribution \
             disjunction is AND-ed with the team arm keyed on \
             `epigraph_session_operator_teams`, which the coarse ' OR ' split cannot see.",
        ),
        (
            "mass_functions_operator_team_insert",
            "edge_factor",
            "392's attribution arm for an epistemic edge's factor BBA (filed under the edge's \
             source claim's author, `link_epistemic`'s convention for every writer): it says \
             whose id the BBA may carry and grants nothing alone; it is AND-ed with the team \
             arm keyed on `epigraph_session_operator_teams`.",
        ),
        // `agents_identity`'s `USING (true)` was listed here until migration
        // 405 (backlog 34864fb5) keyed a group author node on the session
        // (`epigraph_session_groups()`); the arm below is what is left of it.
        (
            "agents_identity",
            "scope_group_id IS NULL",
            "405: an UNSCOPED agent (every principal, every public author node) is an \
             instance-wide identity that must render authorship on a public claim; row-only on \
             purpose, as `visibility = 'public'` is for a tier-A row. A scoped author node is \
             read through the session's groups in the sibling arm.",
        ),
        (
            "agents_scoped_row_writable",
            "scope_group_id IS NULL",
            "405: the RESTRICTIVE insert policy grants nothing; its unscoped arm leaves an \
             unscoped insert to 077's `agents_provision` exactly as before, and a scoped row \
             needs a group the session writes (the sibling arm).",
        ),
        (
            "agents_provision",
            "key_kind",
            "key_kind <> 'derived' is row-only on purpose: it fences off the OAuth-principal \
             namespace, whose only writer is the definer mint. Creating an ordinary signer row \
             is a route-authorized capability gated above the database.",
        ),
        // `jobs_app`'s row-only `job_type NOT IN ('privatization_*')` arm was
        // listed here until migration 119 (batch W12a, D9) removed it: the
        // queue's consumer is now a privileged timer, so the WITH CHECK admits
        // only the two session predicates and an application session enqueues
        // nothing (`maintenance_timer_only.rs`).
        (
            "security_events_append",
            "agent_id IS NULL",
            "An UNATTRIBUTED audit row is always writable. It has to be its own arm because \
             `NULL IS NOT DISTINCT FROM <uuid>` is FALSE, so the attribution arm does not cover \
             it, and `provision.rs::record_oauth_event` hard-codes `agent_id: None`. Permitting \
             it admits noise, never MISattribution — the attribution property is carried by the \
             sibling `agent_id = epigraph_principal_id()` arm, which is NOT exempted here.",
        ),
        (
            "security_events_oauth_privileged",
            "oauth.",
            "118's RESTRICTIVE insert policy: its row-only arm (`left(event_type, 6) <> \
             'oauth.'`) says WHICH rows the restriction applies to, and grants nothing. A \
             restrictive policy is AND-ed with the permissive `security_events_append`, so every \
             non-`oauth.` row still needs 077's attribution arms; an `oauth.*` row needs one of \
             the two session arms beside it (`epigraph_bypass()` / `epigraph_definer_bypass()`), \
             i.e. the maintenance session or one of 118's definers.",
        ),
        (
            "platform_roles_read",
            "true",
            "123's catalog of platform roles is public by design: two rows naming a role, \
             whether it elevates and its projection node. It carries no holder (who holds a \
             role is `role_assignments`, which is self-or-definer), and writes are \
             bypass-only policies, so the constant arm grants a read of a catalog and nothing \
             else.",
        ),
        (
            "security_events_platform_privileged",
            "platform.",
            "123's RESTRICTIVE insert policy: its row-only arm (`left(event_type, 9) <> \
             'platform.'`) says WHICH rows the restriction applies to, and grants nothing. A \
             restrictive policy is AND-ed with the permissive `security_events_append`, so every \
             non-`platform.` row still needs 077's attribution arms; a `platform.*` row needs one \
             of the two session arms beside it (`epigraph_bypass()` / \
             `epigraph_definer_bypass()`), i.e. the maintenance session or one of 123's definers.",
        ),
        (
            "security_events_system_agent_privileged",
            "operator.system_agent",
            "148's RESTRICTIVE insert policy: its row-only arm (`left(event_type, 21) <> \
             'operator.system_agent'`) says WHICH rows the restriction applies to, and grants \
             nothing. A restrictive policy is AND-ed with the permissive `security_events_append`, \
             so every other row still needs 077's attribution arms; an `operator.system_agent*` \
             row needs one of the two session arms beside it (`epigraph_bypass()` / \
             `epigraph_definer_bypass()`), i.e. the maintenance session or 148's audit trigger.",
        ),
        (
            "security_events_operator_link_retire_privileged",
            "operator.link_retired",
            "191's RESTRICTIVE insert policy: its row-only arm (the event type is neither \
             `operator.link_retired` nor `operator.link_unretired`) says WHICH rows the \
             restriction applies to, and grants nothing. A restrictive policy is AND-ed with the \
             permissive `security_events_append`, so every other row still needs 077's \
             attribution arms; a retire audit row needs one of the two session arms beside it \
             (`epigraph_bypass()` / `epigraph_definer_bypass()`), i.e. the maintenance session or \
             the `operator_links_audit` trigger.",
        ),
        (
            "security_events_countersign_privileged",
            "authorship.countersign",
            "208's RESTRICTIVE insert policy: its row-only arm (the event type does not start \
             `authorship.countersign`) says WHICH rows the restriction applies to, and grants \
             nothing. A restrictive policy is AND-ed with the permissive `security_events_append`, \
             so every other row still needs 077's attribution arms; a countersign audit row \
             needs one of the two session arms beside it (`epigraph_bypass()` / \
             `epigraph_definer_bypass()`), i.e. the maintenance session or the \
             `epigraph_countersign_authorship` definer.",
        ),
        (
            "security_events_paper_licence_privileged",
            "paper.licence",
            "255's RESTRICTIVE insert policy: its row-only arm (the trimmed, lower-cased event \
             type does not start `paper.licence`) says WHICH rows the restriction applies to, \
             and grants nothing. A restrictive policy is AND-ed with the permissive \
             `security_events_append`, so every other row still needs 077's attribution arms; a \
             licence audit row needs one of the two session arms beside it (`epigraph_bypass()` \
             / `epigraph_definer_bypass()`), i.e. the maintenance session or the \
             `epigraph_set_paper_licence` definer.",
        ),
        (
            "agents_consent_stamp_definer_only",
            "profile_public_consented_at IS NULL",
            "344's RESTRICTIVE insert policy: its row-only arm (`profile_public_consented_at \
             IS NULL`) says WHICH rows the restriction applies to (an unstamped row), and \
             grants nothing. A restrictive policy is AND-ed with the permissive \
             `agents_provision`, so every unstamped row is still decided by 077's arms alone; a \
             row stamped as consented needs one of the two session arms beside it \
             (`epigraph_bypass()` / `epigraph_definer_bypass()`), i.e. the maintenance session \
             or a definer frame (320's setter stamps by UPDATE, not INSERT).",
        ),
        (
            "workflow_outcome_reports_insert",
            "workflow_outcome_reports.workflow_id",
            "363's insert policy, reporter-owned arm: beside the writable-group check, \
             `EXISTS (SELECT 1 FROM workflows w WHERE w.id = \
             workflow_outcome_reports.workflow_id)` reads `workflows` with the writer's own \
             rights, so it is `workflows_read` (183's session arms) that answers it: a \
             reporter-owned report is written only on a workflow the session reads.",
        ),
        (
            "challenges_claim_readable",
            "challenges.claim_id",
            "168's RESTRICTIVE read policy (ruling R-CH1b): its arm `EXISTS (SELECT 1 FROM \
             claims c WHERE c.id = challenges.claim_id)` names no session helper itself, but the \
             subquery reads `claims` with the reader's own rights, so it is `claims`' policies \
             (077's session arms, 126's elevated read) that answer it: session-derived through \
             the subquery. A restrictive policy is AND-ed with the permissive \
             `challenges_tenancy` and grants nothing; the two session arms beside it keep the \
             maintenance session and the definers unfiltered.",
        ),
        (
            "security_events_cascade_privileged",
            "cascade.",
            "117's RESTRICTIVE insert policy: its row-only arm (`left(event_type, 8) <> \
             'cascade.'`) says WHICH rows the restriction applies to, and grants nothing. A \
             restrictive policy is AND-ed with the permissive `security_events_append`, so every \
             non-cascade row still needs 077's attribution arms; a `cascade.*` row needs one of \
             the two session arms beside it (`epigraph_bypass()` / `epigraph_definer_bypass()`), \
             i.e. the maintenance session or the deferral definer.",
        ),
        (
            "security_events_agent_identity_privileged",
            "agent.identity_",
            "161's RESTRICTIVE insert policy: its row-only arm (`left(event_type, 15) <> \
             'agent.identity_'`) says WHICH rows the restriction applies to, and grants nothing. \
             A restrictive policy is AND-ed with the permissive `security_events_append`, so every \
             other row still needs 077's attribution arms; an `agent.identity_*` row needs one of \
             the two session arms beside it (`epigraph_bypass()` / `epigraph_definer_bypass()`), \
             i.e. the maintenance session or 161's registration definer.",
        ),
        (
            "security_events_group_roster_privileged",
            "group.",
            "164's RESTRICTIVE insert policy: its row-only arm (`left(event_type, 6) <> \
             'group.'`) says WHICH rows the restriction applies to, and grants nothing. A \
             restrictive policy is AND-ed with the permissive `security_events_append`, so every \
             other row still needs 077's attribution arms; a `group.*` row needs one of the two \
             session arms beside it (`epigraph_bypass()` / `epigraph_definer_bypass()`), i.e. the \
             maintenance session or one of 164's team-group definers.",
        ),
        (
            "security_events_bug_report_privileged",
            "bug_report.",
            "207's RESTRICTIVE insert policy: its row-only arm (`left(btrim(event_type), 11) <> \
             'bug_report.'`) says WHICH rows the restriction applies to, and grants nothing. A \
             restrictive policy is AND-ed with the permissive `security_events_append`, so every \
             other row still needs 077's attribution arms; a `bug_report.*` row (the intake's \
             marker) needs one of the two session arms beside it (`epigraph_bypass()` / \
             `epigraph_definer_bypass()`), i.e. the maintenance session or 207's definer.",
        ),
        (
            "security_events_team_authority_privileged",
            "team_authority.",
            "431's RESTRICTIVE insert policy: its row-only arm (`lower(left(btrim(event_type), 15)) \
             <> 'team_authority.'`) says WHICH rows the restriction applies to, and grants \
             nothing. A restrictive policy is AND-ed with the permissive \
             `security_events_append`, so every other row still needs 077's attribution arms; a \
             `team_authority.*` row (the authority read's audit) needs one of the two session \
             arms beside it (`epigraph_bypass()` / `epigraph_definer_bypass()`, with \
             `created_at = now()`), i.e. the maintenance session or 431's definer.",
        ),
        (
            "claim_encryption_owner_scope_insert",
            "owner_group_id = claim_encryption.group_id",
            "232's RESTRICTIVE insert policy: its arm (the claim exists and its owner group IS \
             the seal row's `group_id`) narrows and grants nothing. It is AND-ed with 077's \
             permissive `claim_encryption_tenancy`, whose WITH CHECK still requires `group_id` \
             in `epigraph_writable_groups()`; the `claims` read inside it is the caller's, \
             under its own row security.",
        ),
        (
            "claim_encryption_owner_scope_update",
            "owner_group_id = claim_encryption.group_id",
            "232's RESTRICTIVE update policy, the same arm in USING and WITH CHECK, for the \
             same reason as `claim_encryption_owner_scope_insert`: AND-ed with 077's \
             permissive `claim_encryption_tenancy` (USING the read set, WITH CHECK the \
             writable set), it narrows and grants nothing.",
        ),
        (
            "claim_version_encryption_owner_scope_insert",
            "owner_group_id = claim_version_encryption.group_id",
            "233's RESTRICTIVE insert policy: its arm (the sealed `claim_versions` row exists, \
             belongs to the seal row's `claim_id`, and its owner group IS the seal row's \
             `group_id`) narrows and grants nothing. It is AND-ed with 077's permissive \
             `claim_version_encryption_tenancy`, whose WITH CHECK still requires `group_id` in \
             `epigraph_writable_groups()`; the `claim_versions` read inside it is the caller's, \
             under its own row security.",
        ),
        (
            "claim_version_encryption_owner_scope_update",
            "owner_group_id = claim_version_encryption.group_id",
            "233's RESTRICTIVE update policy, the same arm in USING and WITH CHECK, for the same \
             reason as `claim_version_encryption_owner_scope_insert`: AND-ed with 077's \
             permissive `claim_version_encryption_tenancy`, it narrows and grants nothing.",
        ),
        (
            "evidence_encryption_owner_scope_insert",
            "owner_group_id = evidence_encryption.group_id",
            "233's RESTRICTIVE insert policy: its arm (the sealed `evidence` row exists and its \
             owner group IS the seal row's `group_id`) narrows and grants nothing. It is AND-ed \
             with 077's permissive `evidence_encryption_tenancy`, whose WITH CHECK still requires \
             `group_id` in `epigraph_writable_groups()`; the `evidence` read inside it is the \
             caller's, under its own row security.",
        ),
        (
            "evidence_encryption_owner_scope_update",
            "owner_group_id = evidence_encryption.group_id",
            "233's RESTRICTIVE update policy, the same arm in USING and WITH CHECK, for the same \
             reason as `evidence_encryption_owner_scope_insert`: AND-ed with 077's permissive \
             `evidence_encryption_tenancy`, it narrows and grants nothing.",
        ),
        (
            "edge_encryption_owner_scope_insert",
            "owner_group_id = edge_encryption.group_id",
            "233's RESTRICTIVE insert policy: its arm (the sealed `edges` row exists and its \
             owner group IS the seal row's `group_id`) narrows and grants nothing. It is AND-ed \
             with 077's permissive `edge_encryption_tenancy`, whose WITH CHECK still requires \
             `group_id` in `epigraph_writable_groups()`; the `edges` read inside it is the \
             caller's, under its own row security.",
        ),
        (
            "edge_encryption_owner_scope_update",
            "owner_group_id = edge_encryption.group_id",
            "233's RESTRICTIVE update policy, the same arm in USING and WITH CHECK, for the same \
             reason as `edge_encryption_owner_scope_insert`: AND-ed with 077's permissive \
             `edge_encryption_tenancy`, it narrows and grants nothing.",
        ),
        (
            "claim_resolutions_claims_readable",
            "claim_resolutions.resolution_claim_id",
            "471's RESTRICTIVE read policy: every claim the record names must be readable. The \
             subselects on `claims` run as the reader, under `claims`' own row security, so they \
             ARE the session test; and the policy is AND-ed with `claim_resolutions_tenancy`, so \
             it narrows and grants nothing.",
        ),
        (
            "claim_resolutions_claims_readable",
            "claim_resolutions.claim_hi",
            "the same policy's test of a conflict's second claim, split off by the ' OR ' of \
             `claim_hi IS NULL OR EXISTS (..)`; as the entry above.",
        ),
        (
            "claim_resolutions_claims_readable",
            "claim_resolutions.winner_id",
            "the same policy's test of the claim it was decided for, split off by the ' OR ' of \
             `winner_id IS NULL OR EXISTS (..)`; as the first entry.",
        ),
        (
            "security_events_visibility_act_privileged",
            "claim.narrowed",
            "396's RESTRICTIVE insert policy: its row-only arm (the event type is none of \
             `claim.publicized`, `claim.shared_with_team`, `claim.narrowed`) says WHICH rows the \
             restriction applies to, and grants nothing. A restrictive policy is AND-ed with the \
             permissive `security_events_append`, so every other row still needs 077's \
             attribution arms; a visibility-act audit row needs one of the two session arms \
             beside it (`epigraph_bypass()` / `epigraph_definer_bypass()`, each with \
             `created_at = now()`), i.e. the maintenance session or one of the acts' definers.",
        ),
        (
            "security_events_workflow_share_privileged",
            "workflow.shared_with_team",
            "524's RESTRICTIVE insert policy: its row-only arm (the event type is neither \
             `workflow.shared_with_team` nor `workflow.returned_from_team`) says WHICH rows the \
             restriction applies to, and grants nothing, as the entry above; a workflow-share \
             audit row needs one of the two session arms beside it, i.e. the maintenance session \
             or one of 524's definers.",
        ),
        (
            "security_events_workflow_publicize_privileged",
            "workflow.publicized",
            "568's RESTRICTIVE insert policy: its row-only arm (the event type is not \
             `workflow.publicized`) says WHICH rows the restriction applies to, and grants \
             nothing, as the entry above; such a row needs one of the two session arms beside \
             it, i.e. the maintenance session or 568's definer.",
        ),
        (
            "security_events_paper_act_privileged",
            "paper.widened",
            "570's RESTRICTIVE insert policy: its row-only arm (the trimmed, lower-cased event \
             type is neither `paper.widened` nor `paper.narrowed`) says WHICH rows the \
             restriction applies to, and grants nothing. A restrictive policy is AND-ed with the \
             permissive `security_events_append`, so every other row still needs 077's \
             attribution arms; a row about an act on a document needs one of the two session arms \
             beside it (`epigraph_bypass()` / `epigraph_definer_bypass()`), i.e. the maintenance \
             session or the definers of the publicize, share and narrowing acts.",
        ),
        (
            "security_events_author_act_privileged",
            "author.scope_left",
            "516's RESTRICTIVE insert policy for the author rows of those acts: its row-only arm \
             (the event type is none of `author.widened`, `author.narrowed`, \
             `author.scope_left`) says WHICH rows the restriction applies to, and grants \
             nothing; as the entry above.",
        ),
        (
            "security_events_admin_borrow_privileged",
            "claims.admin_borrow",
            "439's RESTRICTIVE insert policy: its row-only arm (the event type is not \
             `claims.admin_borrow`) says WHICH rows the restriction applies to, and grants \
             nothing. A restrictive policy is AND-ed with the permissive `security_events_append`, \
             so every other row still needs 077's attribution arms; an admin-borrow audit row \
             needs one of the two session arms beside it (`epigraph_bypass()` / \
             `epigraph_definer_bypass()`, each with `created_at = now()`), i.e. the maintenance \
             session or 439's recorder `epigraph_record_admin_borrow`.",
        ),
        (
            "security_events_seal_themes_read",
            "privatization.seal_themes_touched",
            "445's RESTRICTIVE read policy: its row-only arm (the event type is not \
             `privatization.seal_themes_touched`) says WHICH rows the restriction applies to, \
             and grants nothing. A restrictive policy is AND-ed with the permissive \
             `security_events_read` and `security_events_elevated_read`, so every other row still \
             needs one of their session arms; a seal's touched-theme record also needs the \
             session arm beside it (`epigraph_bypass()`), i.e. the maintenance session.",
        ),
        (
            "security_events_widening_repair_read",
            "cascade.widening_continued",
            "514's RESTRICTIVE read policy: its row-only arm (the event type is neither \
             `cascade.widening_continued` nor a `cascade.belief_rederived_ids` of cause \
             `widening`) says WHICH rows the restriction applies to, and grants nothing. A \
             restrictive policy is AND-ed with the permissive `security_events_read` and \
             `security_events_elevated_read`, so every other row still needs one of their session \
             arms; those two also need the session arm beside it (`epigraph_bypass()`), i.e. the \
             maintenance session, or, for `cascade.widening_continued` alone (555), a definer \
             running as `epigraph_maintenance` (`epigraph_definer_bypass()`).",
        ),
        (
            "security_events_widening_repair_read",
            "IS DISTINCT FROM 'widening'",
            "514's RESTRICTIVE read policy, the rest of the row-only arm above: a \
             `cascade.belief_rederived_ids` row of another cause is not restricted.",
        ),
        (
            "security_events_seal_themes_privileged",
            "privatization.seal_themes_touched",
            "445's RESTRICTIVE insert policy: the same row-only arm, for the same reason. It is \
             AND-ed with the permissive `security_events_append`, so every other row still needs \
             077's attribution arms; a seal's touched-theme record needs one of the two session \
             arms beside it (`epigraph_bypass()` / `epigraph_definer_bypass()`).",
        ),
        (
            "security_events_claim_reopen_privileged",
            "claim.reopen.transitional",
            "446's RESTRICTIVE insert policy: its row-only arm (the event type is not \
             `claim.reopen.transitional`) says WHICH rows the restriction applies to, and grants \
             nothing. A restrictive policy is AND-ed with the permissive `security_events_append`, \
             so every other row still needs 077's attribution arms; a reopen's audit row needs one \
             of the two session arms beside it (`epigraph_bypass()` / `epigraph_definer_bypass()`, \
             each with `created_at = now()`), i.e. the maintenance session or 446's audit trigger.",
        ),
    ];

    let rows: Vec<(String, String, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT c.relname::text, p.polname::text, \
                pg_get_expr(p.polqual, p.polrelid), \
                pg_get_expr(p.polwithcheck, p.polrelid) \
           FROM pg_policy p JOIN pg_class c ON c.oid = p.polrelid \
          WHERE c.relnamespace = 'public'::regnamespace \
          ORDER BY c.relname, p.polname",
    )
    .fetch_all(&pool)
    .await
    .expect("policy expression catalog");

    assert!(
        rows.len() >= 30,
        "expected the full 077 policy set from the catalog, got {} rows — if this collapsed, \
         every assertion below is vacuous",
        rows.len()
    );

    let mut offenders: Vec<String> = Vec::new();
    // Keyed on (policy, needle), not the needle alone: two entries may share a
    // needle (232's insert and update policies do), and a needle-only key
    // would keep a dropped policy's entry "hit" through its sibling's arm.
    let mut exemptions_hit: BTreeSet<(&str, &str)> = BTreeSet::new();
    for (table, policy, using, with_check) in &rows {
        for (clause, expr) in [("USING", using), ("WITH CHECK", with_check)] {
            let Some(expr) = expr else { continue };
            // Split on the top-level OR arms. `pg_get_expr` normalises to
            // `(a OR b OR c)`, so this is a coarse but honest slice: an arm
            // that mentions no helper is reported even if a sibling does.
            for arm in expr.split(" OR ") {
                let mentions_session = SESSION_HELPERS.iter().any(|h| arm.contains(h));
                let allowed_constant = arm.contains("visibility")
                    || arm.contains("00000000-0000-0000-0000-0000000000")
                    || arm.contains("owner_group_id IS NULL");
                let exempt = ROW_ONLY_BY_DESIGN
                    .iter()
                    .find(|(p, needle, _)| p == policy && arm.contains(needle));
                if let Some((p, needle, _)) = exempt {
                    exemptions_hit.insert((p, needle));
                    continue;
                }
                if !mentions_session && !allowed_constant {
                    offenders.push(format!("{table}.{policy} {clause}: {arm}"));
                }
            }
        }
    }

    // The allowlist is a ratchet in BOTH directions: an entry that no longer
    // matches any arm is an entry that has silently stopped exempting anything,
    // and would keep excusing a future arm that happened to contain the same
    // substring.
    let stale: Vec<(&str, &str)> = ROW_ONLY_BY_DESIGN
        .iter()
        .map(|(p, needle, _)| (*p, *needle))
        .filter(|k| !exemptions_hit.contains(k))
        .collect();
    assert!(
        stale.is_empty(),
        "these ROW_ONLY_BY_DESIGN entries match no arm in the live policy set, so they are \
         excusing nothing and should be deleted: {stale:?}"
    );

    assert!(
        offenders.is_empty(),
        "these policy arms reference no session-derived state, so they filter NOTHING and are \
         unconditional grants — the exact shape of the personal-group arms 077 used to carry. \
         Either key the arm on the session, or add the policy to ROW_ONLY_BY_DESIGN with a \
         written reason:\n  {}",
        offenders.join("\n  ")
    );
}

/// An app connection with NO GUCs reads no private row from the three tables
/// whose provisioning arms used to leak.
///
/// The measurement that motivated this: with the row-only arms in place, an
/// `epigraph_app` session that had proved nothing saw 194 of 198 `groups` rows
/// and 193 of 195 `group_memberships` rows, the latter carrying
/// `wrapped_key_share` — the column whose existence is why `group_memberships`
/// is in the protected set at all.
///
/// Each assertion has its calibration built in: the fixture seeds rows that a
/// correctly-filtering policy MUST hide, and the counts are exact, not
/// "smaller than before".
#[sqlx::test(migrations = "../../migrations")]
async fn an_unstamped_app_connection_sees_no_private_group_state(pool: PgPool) {
    // Two unrelated agents, each with a personal group and membership. Neither
    // is the session principal, because there is no session principal.
    let (a_agent, a_group) = fixture::seed_agent_with_group(&pool, "unstamped-a").await;
    let (_b_agent, b_group) = fixture::seed_agent_with_group(&pool, "unstamped-b").await;
    let team = fixture::seed_group(&pool).await;
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, $3, 0, 'writer')",
    )
    .bind(team)
    .bind(a_agent)
    .bind(vec![9u8; 16])
    .execute(&pool)
    .await
    .expect("seed team membership with key material");
    fixture::grant_app_privileges(&pool, "epigraph_app").await;

    let (groups, memberships, shares) =
        fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
            set_gucs(&mut conn, "", "", "").await;
            let groups: i64 = sqlx::query_scalar("SELECT count(*) FROM groups")
                .fetch_one(&mut *conn)
                .await
                .expect("groups read");
            let memberships: i64 = sqlx::query_scalar("SELECT count(*) FROM group_memberships")
                .fetch_one(&mut *conn)
                .await
                .expect("group_memberships read");
            let shares: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM group_memberships WHERE octet_length(wrapped_key_share) > 0",
            )
            .fetch_one(&mut *conn)
            .await
            .expect("key material read");
            (conn, (groups, memberships, shares))
        })
        .await;

    // CALIBRATION: the rows exist and are non-trivial in number, so a zero
    // below is filtering rather than an empty database.
    let (total_groups, total_memberships): (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM groups), (SELECT count(*) FROM group_memberships)",
    )
    .fetch_one(&pool)
    .await
    .expect("owner-side totals");
    assert!(
        total_groups >= 3 && total_memberships >= 3,
        "CALIBRATION: the fixture must have seeded rows for the app role to be denied; \
         got {total_groups} groups / {total_memberships} memberships"
    );
    assert_ne!(a_group, b_group, "the two personal groups must be distinct");

    assert_eq!(
        groups, 0,
        "an app connection that has proved nothing must read NO groups row. It read {groups} of \
         {total_groups}. A personal group's did_key is DERIVED from its created_by_agent_id, so \
         any arm keyed on that shape is a tautology and grants the whole table."
    );
    assert_eq!(
        memberships, 0,
        "an app connection that has proved nothing must read NO group_memberships row. It read \
         {memberships} of {total_memberships}."
    );
    assert_eq!(
        shares, 0,
        "wrapped_key_share must never reach an unstamped connection; {shares} rows carrying key \
         material were visible"
    );
}

/// The same connection cannot UPDATE an agent row that is not its principal.
///
/// `agents_self_update` used to admit `key_kind = 'derived' AND
/// epigraph_principal_id() IS NULL`, described as reachable only
/// "pre-authentication". Because the request path does not stamp the session
/// GUCs, a NULL principal is an app connection's steady state, so the arm was
/// live on every statement — over `role` and `default_group_id` as much as over
/// `display_name`. The arm is gone; this pins that it stays gone.
#[sqlx::test(migrations = "../../migrations")]
async fn an_unstamped_app_connection_cannot_update_a_foreign_agent(pool: PgPool) {
    let victim = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO agents (id, public_key, display_name, agent_type, key_kind) \
         VALUES ($1, $2, 'victim', 'software_agent', 'derived')",
    )
    .bind(victim)
    .bind(vec![3u8; 32])
    .execute(&pool)
    .await
    .expect("seed derived victim");
    fixture::grant_app_privileges(&pool, "epigraph_app").await;

    let (foreign, own) = fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
        set_gucs(&mut conn, "", "", "").await;
        let foreign = sqlx::query("UPDATE agents SET role = 'admin' WHERE id = $1")
            .bind(victim)
            .execute(&mut *conn)
            .await
            .map(|r| r.rows_affected());
        // CALIBRATION: with the principal stamped to the victim, the SAME
        // statement must succeed — otherwise "0 rows" above proves only that
        // the connection cannot write agents at all.
        set_gucs(&mut conn, "", "", &victim.to_string()).await;
        let own = sqlx::query("UPDATE agents SET role = 'admin' WHERE id = $1")
            .bind(victim)
            .execute(&mut *conn)
            .await
            .map(|r| r.rows_affected());
        (conn, (foreign, own))
    })
    .await;

    assert_eq!(
        foreign.expect("an UPDATE filtered by USING is 0 rows, not an error"),
        0,
        "an app session with no principal updated a derived agent row it does not own. \
         agents.default_group_id decides where an agent's future claims are owned, so this is \
         ownership redirection, not a cosmetic edit."
    );
    assert_eq!(
        own.expect("self-update must not error"),
        1,
        "CALIBRATION: a session whose principal IS the row must still update itself; if this is \
         0 the assertion above is satisfied by a policy that denies everyone."
    );
}

/// The `derived` namespace is closed to the app role.
///
/// The mint is its only writer, through `epigraph_provision_oauth_agent()`. A
/// forged `derived` row is the one a later `ensure_for_client` would ADOPT as a
/// principal, which is why this direction is fenced while ordinary signer rows
/// are not — `agents.key_kind` DEFAULTs to `'ed25519'` and six live non-mint
/// writers never name the column, so fencing THAT direction would refuse them
/// all. `sec_f13_a_token_mint_succeeds_under_force_as_the_app_role` asserts the
/// positive; this is its negative half.
#[sqlx::test(migrations = "../../migrations")]
async fn the_app_role_cannot_forge_a_derived_principal(pool: PgPool) {
    fixture::grant_app_privileges(&pool, "epigraph_app").await;
    let (derived, ordinary) = fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
        set_gucs(&mut conn, "", "", "").await;
        let derived = sqlx::query(
            "INSERT INTO agents (public_key, display_name, agent_type, key_kind) \
             VALUES ($1, 'forged', 'software_agent', 'derived')",
        )
        .bind(vec![41u8; 32])
        .execute(&mut *conn)
        .await;
        let ordinary = sqlx::query(
            "INSERT INTO agents (public_key, display_name, agent_type) \
             VALUES ($1, 'ordinary', 'software_agent')",
        )
        .bind(vec![42u8; 32])
        .execute(&mut *conn)
        .await;
        (conn, (derived, ordinary))
    })
    .await;

    assert!(
        derived.is_err(),
        "the app role inserted a key_kind='derived' agent. That is the OAuth-principal \
         namespace and only the definer mint may write it."
    );
    ordinary.expect(
        "CALIBRATION: an ordinary agent insert must still succeed — AgentRepository::create is \
         reached from routes/provenance.rs and routes/conventions.rs on the app pool and never \
         names key_kind, so a policy fencing the default would be a total outage there.",
    );
}

/// `SecurityEventRepository::log` writes under RLS, through the real function.
///
/// PostgreSQL applies the SELECT policy to the rows a `RETURNING` clause
/// produces. With `security_events_read` keyed on the principal, an
/// `INSERT … RETURNING` of an event attributed to anyone else is refused — while
/// the identical INSERT without `RETURNING` succeeds. Both production call sites
/// swallow the error behind a `tracing::warn!`, so the symptom would have been a
/// silently absent audit trail rather than a failure. The statement no longer
/// has a `RETURNING`; this goes through the repo function so a reintroduction
/// cannot pass.
#[sqlx::test(migrations = "../../migrations")]
async fn security_event_log_writes_under_rls_on_the_app_role(pool: PgPool) {
    use epigraph_db::repos::security_event::{SecurityEventRepository, SecurityEventRow};
    let (agent, _g) = fixture::seed_agent_with_group(&pool, "sec-ev").await;
    fixture::grant_app_privileges(&pool, "epigraph_app").await;

    let url = fixture::database_url_for(&pool).await;
    let app_pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .after_connect(|conn, _| {
            Box::pin(async move {
                sqlx::query("SET SESSION AUTHORIZATION epigraph_app")
                    .execute(conn)
                    .await?;
                Ok(())
            })
        })
        .connect(&url)
        .await
        .expect("app-role pool");

    let row = SecurityEventRow {
        id: Uuid::new_v4(),
        event_type: "rls_probe".to_string(),
        agent_id: Some(agent),
        success: Some(true),
        details: serde_json::json!({"probe": "pr-17"}),
        ip_address: None,
        user_agent: None,
        correlation_id: None,
        created_at: chrono::Utc::now(),
    };
    let id = row.id;
    SecurityEventRepository::log(&app_pool, row).await.expect(
        "logging a security event attributed to an agent that is not the session principal \
             must SUCCEED — an actor must never be able to suppress its own audit record, and \
             the OAuth provisioning path hard-codes agent_id and runs unstamped",
    );

    // CALIBRATION: the row really landed, read back as the owner.
    let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM security_events WHERE id = $1")
        .bind(id)
        .fetch_one(&pool)
        .await
        .expect("owner read-back");
    assert_eq!(stored, 1, "the event must actually be in the table");
}

/// Tables whose application-role SELECT is column-level by design: `(table,
/// the one column withheld, why)`.
const COLUMN_RESTRICTED_SELECT: &[(&str, &str, &str)] = &[(
    "refresh_tokens",
    "token_hash",
    "migration 118: the bearer secret's image; every lookup by hash is a definer",
)];

/// Tables the application role must NOT read at all, by design: `(table,
/// why)`. Exact in both directions: each must exist and grant `epigraph_app`
/// no SELECT, table- or column-level.
const NO_APP_SELECT: &[(&str, &str)] = &[
    (
        "admin_borrow_acts",
        "migration 439 (backlog 96c04e99): the recorded claims:admin borrows; REVOKE ALL \
         from epigraph_app, written only by the borrow's recorder definer and read only by \
         the claims trigger",
    ),
    (
        "agent_scopes",
        "migration 356 (backlog d7ee64a6): each agent's declared write scopes; REVOKE ALL \
         from epigraph_app, written through the maintenance verbs and read by maintenance \
         and its definers only",
    ),
    (
        "belief_recompute_queue",
        "migration 386 (backlog d67397eb): the claims whose cached belief is owed a recompute; \
         REVOKE ALL from epigraph_app (and on its identity sequence), written only by the \
         enqueue trigger definers on mass_functions and edges and read and deleted by the \
         maintenance drain (recompute_claim_belief --from-queue)",
    ),
    (
        "bug_report_intake_marks",
        "migration 272 (backlog e690866c): which agent filed which intake report; REVOKE ALL \
         from epigraph_app (security_events shows an agent only its own rows), read only \
         through the epigraph_my_bug_reports definer and by the maintenance-DSN theme scripts",
    ),
    (
        "claim_withdrawals",
        "migration 395 (backlog 83f392fd): which claims an operator withdrew, by whom and \
         why; REVOKE ALL from epigraph_app, written and read only by the epigraph-operator \
         withdraw verbs on the maintenance DSN",
    ),
    (
        "mass_function_masses_writes",
        "migration 250 (backlog a278f16d): which transaction last wrote each mass function's \
         masses; REVOKE ALL from epigraph_app, written by the masses-write trigger definer and \
         read by the claim.assessed guard definer only",
    ),
    (
        "mass_function_purge_grants",
        "migration 194 (H10): the purge definer's grant rows; REVOKE ALL from epigraph_app \
         (SPEC 2.8), read only through the epigraph_mf_purge_granted definer",
    ),
    (
        "paper_ingest_records",
        "migration 366 (backlog b7354adc): each paper ingest's recorded agent, human, snapshot \
         and workflow; REVOKE ALL from epigraph_app, written by epigraph_record_paper_ingest \
         and read through epigraph_paper_ingest_records only",
    ),
    (
        "person_team_groups",
        "migration 263 (backlog triage T75): which keyless team groups a Person made and may \
         invite to; REVOKE ALL from epigraph_app, so it cannot mark a group invitable, written \
         by epigraph_person_create_team_group and read through the 263 definers only",
    ),
    (
        "team_group_roster_grants",
        "migration 263 (backlog triage T75): per-transaction admissions of one roster row for \
         the 164 groups guards; REVOKE ALL from epigraph_app, so it cannot grant itself a \
         roster row, written and read only by the 263 definers",
    ),
    (
        "paper_correction_audit",
        "migration 376 (backlog 8173292a): the operator's paper key corrections; REVOKE ALL \
         from epigraph_app, so it cannot forge or read the trail, written by the 376 \
         maintenance definers and read on the maintenance DSN",
    ),
    (
        "paper_merges",
        "migration 406 (backlog 34864fb5): each merge of a group paper into the target \
         scope's row by publicize or share (audit, revert record, redirect); REVOKE ALL from \
         epigraph_app, written by the widening definer, read through the 406 redirect definer",
    ),
    (
        "agent_merges",
        "migration 476 (backlog 34864fb5): each merge of one author record into another \
         (audit, revert record, redirect); REVOKE ALL from epigraph_app, written by the author \
         widening definer and the maintenance merge verb, read through the 476 redirect definer",
    ),
    (
        "agent_kept_distinct",
        "migration 476 (backlog 34864fb5): the pairs of author records that are two people, so \
         no act merges them again; REVOKE ALL from epigraph_app, written by the merge revert",
    ),
    (
        "plan_kept_links",
        "migration 546: what a privatization plan's job found a private link to be before it moved \
         an end of it, for the revert; it names the groups of links their readers alone may know \
         of. REVOKE ALL from epigraph_app, read and written by the job's maintenance session",
    ),
    (
        "paper_key_unresolved",
        "migration 376 (backlog 8173292a): the papers whose key an operator marked \
         unresolved; REVOKE ALL from epigraph_app, written and cleared by the 376 \
         maintenance definers only",
    ),
    (
        "agent_identity_links",
        "migration 371 (backlog 44146638): which ingest author record an admin linked to \
         which person; REVOKE ALL from epigraph_app, written through the two admin verbs and \
         read through epigraph_agent_identity_links_of only",
    ),
    (
        "provenance_log_written_tenancy",
        "migration 457 (backlog 4e88eb1c): the pair each provenance_log row with a payload was \
         written under, which names a record's former group; REVOKE ALL from epigraph_app, \
         written by the provenance_log AFTER INSERT definer and read by its follow definer and \
         the epigraph-operator follow check only",
    ),
    (
        "public_restatement_log",
        "migration 486 (backlog 8c1cd095): the restatement links written between a public claim \
         and a group's claim, by id; REVOKE ALL from epigraph_app, written by the edges AFTER \
         triggers' definer and read on the maintenance DSN only",
    ),
    (
        "team_authority_readers",
        "migration 431 (backlog 2e2c3ec3): which service clients' agents may read a team's \
         authority answer; REVOKE ALL from epigraph_app, so it cannot register itself, \
         written by the two 431 maintenance definers and read inside epigraph_team_authority",
    ),
];

/// Every relation in `public` is reachable by `epigraph_app` on a FRESH migrate.
///
/// **This test must NOT call `grant_app_privileges`.** That fixture re-issues
/// `GRANT … ON ALL TABLES` after all migrations have run, which is precisely
/// what masks the gap: 077's `ON ALL TABLES` binds only the tables that exist at
/// version 077, so on a fresh migrate every table a LATER migration creates is
/// missed — measured, `webhook_subscriptions` (085) was the one relation for
/// which `has_table_privilege` was false, on live app-pool webhook routes. On
/// the already-deployed database the same statement catches it, because there
/// the later tables already exist: a prod/fresh divergence in exactly the
/// environment 11d is rehearsed in. 077 now also issues `ALTER DEFAULT
/// PRIVILEGES`, which is the half that covers later migrations.
///
/// A table on [`COLUMN_RESTRICTED_SELECT`] has its table-level SELECT replaced
/// by column grants on purpose. It must still be reachable (every column but
/// the named one readable), and the named column must NOT be: the list is
/// exact in both directions. A table on [`NO_APP_SELECT`] is not readable by
/// the application role at all, also on purpose, and must stay so.
#[sqlx::test(migrations = "../../migrations")]
async fn the_app_role_can_reach_every_public_table_without_the_test_fixture(pool: PgPool) {
    let restricted: Vec<&str> = COLUMN_RESTRICTED_SELECT
        .iter()
        .map(|(t, _, _)| *t)
        .collect();
    let missing: Vec<String> = sqlx::query_scalar(
        "SELECT c.relname::text FROM pg_class c \
          WHERE c.relnamespace = 'public'::regnamespace AND c.relkind = 'r' \
            AND NOT has_table_privilege('epigraph_app', c.oid, 'SELECT') \
          ORDER BY 1",
    )
    .fetch_all(&pool)
    .await
    .expect("privilege sweep");
    for (table, why) in NO_APP_SELECT {
        assert!(!why.trim().is_empty(), "{table}: no justification");
        let readable: bool = sqlx::query_scalar(
            "SELECT has_table_privilege('epigraph_app', ('public.' || $1)::regclass, 'SELECT') \
                 OR has_any_column_privilege('epigraph_app', ('public.' || $1)::regclass, 'SELECT')",
        )
        .bind(table)
        .fetch_one(&pool)
        .await
        .unwrap_or_else(|e| panic!("{table} is on NO_APP_SELECT but does not exist: {e}"));
        assert!(
            !readable,
            "epigraph_app can read {table}, which is on NO_APP_SELECT ({why})"
        );
    }
    let missing: Vec<String> = missing
        .into_iter()
        .filter(|t| !restricted.contains(&t.as_str()))
        .filter(|t| !NO_APP_SELECT.iter().any(|(n, _)| *n == t.as_str()))
        .collect();
    for (table, withheld, why) in COLUMN_RESTRICTED_SELECT {
        assert!(!why.trim().is_empty(), "{table}: no justification");
        let (table_level, withheld_readable, others_unreadable): (bool, bool, i64) =
            sqlx::query_as(
                "SELECT has_table_privilege('epigraph_app', ('public.' || $1)::regclass, 'SELECT'), \
                        has_column_privilege('epigraph_app', ('public.' || $1)::regclass, $2, 'SELECT'), \
                        (SELECT count(*) FROM pg_attribute a \
                          WHERE a.attrelid = ('public.' || $1)::regclass AND a.attnum > 0 \
                            AND NOT a.attisdropped AND a.attname <> $2 \
                            AND NOT has_column_privilege('epigraph_app', a.attrelid, a.attnum, 'SELECT'))",
            )
            .bind(table)
            .bind(withheld)
            .fetch_one(&pool)
            .await
            .expect("column privilege sweep");
        assert!(
            !table_level,
            "{table} is on COLUMN_RESTRICTED_SELECT but grants table-level SELECT again; remove the entry"
        );
        assert!(
            !withheld_readable,
            "epigraph_app can read {table}.{withheld} ({why})"
        );
        assert_eq!(
            others_unreadable, 0,
            "epigraph_app cannot read some column of {table} other than {withheld}"
        );
    }

    assert!(
        missing.is_empty(),
        "epigraph_app has no SELECT on {} relation(s) after a fresh migrate: {}. \
         `GRANT … ON ALL TABLES` in 077 cannot reach a table created by a later migration; \
         `ALTER DEFAULT PRIVILEGES` is the half that does.",
        missing.len(),
        missing.join(", ")
    );
}

/// The correlated-guard enumeration, recorded as a ratchet.
///
/// **The property**: an RLS-filtered read inside a write's guard predicate
/// WIDENS the write. `WHERE NOT EXISTS (SELECT 1 FROM t …)` over a protected `t`
/// returns nothing to a non-bypass role whatever is in the table, so the guard
/// degrades from a dedup check into an unconditional insert — silently, with no
/// error. This is the same mechanism as the `ON CONFLICT`/USING interaction that
/// 077's correction (7) found; the sweep for that one covered `ON CONFLICT` and
/// not this shape.
///
/// The sites, measured with the pool each runs on:
///
/// | Site | Table | Pool | Disposition |
/// |---|---|---|---|
/// | `postgres_queue.rs::enqueue_unique_pending` | `jobs` | maintenance (its one caller is the operator CLI `enqueue_job --unique`, on the configured maintenance DSN after `assert_privileged`; 119 lets no application session enqueue, so off that pool it fails closed with an error) | Removed with no caller (backlog cbf57f24), RESTORED for `enqueue_job --unique` with a transaction-scoped advisory lock per job type taken before the guarded INSERT, so the check-then-insert is atomic among its callers; the pool assertion below still pins the drain's queue to the maintenance DSN |
/// | `edge.rs::create_symmetric_if_absent` | `edges` | app | **CORRECTED — see below.** Constraint-backed from migration 090 |
/// | `edge.rs::create_symmetric_if_absent_returning` | `edges` | app | ditto; `alternative_of` additionally carries `edges_alternative_of_symmetric_uniq`, whose predicate 091 narrowed to rows in force |
/// | `graph_view.rs` (**3** sites, in 2 functions) | `edges` | app | already-decomposed claims reappear as undecomposed |
/// | `graph_neighborhood.rs` (2 sites) | `edges` | app, **viewer-stamped since conversion shard 5** | ditto |
///
/// The `graph_neighborhood.rs` row is the only STAMPED one in this table, and
/// the annotation is load-bearing because the `Pool` column is the proxy this
/// analysis uses for whether a guard's session carries the tenancy GUCs. Both
/// of its sites are the two `NOT EXISTS` clauses in `compound_response`'s
/// `neighborhood_standalones` CTE, reached only through that one function,
/// whose executor conversion shard 5 changed from `&PgPool` to a borrowed
/// connection taken from `AppState::read_as`. Nothing about the SQL moved and
/// the disposition is unchanged; what moved is the session it runs on. The
/// other rows are unstamped as before. (Backlog batch B08 later moved both
/// clauses into `graph_view.rs::neighborhood_direct_edges`, each now carrying
/// the edge predicate; the disposition is unchanged.)
///
/// # CORRECTION: the general mechanism does not hold for the two `edges` WRITE guards
///
/// Measured on this tree rather than inherited. A guard subquery goes blind only
/// if the writer can perform the insert but not the read, and on these two that
/// combination is mostly unreachable:
///
/// * `edges_validate_refs` (`trigger_validate_edge_refs`) is BEFORE INSERT and
///   SECURITY INVOKER, so it is RLS-filtered. A session that cannot see both
///   endpoint rows gets `foreign_key_violation` — fail-CLOSED, not a silent
///   duplicate.
/// * When a session CAN see both endpoints, every branch of
///   `epigraph_edges_tenancy`'s stamp derives the edge's owner and co-owner from
///   those same endpoints, so a trigger-stamped edge between two visible claims
///   is itself visible to that session under the co-ownership INTERSECTION.
///
/// Two cases survive, and migration 090 is what closes them: the guard is not
/// atomic (two concurrent promote decisions both see an empty guard), and an
/// edge can keep a group stamp after both of its endpoints become public,
/// because 072 arm (d) carries a deliberate NO-WIDENING rule. In the second the
/// writer sees the endpoints, not the edge. Neither is a read leak.
///
/// The row count for `graph_view.rs` is also corrected upward: three `NOT
/// EXISTS` clauses across `neighborhood_compound_nodes` (2) and
/// `compound_neighbors` (1), not two. The enumeration in this table is narrower
/// than the set of app-pool guard subqueries that actually exist; that analysis
/// is held outside this repository and the residual is owned by
/// `D-PR17-read-guards-widen-under-rls`, which stays OPEN for the read sites —
/// no unique constraint can repair a read that returns fewer rows.
///
/// **None is a read leak**, and migration 090 does not make one — but the
/// condition that holds it true is now worth naming, because it is a property
/// of the CALLERS rather than of the repair. A unique index enforces itself
/// across policy boundaries by construction, so post-090
/// `create_symmetric_if_absent` answers `false` ("already linked") about an edge
/// the writing session cannot see. That boolean reaches no caller-visible
/// response: all three production callers discard it —
/// `routes/cross_source.rs`'s PROMOTE arm returns `{id, status}`,
/// `tools/matching.rs` returns `row_to_out(updated)`, and
/// `matching/policy.rs::write_edge` returns `Ok(())`. A future caller that wants
/// to surface it (as the sibling `_returning` variant already surfaces
/// `created`) has to confront that first. Recorded against
/// `D-PR17-read-guards-widen-under-rls`.
///
/// Every site here is a correctness degradation on writes or
/// counts, and every one is latent until step 11d repoints `DATABASE_URL` — the
/// same precondition `D-PR17-request-path-never-stamps-session-gucs` already
/// gates. Replacing the read-guards with real unique constraints is recorded as
/// `D-PR17-read-guards-widen-under-rls` and belongs with the `acquire_as`
/// conversion, not with the policy set.
///
/// This test pins the ONE property that is enforceable here and now: the job
/// queue, the only guard site whose widening would let an app connection
/// dispatch work that later runs with `epigraph_bypass()` TRUE, is on the
/// maintenance pool. Since operator decision D9 (batch W12a) the queue lives
/// only in the `drain_jobs` timer binary, whose one pool is built on the
/// CONFIGURED maintenance DSN (the fallback to `DATABASE_URL` is refused), and
/// migration 119 lets no application session enqueue at all
/// (`maintenance_timer_only.rs`).
#[test]
fn guard_subquery_sites_are_enumerated() {
    let drain = include_str!("../../epigraph-api/src/bin/drain_jobs.rs");
    assert!(
        drain.contains("PostgresJobQueue::new(scoped.inner().clone())"),
        "the job queue must be built on the drain's maintenance pool"
    );
    let pool_decl = drain
        .split("let scoped = ")
        .nth(1)
        .expect("the drain's pool must be constructed in drain_jobs.rs");
    assert!(
        pool_decl.starts_with(
            "epigraph_db::ScopedPool::connect_with_options(\n        &maintenance_url"
        ),
        "the drain's pool must be built from maintenance_url. If it moves to the app DSN, \
         every read of `jobs` is filtered to nothing under RLS and a read-guarded write on \
         the queue becomes an unconditional one, with no error."
    );
    assert!(
        drain.contains("source != epigraph_db::MaintenanceDsnSource::Configured"),
        "drain_jobs must refuse the fallback to the application DSN"
    );
    for (file, src) in [
        (
            "bin/server.rs",
            include_str!("../../epigraph-api/src/bin/server.rs"),
        ),
        (
            "boot/start.rs",
            include_str!("../../epigraph-api/src/boot/start.rs"),
        ),
    ] {
        assert!(
            !src.contains("PostgresJobQueue::new("),
            "{file} builds a job queue again; under D9 the queue is the drain timer's"
        );
    }
}

// ===========================================================================
// Migration 090 — the symmetric-dedup guard, on a role a policy filters
// ===========================================================================

/// The properties every production caller of `create_symmetric_if_absent`
/// stamps, and the marker migration 090's predicate is keyed on.
fn matcher_props() -> serde_json::Value {
    serde_json::json!({ "source": "cross_source_matcher" })
}

/// `EdgeRepository::create_symmetric_if_absent` must still answer "already
/// linked" when the existing edge is not visible to the connection asking.
///
/// # Why this needs an app-role pool, and why the earlier shape of this finding did not reproduce
///
/// `D-PR17-read-guards-widen-under-rls` states the general mechanism: a
/// `WHERE NOT EXISTS (SELECT 1 FROM t …)` guard over a protected `t` returns
/// nothing to a non-bypass role, so the guard degrades into an unconditional
/// insert. Measured on this tree, that does NOT hold for this site as stated,
/// and the reason is recorded on `guard_subquery_sites_are_enumerated` above:
/// `edges_validate_refs` is SECURITY INVOKER and refuses the insert outright
/// when the writer cannot see both endpoints, and when it CAN see both
/// endpoints `epigraph_edges_tenancy` derives the edge's ownership from those
/// same endpoints, so the edge is visible too.
///
/// What survives is the case where an edge's ownership NO LONGER follows its
/// endpoints'. Migration 072 arm (d) carries a deliberate NO-WIDENING rule, so
/// an edge stamped `('group', G)` keeps that stamp when both of its endpoints
/// are later widened to public. The writer then sees both claims and not the
/// edge.
///
/// # How the fixture reaches that state, stated precisely
///
/// It PLANTS it: the edge is written the ordinary production way so
/// `epigraph_edges_tenancy` stamps it, and then a direct `UPDATE claims` with
/// `epigraph.allow_declassify` armed widens both endpoints. It is NOT produced
/// by a production writer, and saying so would be false —
/// `PrivatizationRepository::restore_claims_conn` is the only caller of that GUC
/// in the tree, and `epigraph-jobs/src/privatization.rs` follows it with
/// `recompute_boundary_meet_conn` in the same transaction precisely so no edge
/// is committed disagreeing with its endpoints. What makes the planted state
/// legitimate is not its provenance but the PREMISE assertion below: the state
/// is reachable by any writer that widens claims without re-running the
/// boundary meet, and the assertion proves the database really is in it. The
/// nil `owner_group_id` written here is also not what `restore_claims_conn`
/// writes (it restores `before_owner_group_id`); it is the value 074 requires
/// beside `visibility = 'public'`.
///
/// # The properties
///
/// 1. **PREMISE** — the app-role session sees both claims and zero edges for the
///    pair. Without it the test could pass for the trivial reason that nothing
///    is filtered, and this whole file would be measuring the fixture.
/// 2. **THE REPAIR** — the repo function returns `false` (already linked) and
///    the owner-visible row count for the pair stays at **one**. On the tree
///    before migration 090 this is `true` and **two**: the guard is blind, the
///    insert lands, and the duplicate it creates is PUBLIC because the trigger
///    re-derives tenancy from the two public endpoints.
/// 3. **POSITIVE** — a legitimate first link over a fresh pair still inserts.
///    Over-suppression is the silent failure here: an index that refused every
///    caller would satisfy property 2 perfectly.
/// 4. **THE INDEX IS NOT OVER-BROAD** — an ASYMMETRIC relationship still stores
///    both directions for one pair. `(a,b)` and `(b,a)` are different facts for
///    most of the edge vocabulary, and a constraint keyed only on the
///    `LEAST`/`GREATEST` pair would forbid the second one. Under FORCE that
///    refusal would be indistinguishable from the guard working, which is why
///    this arm is not garnish.
///
/// `create_symmetric_if_absent_distinguishes_by_relationship` in
/// `edge_repo_tests.rs` is the fifth property — two different symmetric
/// relationships over one pair are two edges — and it is why `relationship` is
/// in the index key rather than only in its predicate.
///
/// # Why the props carry the matcher marker
///
/// Migration 090 is keyed on `(pair + properties->>'source' =
/// 'cross_source_matcher')`, the same identity `MatchCandidateRepo::retire`
/// already uses to find the edges it may retract. All three production callers
/// of `create_symmetric_if_absent` stamp it, so a fixture that omitted it would
/// exercise a shape production never writes and would pass for the wrong
/// reason. The narrowing is what keeps an operator-authored edge over the same
/// pair legal — `cross_source_route_tests.rs::retire_leaves_non_matcher_edges_between_the_same_pair_alone`
/// and `privatization_boundary.rs::the_omitted_edge_type_warning_names_only_what_was_left_untraversed`
/// both depend on that and both pass UNMODIFIED.
///
/// # What migration 090's repair depends on that nothing pins
///
/// The index only bites for a row carrying `properties->>'source' =
/// 'cross_source_matcher'`, and that marker comes from the CALLER's payload —
/// `create_symmetric_if_absent` hardcodes both endpoint types but passes
/// `properties` through verbatim. All three production callers stamp it today;
/// a fourth that did not would take its rows out of the predicate silently.
/// Recorded here rather than pinned, because pinning it means either stamping
/// the marker inside the repo function or enumerating call sites in a lint, and
/// both are behaviour changes outside this batch's scope.
#[sqlx::test(migrations = "../../migrations")]
async fn symmetric_dedup_holds_when_the_existing_edge_is_invisible_to_the_writer(pool: PgPool) {
    use epigraph_db::EdgeRepository;
    use sqlx::Executor;

    let (agent, group) = fixture::seed_agent_with_group(&pool, "m090-author").await;
    let c1 = fixture::seed_group_claim(&pool, agent, group, "m090 claim one").await;
    let c2 = fixture::seed_group_claim(&pool, agent, group, "m090 claim two").await;

    // The edge is created the ordinary production way, so `epigraph_edges_tenancy`
    // stamps it from the endpoints: both are in G, so the edge is ('group', G).
    let created =
        EdgeRepository::create_symmetric_if_absent(&pool, c1, c2, "CORROBORATES", matcher_props())
            .await
            .expect("seed the symmetric edge");
    assert!(created, "the first link must insert");

    // Declassify both endpoints through the admin surface. Arm (d) fires on the
    // claims UPDATE and its no-widening guard leaves the EDGE at ('group', G).
    // One connection, because `epigraph.allow_declassify` is session-scoped.
    let mut admin = pool.acquire().await.expect("admin connection");
    admin
        .execute("SET epigraph.allow_declassify = 'yes'")
        .await
        .expect("arm the declassification GUC");
    sqlx::query(
        "UPDATE claims SET visibility = 'public', \
         owner_group_id = '00000000-0000-0000-0000-000000000000'::uuid \
         WHERE id = ANY($1)",
    )
    .bind(&[c1, c2][..])
    .execute(&mut *admin)
    .await
    .expect("declassify both endpoints");
    admin
        .execute("SET epigraph.allow_declassify = 'no'")
        .await
        .expect("disarm the declassification GUC");
    drop(admin);

    let (edge_vis, edge_owner): (String, Uuid) = sqlx::query_as(
        "SELECT visibility, owner_group_id FROM edges \
         WHERE source_id = $1 AND target_id = $2 AND lower(relationship) = 'corroborates'",
    )
    .bind(c1)
    .bind(c2)
    .fetch_one(&pool)
    .await
    .expect("read the edge back");
    assert_eq!(
        (edge_vis.as_str(), edge_owner),
        ("group", group),
        "PREMISE: 072 arm (d)'s no-widening rule must leave the edge group-owned \
         after both endpoints go public. If this ever changes, the blind-guard \
         state this test is built on is no longer reachable and the test must be \
         re-derived rather than deleted."
    );

    fixture::grant_app_privileges(&pool, "epigraph_app").await;
    let url = fixture::database_url_for(&pool).await;
    let app_pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .after_connect(|conn, _| {
            Box::pin(async move {
                sqlx::query("SET SESSION AUTHORIZATION epigraph_app")
                    .execute(conn)
                    .await?;
                Ok(())
            })
        })
        .connect(&url)
        .await
        .expect("app-role pool");

    // ---- (1) PREMISE: both endpoints visible, the edge between them is not.
    let claims_seen: i64 = sqlx::query_scalar("SELECT count(*) FROM claims WHERE id = ANY($1)")
        .bind(&[c1, c2][..])
        .fetch_one(&app_pool)
        .await
        .expect("count claims under the app role");
    assert_eq!(
        claims_seen, 2,
        "PREMISE: both endpoints are public and must be visible to an unstamped \
         app-role session, or the insert would be refused by edges_validate_refs \
         and this test would be measuring that instead"
    );
    let edges_seen: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM edges \
         WHERE ((source_id = $1 AND target_id = $2) OR (source_id = $2 AND target_id = $1)) \
           AND lower(relationship) = 'corroborates'",
    )
    .bind(c1)
    .bind(c2)
    .fetch_one(&app_pool)
    .await
    .expect("count edges under the app role");
    assert_eq!(
        edges_seen, 0,
        "PREMISE: the group-owned edge must be INVISIBLE to this session. Seeing \
         it means the guard is not blind and property 2 below is vacuous."
    );

    // ---- (2) THE REPAIR. Reverse direction, through the production function.
    let created_again = EdgeRepository::create_symmetric_if_absent(
        &app_pool,
        c2,
        c1,
        "CORROBORATES",
        matcher_props(),
    )
    .await
    .expect("the reverse-direction call must not error");
    assert!(
        !created_again,
        "the repo function must report the pair as ALREADY LINKED. Reporting a \
         fresh insert is the degradation migration 090 exists to close: the \
         guard cannot see the edge, so the constraint has to supply the answer."
    );
    let total: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM edges \
         WHERE ((source_id = $1 AND target_id = $2) OR (source_id = $2 AND target_id = $1)) \
           AND lower(relationship) = 'corroborates'",
    )
    .bind(c1)
    .bind(c2)
    .fetch_one(&pool)
    .await
    .expect("count edges on the owner connection");
    assert_eq!(
        total, 1,
        "ASSERT THE EFFECT, not the return value: exactly one edge must exist for \
         the pair on the OWNER connection, which sees everything. Two means the \
         duplicate landed."
    );

    // ---- (3) POSITIVE: a legitimate first link over a fresh pair still inserts.
    let c3 = fixture::seed_public_claim(&pool, agent, "m090 claim three").await;
    let c4 = fixture::seed_public_claim(&pool, agent, "m090 claim four").await;
    let fresh = EdgeRepository::create_symmetric_if_absent(
        &app_pool,
        c3,
        c4,
        "CORROBORATES",
        matcher_props(),
    )
    .await
    .expect("a legitimate first link must not error");
    assert!(
        fresh,
        "the legitimate caller must still succeed. A constraint that refused \
         every insert would satisfy every assertion above and produce a silent, \
         permanent inability to link anything."
    );

    // ---- (4) THE INDEX IS NOT OVER-BROAD: an asymmetric relationship keeps both
    // directions. `decomposes_to` is outside 090's predicate, and (a,b) vs (b,a)
    // are different facts for it.
    //
    // ON `app_pool`, LIKE ARMS (1)-(3). An earlier revision of this arm ran on
    // the owner connection, which proves only that the shipped predicate
    // excludes `decomposes_to` — true by inspection. The whole premise of this
    // test is that the app role is the filtered one, so the over-broad-refusal
    // this arm guards against has to be measured there.
    //
    // Migration 407 refuses a non-privileged `decomposes_to` edge onto a ROOT
    // claim whose group the writer does not write, and c3/c4 are world-owned
    // roots no session writes. Each gets a public parent on the owner
    // connection first, so this arm still measures 090's predicate.
    let parent = fixture::seed_public_claim(&pool, agent, "m090 public parent").await;
    for child in [c3, c4] {
        sqlx::query(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
             VALUES ($1, 'claim', $2, 'claim', 'decomposes_to')",
        )
        .bind(parent)
        .bind(child)
        .execute(&pool)
        .await
        .expect("seed a public parent so the target is no root (407)");
    }
    for (s, t) in [(c3, c4), (c4, c3)] {
        sqlx::query(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, \
                                relationship, properties) \
             VALUES ($1, 'claim', $2, 'claim', 'decomposes_to', '{}'::jsonb)",
        )
        .bind(s)
        .bind(t)
        .execute(&app_pool)
        .await
        .unwrap_or_else(|e| {
            panic!(
                "an ASYMMETRIC relationship must store both directions for one \
                 pair; 090's predicate names only the symmetric set, and a \
                 blanket index would forbid this. {s} -> {t}: {e}"
            )
        });
    }
    let asymmetric: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM edges \
         WHERE ((source_id = $1 AND target_id = $2) OR (source_id = $2 AND target_id = $1)) \
           AND relationship = 'decomposes_to'",
    )
    .bind(c3)
    .bind(c4)
    .fetch_one(&pool)
    .await
    .expect("count asymmetric edges");
    assert_eq!(
        asymmetric, 2,
        "both directions of an asymmetric edge survive"
    );
}

// ===========================================================================
// PR-24 — the existence probe, on a role a policy actually filters
// ===========================================================================

/// The positive premise for a GUC-INDEPENDENCE arm: prove the stamp landed on
/// the connection the reads that follow will use.
///
/// Both `hidden_claim_ids_still_classifies_on_the_app_role_under_force` and
/// `event_list_still_suppresses_on_the_app_role_under_force` finish by stamping
/// `epigraph.group_ids` with the OWNING group and asserting that the answers do
/// not change. That is a NULL-RESULT assertion: a `set_config` that silently did
/// nothing satisfies it identically, and so would a pool that handed the stamp
/// to one connection and the reads to another. Reading the value back turns the
/// arm from "stamping changed nothing" into "stamping happened AND changed
/// nothing", which is the property the tests claim to pin.
///
/// `max_connections(1)` on both app-role pools is what makes the read-back
/// meaningful — with a larger pool this would be a coin flip rather than a
/// premise. `current_setting(.., true)` is the missing-ok form: it returns NULL
/// rather than raising when the GUC was never set, so a failure here reports the
/// absent stamp instead of erroring out of the test body.
///
/// Recorded as `D-PR25-guc-independence-arm-has-no-positive-premise`, whose own
/// note is that the two arms must be edited TOGETHER or the pair pins one
/// property in two different shapes. Hence one helper called from both.
async fn assert_stamp_landed(app_pool: &PgPool, group: Uuid) {
    let landed: Option<String> =
        sqlx::query_scalar("SELECT current_setting('epigraph.group_ids', true)")
            .fetch_one(app_pool)
            .await
            .expect("read epigraph.group_ids back off the app-role connection");
    let expected = group.to_string();
    assert_eq!(
        landed.as_deref(),
        Some(expected.as_str()),
        "PREMISE for the GUC-independence arm: the stamp must be OBSERVABLE on \
         the connection the following reads use. Got {landed:?}, expected \
         {expected:?}. Without this the arm asserts only that two reads agree \
         with two earlier reads, which a set_config that did nothing satisfies \
         exactly as well as one that worked."
    );
}

/// `ClaimRepository::hidden_claim_ids` must still classify ids on an
/// `epigraph_app` session with FORCE live.
///
/// # This is the acceptance test for migration 086, and it is the ONLY instrument that discriminates
///
/// The probe answers "which of these ids name a `claims` row this viewer may
/// not read" as a set difference between an existence arm and a viewer-filtered
/// arm. That is informative only while the two arms have different authority.
/// Before 086 both read `claims` directly, so on a role the policy applies to
/// they coincided and the difference was empty for every input — and BOTH
/// callers read an empty set as *"nothing is hidden"*
/// (`routes/events.rs::retain_visible_events`, deleted since by backlog
/// 8fcc36a0, returned early and kept every event;
/// `routes/webhooks.rs::agent_may_receive` returns `true` and delivers).
/// An always-empty probe is therefore uninformative, not conservative.
///
/// Nothing in the pre-existing suite could see that. Every other exerciser —
/// the `#[sqlx::test]` unit test beside the function, `webhook_tenancy.rs`,
/// `tenant_isolation_http.rs`, `events_unified_test.rs` — runs on a pool
/// connected as the owning superuser, for whom no policy applies. Their answers
/// are identical before and after 086. That structural insensitivity, not a
/// missing edge case, is why this test exists.
///
/// # Why an app-role POOL and not `fixture::as_role`
///
/// `hidden_claim_ids` takes a `&PgPool`; `as_role` hands back a
/// `PoolConnection`. Transcribing the SQL into this file would satisfy the
/// words of the criterion and not the criterion — the thing under test is the
/// production function. So this builds a one-connection pool whose
/// `after_connect` issues `SET SESSION AUTHORIZATION epigraph_app`, the shape
/// `security_event_log_writes_under_rls_on_the_app_role` above already
/// establishes. `max_connections(1)` is load-bearing for the GUC arm at the
/// end: a session-level `set_config` only sticks if there is one connection.
///
/// # The four properties, and why the fourth is not garnish
///
/// 1. an existing row the viewer may NOT read comes back **in** the hidden set;
/// 2. an existing row the viewer MAY read does **not** — this is the one an
///    existence-arm-only repair fails, because the viewer-filtered arm would
///    still be narrowed by the policy to `visibility = 'public'` on an
///    unstamped connection, whatever `$V` binds;
/// 3. an id naming **no** row does not (the contract both callers depend on,
///    pinned in `locked_decisions.rs`);
/// 4. **calibration** — the same fixture and the same viewer on the OWNER
///    connection still reports the hidden id. Without (4), a definer that
///    returned nothing for an unrelated reason (a no-opped `OWNER TO`, a lost
///    `SELECT` grant on `claims`, a missing `EXECUTE` grant) satisfies (2) and
///    (3), which are both negative, and only fails (1) — and a suite of
///    negative assertions is satisfied by a mechanism that returns nothing to
///    anybody.
///
/// # The GUCs are deliberately left UNSET for the main arms
///
/// That is the production shape: both call sites take a raw `&PgPool` as a
/// parameter, sourced from `state.db_pool` or the webhook-dispatcher handoff,
/// and nothing on the request path stamps it
/// (`D-PR17-request-path-never-stamps-session-gucs`). Stamping the owning group
/// while passing a stranger viewer would pass on the UNFIXED tree, for a reason
/// unrelated to the repair. The final arm stamps them coherently and asserts the
/// answers are *unchanged*, which is the GUC-independence property 086 buys.
///
/// A `42501` here is a missing `GRANT EXECUTE` from 086, not a broken probe:
/// `fixture::grant_app_privileges` grants schema, tables and sequences and not
/// functions.
#[sqlx::test(migrations = "../../migrations")]
async fn hidden_claim_ids_still_classifies_on_the_app_role_under_force(pool: PgPool) {
    use epigraph_db::repos::ClaimRepository;
    use epigraph_db::Viewer;

    // `member` owns the private claim's group; `stranger` has a personal group
    // of its own and no membership in `member`'s.
    let (member_agent, group) = fixture::seed_agent_with_group(&pool, "pr24-member").await;
    let (stranger_agent, _stranger_group) =
        fixture::seed_agent_with_group(&pool, "pr24-stranger").await;

    let public_id = fixture::seed_public_claim(&pool, member_agent, "pr24 public claim").await;
    let private_id =
        fixture::seed_group_claim(&pool, member_agent, group, "pr24 private claim").await;
    let absent_id = Uuid::new_v4();
    let ids = [public_id, private_id, absent_id];

    // Viewers are resolved the way production resolves them. `Viewer::test_scoped`
    // is `#[cfg(test)]` on its definition and is not reachable from this crate's
    // integration tests; see `viewer_fixture.rs`'s module doc.
    let member = Viewer::resolve(&pool, member_agent)
        .await
        .expect("resolve member");
    let stranger = Viewer::resolve(&pool, stranger_agent)
        .await
        .expect("resolve stranger");
    assert!(
        member.group_bind().is_some_and(|g| g.contains(&group)),
        "the member viewer must actually carry the owning group, or property 2 \
         below is vacuous"
    );
    assert!(
        stranger.group_bind().is_some_and(|g| !g.contains(&group)),
        "the stranger viewer must NOT carry the owning group, or property 1 \
         below is vacuous"
    );

    // ---- (4) CALIBRATION, on the owner connection, BEFORE the app-role arms.
    // If this is empty the fixture cannot detect a hidden id at all and every
    // assertion after it would be meaningless.
    let owner_hidden = ClaimRepository::hidden_claim_ids(&pool, &stranger, &ids)
        .await
        .expect("owner-connection probe");
    assert!(
        owner_hidden.contains(&private_id),
        "CALIBRATION: the owner connection must report the group-private id as \
         hidden from a stranger. It does not, so the fixture — not the policy — \
         is what the app-role assertions below would be measuring."
    );
    assert!(
        !owner_hidden.contains(&public_id) && !owner_hidden.contains(&absent_id),
        "CALIBRATION: a public row and an id naming no row are not hidden"
    );

    fixture::grant_app_privileges(&pool, "epigraph_app").await;
    let url = fixture::database_url_for(&pool).await;
    let app_pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .after_connect(|conn, _| {
            Box::pin(async move {
                sqlx::query("SET SESSION AUTHORIZATION epigraph_app")
                    .execute(conn)
                    .await?;
                Ok(())
            })
        })
        .connect(&url)
        .await
        .expect("app-role pool");

    // The instrument is not vacuous: this session really is filtered.
    let visible_to_the_session: i64 =
        sqlx::query_scalar("SELECT count(*) FROM claims WHERE id = ANY($1)")
            .bind(&ids[..])
            .fetch_one(&app_pool)
            .await
            .expect("count under the app role");
    assert_eq!(
        visible_to_the_session, 1,
        "PREMISE: an unstamped epigraph_app session must see exactly the PUBLIC \
         one of the two seeded rows. Seeing both means FORCE is not in effect \
         (or the role is a bypass role) and the whole test is vacuous; seeing \
         neither means a grant is missing."
    );

    // ---- (1) and (3): the stranger.
    let hidden = ClaimRepository::hidden_claim_ids(&app_pool, &stranger, &ids)
        .await
        .expect("app-role probe, stranger");
    assert!(
        hidden.contains(&private_id),
        "an existing row the viewer cannot read must come back HIDDEN on the \
         app role. Empty here is the collapse this migration exists to close, \
         and both callers read empty as \"nothing is hidden\" — so the failure \
         would be uninformative, not conservative."
    );
    assert!(
        !hidden.contains(&public_id),
        "a public row is not hidden from anyone"
    );
    assert!(
        !hidden.contains(&absent_id),
        "an id naming NO row has no owner to protect and must not be reported — \
         reporting it would drop every event carrying an agent id or a \
         hard-deleted claim id"
    );
    assert_eq!(hidden.len(), 1, "exactly the private id, and nothing else");

    // ---- (2): the member. This is the property an existence-arm-only repair
    // fails, and it fails it SILENTLY and in the over-suppressing direction.
    let for_member = ClaimRepository::hidden_claim_ids(&app_pool, &member, &ids)
        .await
        .expect("app-role probe, member");
    assert!(
        for_member.is_empty(),
        "nothing is hidden from a member of the owning group, on an UNSTAMPED \
         app-role connection — which is the shape both call sites have. Without \
         this, a probe that reports every existing id passes every assertion \
         above, and production would silently drop a subscriber's own \
         group-visible events. Got: {for_member:?}"
    );

    // ---- GUC-INDEPENDENCE. Stamp the session coherently and assert the two
    // answers are unchanged. The repair puts both arms inside the definer frame,
    // so the viewer — not `epigraph_session_groups()` — is the only authority
    // either arm consults.
    sqlx::query("SELECT set_config('epigraph.group_ids', $1, false)")
        .bind(group.to_string())
        .execute(&app_pool)
        .await
        .expect("stamp epigraph.group_ids");
    assert_stamp_landed(&app_pool, group).await;

    let stamped_member = ClaimRepository::hidden_claim_ids(&app_pool, &member, &ids)
        .await
        .expect("app-role probe, member, stamped");
    let stamped_stranger = ClaimRepository::hidden_claim_ids(&app_pool, &stranger, &ids)
        .await
        .expect("app-role probe, stranger, stamped");
    assert!(
        stamped_member.is_empty(),
        "stamping must not change the member's answer; got {stamped_member:?}"
    );
    assert_eq!(
        stamped_stranger, hidden,
        "stamping the OWNING group must not make the private id readable by a \
         STRANGER. The viewer is the authority here, not the session GUC — and \
         a test that relied on the GUC instead would have passed on the unfixed \
         tree."
    );
}

// ===========================================================================
// PR-25 — the SQL twin of the existence probe, on a role a policy filters
// ===========================================================================

/// `EventRepository::list` must still suppress events on an `epigraph_app`
/// session with FORCE live.
///
/// # This is the ONLY instrument in the tree that discriminates
///
/// `list` decides "does this event name a claim that exists but this viewer
/// cannot read" as a set difference between an existence arm and a
/// viewer-filtered arm, in SQL. That is informative only while the two arms
/// have different authority. Before PR-25 both read `claims` directly, so on a
/// role `claims_tenancy` applies to they were filtered identically, the
/// conjunction became unsatisfiable, and **nothing was suppressed at all** —
/// fail-OPEN, and `events` then carried no RLS of its own, so this predicate was
/// the only tenancy control on that read path (538 adds the row policy). That was
/// `F-PR24-event-list-existence-arm-collapses-under-force`.
///
/// Nothing in the pre-existing suite could see it, and no `epigraph-db` test
/// called `EventRepository::list` at all. Every other exerciser —
/// `epigraph-mcp/tests/tenant_isolation_mcp.rs`' four `list_events_*` cases,
/// `epigraph-api/tests/tenant_isolation_http.rs`,
/// `epigraph-api/tests/events_unified_test.rs`,
/// `epigraph-mcp/tests/event_log_wiring_tests.rs` — runs on a pool connected as
/// the owning superuser, for whom no policy applies. Their answers are
/// identical before and after this repair. That structural insensitivity, not a
/// missing edge case, is why this test exists.
///
/// # Why an app-role POOL and not `fixture::as_role`
///
/// `list` takes a `&PgPool`; `as_role` hands back a `PoolConnection`.
/// Transcribing the SQL into this file would satisfy the words of the criterion
/// and not the criterion — the thing under test is the production function. So
/// this builds a one-connection pool whose `after_connect` issues
/// `SET SESSION AUTHORIZATION epigraph_app`, the shape
/// `security_event_log_writes_under_rls_on_the_app_role` and
/// `hidden_claim_ids_still_classifies_on_the_app_role_under_force` already
/// establish. `max_connections(1)` is load-bearing for the GUC arm at the end:
/// a session-level `set_config` only sticks if there is one connection.
///
/// # The four properties, and why the second and the calibration are not garnish
///
/// 1. an event naming an existing claim the viewer may NOT read is
///    **suppressed**;
/// 2. an event naming that same claim is **returned** to a MEMBER of the owning
///    group — this is the one an existence-arm-only repair fails, because the
///    viewer-filtered arm would still be narrowed by the policy to
///    `visibility = 'public'` on an unstamped connection whatever `$V` binds,
///    so a claim the member is entitled to read looks invisible and its event
///    is dropped. Over-suppression, the opposite failure;
/// 3. an event naming **no** uuid at all is returned (most events; `NOT EXISTS`
///    over an empty match set), and an event naming a uuid that matches **no**
///    row is returned — the deliberate survivor documented at
///    `EventRepository::list` and pinned by
///    `tenant_isolation_mcp.rs::list_events_keeps_an_event_whose_payload_uuid_names_no_claim`;
/// 4. **calibration** — the same fixture and the same viewer on the OWNER
///    connection still suppresses the private event. Without (4), a predicate
///    that suppressed nothing for an unrelated reason (a no-opped `OWNER TO`, a
///    lost `SELECT` grant on `claims`) satisfies every *positive* assertion
///    here, and property 1 is the only negative one.
///
/// # Stamped and unstamped arms
///
/// Since migration 538 the row policy on `events` judges the SESSION's groups
/// and the query's predicate judges the VIEWER; a row is returned only when both
/// admit it. So the test reads unstamped (the member's own private event is
/// withheld: fail closed) and stamped with the owning group (the member gets it,
/// a stranger's viewer still does not).
///
/// Assertions are by id membership, never by position or length: all four
/// events are inserted with `created_at = NOW()`, so `ORDER BY created_at DESC`
/// ties are not deterministic.
///
/// A `42501` here is a missing `GRANT EXECUTE` from 086, not a broken
/// predicate: `fixture::grant_app_privileges` grants schema, tables and
/// sequences and not functions.
#[sqlx::test(migrations = "../../migrations")]
async fn event_list_still_suppresses_on_the_app_role_under_force(pool: PgPool) {
    use epigraph_db::repos::EventRepository;
    use epigraph_db::Viewer;

    // `member` owns the private claim's group; `stranger` has a personal group
    // of its own and no membership in `member`'s.
    let (member_agent, group) = fixture::seed_agent_with_group(&pool, "pr25-member").await;
    let (stranger_agent, _stranger_group) =
        fixture::seed_agent_with_group(&pool, "pr25-stranger").await;

    let public_id = fixture::seed_public_claim(&pool, member_agent, "pr25 public claim").await;
    let private_id =
        fixture::seed_group_claim(&pool, member_agent, group, "pr25 private claim").await;
    let absent_id = Uuid::new_v4();

    // Every event carries the same `actor_id`, and every read below filters on
    // it. That isolates this fixture from any other row in `events` without
    // relying on `LIMIT` or on the `created_at` ordering.
    let ev_private = EventRepository::insert(
        &pool,
        "pr25.names_private",
        Some(member_agent),
        &serde_json::json!({ "claim_id": private_id }),
    )
    .await
    .expect("seed event naming the private claim");
    let ev_public = EventRepository::insert(
        &pool,
        "pr25.names_public",
        Some(member_agent),
        &serde_json::json!({ "claim_id": public_id }),
    )
    .await
    .expect("seed event naming the public claim");
    let ev_no_uuid = EventRepository::insert(
        &pool,
        "pr25.names_nothing",
        Some(member_agent),
        &serde_json::json!({ "note": "no identifier of any kind in this payload" }),
    )
    .await
    .expect("seed event naming no claim");
    let ev_absent = EventRepository::insert(
        &pool,
        "pr25.names_absent",
        Some(member_agent),
        &serde_json::json!({ "claim_id": absent_id }),
    )
    .await
    .expect("seed event naming an id that matches no row");

    // Viewers are resolved the way production resolves them. `Viewer::test_scoped`
    // is `#[cfg(test)]` on its definition and is not reachable from this crate's
    // integration tests; see `viewer_fixture.rs`'s module doc.
    let member = Viewer::resolve(&pool, member_agent)
        .await
        .expect("resolve member");
    let stranger = Viewer::resolve(&pool, stranger_agent)
        .await
        .expect("resolve stranger");
    assert!(
        member.group_bind().is_some_and(|g| g.contains(&group)),
        "the member viewer must actually carry the owning group, or property 2 \
         below is vacuous"
    );
    assert!(
        stranger.group_bind().is_some_and(|g| !g.contains(&group)),
        "the stranger viewer must NOT carry the owning group, or property 1 \
         below is vacuous"
    );

    async fn visible_ids(
        pool: &PgPool,
        viewer: &Viewer,
        actor: Uuid,
    ) -> std::collections::HashSet<Uuid> {
        EventRepository::list(pool, viewer, None, Some(actor), None, 100)
            .await
            .expect("EventRepository::list")
            .into_iter()
            .map(|row| row.id)
            .collect()
    }

    // ---- (4) CALIBRATION, on the owner connection, BEFORE the app-role arms.
    // If the private event is not suppressed here the fixture cannot detect a
    // suppression at all and every assertion after it would be meaningless.
    let owner_seen = visible_ids(&pool, &stranger, member_agent).await;
    assert!(
        !owner_seen.contains(&ev_private),
        "CALIBRATION: the owner connection must suppress the event naming a \
         group-private claim from a stranger. It does not, so the fixture — not \
         the predicate — is what the app-role assertions below would be \
         measuring."
    );
    assert!(
        owner_seen.contains(&ev_public)
            && owner_seen.contains(&ev_no_uuid)
            && owner_seen.contains(&ev_absent),
        "CALIBRATION: a public claim, no uuid at all, and a uuid naming no row \
         are all returned. Got: {owner_seen:?}"
    );

    fixture::grant_app_privileges(&pool, "epigraph_app").await;
    let url = fixture::database_url_for(&pool).await;
    let app_pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .after_connect(|conn, _| {
            Box::pin(async move {
                sqlx::query("SET SESSION AUTHORIZATION epigraph_app")
                    .execute(conn)
                    .await?;
                Ok(())
            })
        })
        .connect(&url)
        .await
        .expect("app-role pool");

    // The instrument is not vacuous: this session really is filtered.
    let visible_to_the_session: i64 =
        sqlx::query_scalar("SELECT count(*) FROM claims WHERE id = ANY($1)")
            .bind(&[public_id, private_id][..])
            .fetch_one(&app_pool)
            .await
            .expect("count under the app role");
    assert_eq!(
        visible_to_the_session, 1,
        "PREMISE: an unstamped epigraph_app session must see exactly the PUBLIC \
         one of the two seeded rows. Seeing both means FORCE is not in effect \
         (or the role is a bypass role) and the whole test is vacuous; seeing \
         neither means a grant is missing."
    );

    // ---- (1) and (3): the stranger.
    let seen = visible_ids(&app_pool, &stranger, member_agent).await;
    assert!(
        !seen.contains(&ev_private),
        "an event naming an existing claim this viewer cannot read must be \
         SUPPRESSED on the app role. Returning it is the collapse this repair \
         exists to close: both inner arms filtered identically, the conjunction \
         unsatisfiable, the outer EXISTS always false — fail-OPEN, and `events` \
         has no RLS behind it before 538. Got: {seen:?}"
    );
    assert!(
        seen.contains(&ev_public),
        "an event naming a public claim is returned to anyone"
    );
    assert!(
        seen.contains(&ev_no_uuid),
        "an event naming no uuid at all is returned — NOT EXISTS over an empty \
         match set"
    );
    assert!(
        seen.contains(&ev_absent),
        "an event naming a uuid that matches NO row is returned: there is no row \
         to classify and no owner to protect, and dropping it would make \
         `graph_snapshot`'s replay depend on referential integrity rather than \
         on visibility"
    );

    // ---- (2a): the member, UNSTAMPED. The row policy of 538 judges the
    // session, which belongs to no group, so the read fails closed: a caller
    // that forgets the stamp loses rows and never gains one.
    let unstamped_member = visible_ids(&app_pool, &member, member_agent).await;
    assert_eq!(
        unstamped_member, seen,
        "an unstamped session reads what a member of no group reads"
    );

    // ---- (2b): the member, on a session stamped with its groups, as every
    // reader runs. This is the property an existence-arm-only repair fails, and
    // it fails it SILENTLY and in the over-suppressing direction.
    sqlx::query("SELECT set_config('epigraph.group_ids', $1, false)")
        .bind(group.to_string())
        .execute(&app_pool)
        .await
        .expect("stamp epigraph.group_ids");
    assert_stamp_landed(&app_pool, group).await;
    let for_member = visible_ids(&app_pool, &member, member_agent).await;
    assert!(
        for_member.contains(&ev_private),
        "a member of the owning group must still RECEIVE the event naming its \
         own group-private claim. Without this, a predicate that suppresses \
         every event naming any existing claim passes every assertion above, \
         and production would silently drop a member's own group-visible \
         events. Got: {for_member:?}"
    );
    assert!(
        for_member.contains(&ev_public)
            && for_member.contains(&ev_no_uuid)
            && for_member.contains(&ev_absent),
        "the member sees the other three too. Got: {for_member:?}"
    );

    // ---- The query's own predicate still judges the VIEWER: the owning
    // group's stamp does not serve its rows to a stranger.
    let stamped_stranger = visible_ids(&app_pool, &stranger, member_agent).await;
    assert_eq!(
        stamped_stranger, seen,
        "stamping the OWNING group must not make the private claim's event \
         visible to a STRANGER: the query's own predicate consults the viewer, \
         not the session."
    );
}

// ===========================================================================
// R4 (2026-09-22) — the WRITE half of the unstamped-negative class.
//
// Everything above this header that asserts a refusal asserts either a READ
// refusal or a write refusal on `agents` — a tenancy-EXEMPT relation with a
// bespoke policy. Nothing asserted what a tier-A `WITH CHECK` does to an
// unstamped connection.
//
// That gap is reachable, and it is the shape §9.2 step 11d produces if it runs
// before the conversion tail of §2.1 is drained: once the application DSN is a
// role without BYPASSRLS, and while the request path still stamps nothing,
// `submit_claim` and `memorize` fail with
//
//     new row violates row-level security policy for table "reasoning_traces"
//
// AFTER the claim row has already committed, so each failure leaves a claim with
// no trace and no evidence. Deployment-state detail for the 2026-09-22 instance
// of this is held outside this public repository (in private operator notes);
// nothing below depends on
// it, because every assertion here is measured on the throwaway.
// ===========================================================================

/// SQLSTATE for an RLS `WITH CHECK` violation.
///
/// Asserted on the CODE and never on the message. PostgreSQL's wording for this
/// condition is not a stable interface, and a substring match on it would also
/// match `42501 permission denied for table …` — the missing-GRANT error this
/// file's `grant_app_privileges` calls exist to keep out of the assertion.
const INSUFFICIENT_PRIVILEGE: &str = "42501";

/// A 32-byte `content_hash`, which is what `claims_content_hash_length` requires.
/// Derived from a UUID so each seeded row is distinct without a hash dependency.
fn hash32(id: Uuid) -> Vec<u8> {
    id.as_bytes().iter().copied().cycle().take(32).collect()
}

/// `('public', <a real personal group>)` — the shape
/// `ClaimRepository::default_decl_for_author` produces, and therefore the shape
/// every MCP- and API-authored claim in production carries.
///
/// Neither fixture helper produces it: `seed_public_claim` owns the row to the
/// WORLD group (memberless by design, so in nobody's writable set) and
/// `seed_group_claim` sets `visibility = 'group'`. The row under test has to be
/// public AND owned by a group with live writable members, because that is the
/// only combination in which "the author may read it" and "the author may write
/// into it" are different questions — which is the whole of the asymmetry R4
/// turned on.
async fn insert_public_claim_owned_by(
    conn: &mut sqlx::PgConnection,
    agent: Uuid,
    group: Uuid,
    content: &str,
) -> Result<(), sqlx::Error> {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, \
                             is_current, visibility, owner_group_id) \
         VALUES ($1, $2, $3, 0.8, $4, true, 'public', $5)",
    )
    .bind(id)
    .bind(content)
    // `claims_content_hash_length` requires exactly 32 bytes; a UUID is 16.
    .bind(hash32(id))
    .bind(agent)
    .bind(group)
    .execute(&mut *conn)
    .await
    .map(|_| ())
}

/// One `reasoning_traces` row for `claim`, naming NEITHER tenancy column.
///
/// The omission is the production shape, not a shortcut:
/// `ReasoningTraceRepository::create`'s `INSERT` lists seven columns and neither
/// `visibility` nor `owner_group_id` is among them, because
/// `epigraph_derived_require_tenancy` (a `BEFORE INSERT` row trigger) and
/// migration 070 arm (c) derive both from the parent claim. So the values
/// `WITH CHECK` sees are the PARENT's, and the writer never gets to choose them
/// — which is why the repair has to be the session's GUCs and cannot be a
/// different bind at this call site.
async fn insert_trace_for(conn: &mut sqlx::PgConnection, claim: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO reasoning_traces (claim_id, reasoning_type, confidence, explanation) \
         VALUES ($1, 'deductive', 0.9, 'R4 regression probe')",
    )
    .bind(claim)
    .execute(&mut *conn)
    .await
    .map(|_| ())
}

fn is_rls_refusal(r: &Result<(), sqlx::Error>) -> bool {
    r.as_ref()
        .err()
        .and_then(sqlx::Error::as_database_error)
        .and_then(sqlx::error::DatabaseError::code)
        .as_deref()
        == Some(INSUFFICIENT_PRIVILEGE)
}

/// **R4.** A claim-derived write is refused on an UNSTAMPED app connection,
/// admitted on one stamped with the AUTHOR's groups, and refused again when the
/// writable set names a group that does not own the parent.
///
/// # This test asserts that the POLICY IS RIGHT and the WRITER IS WRONG
///
/// `reasoning_traces_tenancy`'s `USING` carries a `visibility = 'public'` arm and
/// its `WITH CHECK` does not. Read in isolation that asymmetry looks like the
/// defect, and "add the arm to `WITH CHECK`" looks like the fix. It is not.
/// Migration 077 §2 states the rule it is implementing — *"a public claim is
/// owned by its author's group, so publishing publicly is an ORDINARY write into
/// a group you can write to"* — and the same comment block names this exact
/// failure mode in the opposite direction: *"`FOR ALL USING (…)` alone silently
/// reuses USING as WITH CHECK, which is how the enterprise policy set
/// degenerated to a no-op for INSERT."* Widening `WITH CHECK` to match `USING`
/// would make every tier-A write policy in the series a no-op for INSERT, which
/// is the state 077 was written to leave behind.
///
/// So arm 1 below is a POSITIVE statement about the policy, not a
/// characterisation of a bug: a session that has proved no write authority must
/// not write. Anyone "repairing" R4 by relaxing the policy fails it.
///
/// # What actually has to change, and why it is not in this file
///
/// The session. `D-PR17-request-path-never-stamps-session-gucs` — see
/// `no_unscoped_pool.rs`, which counts the unconverted `state.db_pool` sites —
/// records that `ScopedPool::acquire_as` / `::begin_as` have no production caller
/// on the request path, so `epigraph_writable_groups()` is `{}` for every
/// statement the API and MCP servers issue. `epigraph-mcp` is not even in that
/// ratchet's scan root. Arm 3 is what the conversion has to make true; arm 4 is
/// what it must not break on the way.
///
/// # All four arms on ONE connection, deliberately
///
/// Same `session_user`, same GRANTs, same seeded rows, same instant. The only
/// variable across the arms is the GUC triple, so no arm can pass for an
/// unrelated reason — a missing privilege or an absent policy would fail arm 3 as
/// loudly as it would satisfy arm 1.
#[sqlx::test(migrations = "../../migrations")]
async fn an_unstamped_app_connection_cannot_write_a_claim_derived_row(pool: PgPool) {
    let (author, author_group) = fixture::seed_agent_with_group(&pool, "r4author").await;
    let (_stranger, stranger_group) = fixture::seed_agent_with_group(&pool, "r4stranger").await;
    // The parent claim, seeded on the superuser harness connection so the arms
    // below start from a row that exists. `('public', author_group)` for the
    // reason `insert_public_claim_owned_by`'s doc gives.
    let claim = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, \
                             is_current, visibility, owner_group_id) \
         VALUES ($1, 'R4 parent claim', $2, 0.8, $3, true, 'public', $4)",
    )
    .bind(claim)
    .bind(hash32(claim))
    .bind(author)
    .bind(author_group)
    .execute(&pool)
    .await
    .expect("seed the parent claim on the superuser harness connection");
    fixture::grant_app_privileges(&pool, "epigraph_app").await;

    // NON-VACUITY. Every assertion below is vacuous if the role under test
    // bypasses RLS; `privatization_authz.rs` makes the same check for the same
    // reason. It is not hypothetical here: a process pointed at a superuser DSN
    // holds BYPASSRLS, so the SAME build writes successfully on one transport and
    // is refused on another purely because the two transports were given
    // different DSNs. That looks exactly like a policy or an identity problem and
    // is neither, which is how this defect was first misdiagnosed.
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(&pool)
            .await
            .expect("read epigraph_app's rolbypassrls");
    assert!(
        !bypassrls,
        "epigraph_app holds BYPASSRLS, so no policy filters it and all four arms below are \
         vacuous. Fix the role, not this test."
    );

    let (unstamped_trace, unstamped_claim, stamped_trace, stamped_claim, foreign_trace) =
        fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
            // ARMS 1 and 2 — the deployed request path's steady state.
            set_gucs(&mut conn, "", "", "").await;
            let unstamped_trace = insert_trace_for(&mut conn, claim).await;
            let unstamped_claim =
                insert_public_claim_owned_by(&mut conn, author, author_group, "R4 unstamped").await;

            // ARM 3 — what a ScopedPool connection stamped from the AUTHOR's
            // viewer looks like. The AUTHOR's viewer, not the HTTP caller's:
            // `submit_claim` authors as `server.agent_id()`, so the row is owned
            // by the server agent's personal group and the caller's group set is
            // irrelevant to WITH CHECK.
            set_gucs(
                &mut conn,
                &author_group.to_string(),
                &author_group.to_string(),
                &author.to_string(),
            )
            .await;
            let stamped_trace = insert_trace_for(&mut conn, claim).await;
            let stamped_claim =
                insert_public_claim_owned_by(&mut conn, author, author_group, "R4 stamped").await;

            // ARM 4 — a real group, with a live writable member, that does not
            // own the parent claim.
            set_gucs(
                &mut conn,
                &author_group.to_string(),
                &stranger_group.to_string(),
                &author.to_string(),
            )
            .await;
            let foreign_trace = insert_trace_for(&mut conn, claim).await;

            (
                conn,
                (
                    unstamped_trace,
                    unstamped_claim,
                    stamped_trace,
                    stamped_claim,
                    foreign_trace,
                ),
            )
        })
        .await;

    assert!(
        is_rls_refusal(&unstamped_trace),
        "an app session with an EMPTY writable set inserted a reasoning_traces row. \
         `reasoning_traces_tenancy`'s WITH CHECK is the only thing standing between a \
         no-authority session and a write into somebody's group, and 077 §2 says in as many \
         words that publishing publicly is still an ordinary write into a group you can write \
         to. If this arm fails because WITH CHECK was widened to match USING, that is the \
         defect and not the repair. Got: {unstamped_trace:?}"
    );
    assert!(
        is_rls_refusal(&unstamped_claim),
        "THE SAME REFUSAL APPLIES TO `claims`, which is why a deployment in this state sees the \
         failure on the SECOND statement of the write sequence rather than the first. A \
         deployment can carry orphan PERMISSIVE `claims_privacy` / `evidence_privacy` / \
         `edges_privacy` policies that exist in no migration of this series; each is `FOR ALL \
         USING (…)` with no explicit WITH CHECK, so PostgreSQL reuses USING as the check, and \
         their USING is unconditionally true while the encryption tables are empty. Where they \
         are present they are the ONLY reason an unstamped claim INSERT succeeds — so dropping \
         them before the writer is converted widens the outage from one table to the whole \
         claims/evidence/edges write surface. Measured both ways on the throwaway; mutation (D) \
         in this commit's body is that replay. Got: {unstamped_claim:?}"
    );
    stamped_trace.expect(
        "CALIBRATION, and the acceptance line for the conversion: a session stamped with the \
         AUTHOR's own writable group must be able to write the trace of a claim that group \
         owns. A failure here means arms 1 and 2 are satisfied by a policy that refuses \
         everyone, which would prove nothing about tenancy at all.",
    );
    stamped_claim.expect(
        "CALIBRATION: the same stamped session must also write the claim itself, with no orphan \
         policy present. This is what makes the claims_privacy argument above a statement about \
         the SESSION rather than about the policy set.",
    );
    assert!(
        is_rls_refusal(&foreign_trace),
        "a session whose writable set names a real group that does NOT own the parent claim \
         still wrote into that claim's group. This is the half a repair must not trade away: \
         stamping the session must carry the author's authority, never confer authority the \
         author does not have. Got: {foreign_trace:?}"
    );
}
