//! The census of migration 126's elevated arms (elevation plan EL-7, §1.5),
//! read from the CATALOG, never from the migration text.
//!
//! Every table with row security sits in exactly ONE checked-in list below:
//! armed read + write refusal, armed read only, armed write refusal only, or
//! excluded with a reason. A new row-security table fails
//! `every_row_security_table_is_classified_exactly_once` until it is placed.
//! Each armed table carries exactly its elevated policies, each pinned by
//! name, command, PERMISSIVE vs RESTRICTIVE, role and expression text, so a
//! missing policy, a swapped kind, a `TO public` or a widened expression each
//! fail `every_armed_table_carries_exactly_its_elevated_policies`. What an
//! elevated session reads through the arm is pinned in `elevated_viewer.rs`.
//!
//! The lock plan (one table per committed `DO` block, a transaction-local
//! lock timeout, drop-before-create) is pinned here by running the file
//! itself: a rerun changes nothing, and a held lock on one table fails the
//! file there, leaves the tables before it armed, and a rerun finishes it.
//!
//! Each test names the mutation it was run against ("Verified to fail").

use sqlx::{Connection, Executor, PgPool};
use std::collections::{BTreeMap, BTreeSet};

/// The migration itself, run again by the lock tests exactly as sqlx runs it
/// (one simple-query message over the whole file).
const MIGRATION_126: &str = include_str!("../../../migrations/126_elevated_arms.sql");

/// Read arm + write refusal: the classes DESIGN 6.3 arms. `(table, class)`.
const ARMED_READ_WRITE: &[(&str, &str)] = &[
    ("agents", "T-AGENT"),
    ("challenges", "T-DER"),
    ("claim_cluster_membership", "T-DER"),
    // T-DER (migration 420, backlog 19eebcc5): a claim's per-space vectors
    // carry its tenancy, with 126's T-DER policy block.
    ("claim_embeddings", "T-DER"),
    // T-DER (migration 449, backlog 770e32e0): an evidence row's per-space
    // vectors carry its tenancy, with the same policy block.
    ("evidence_embeddings", "T-DER"),
    ("claim_clusters", "T-DER"),
    ("claim_frames", "T-DER"),
    ("claim_neighborhood_membership", "T-DER"),
    ("claim_signature_revocations", "T-DER"),
    ("claim_versions", "T-DER"),
    ("claims", "T-OWN"),
    ("contexts", "T-OWN"),
    ("ds_bayesian_divergence", "T-DER"),
    ("ds_combined_beliefs", "T-DER"),
    ("edges", "T-EDGE"),
    ("entity_mentions", "T-DER"),
    ("evidence", "T-OWN"),
    ("frames", "T-OWN"),
    ("group_memberships", "T-GROUP"),
    ("groups", "T-GROUP"),
    ("mass_functions", "T-DER"),
    ("perspectives", "T-OWN"),
    ("reasoning_traces", "T-DER"),
    ("recall_events", "T-OWN-PRIV"),
    ("triples", "T-DER"),
];

/// Read arm only (T-AUDIT): appended by definers and an allowlisted append
/// policy while the caller may be elevated, so a refusal would break the
/// trail. Neither grants the application an UPDATE or a DELETE.
const ARMED_READ_ONLY: &[(&str, &str)] = &[
    ("privatization_audit", "T-AUDIT"),
    ("security_events", "T-AUDIT"),
    // T-AUDIT (migration 538): the event log. Best-effort publishers append to it
    // on whatever session did the work, so a refusal would drop the record. What
    // elevation must not widen (another agent's `tool.invoked` rows) is a
    // restrictive policy of its own.
    ("events", "T-AUDIT"),
];

/// Write refusal only (T-DROP): retired machinery the application can still
/// write, so an elevated session must not; not a class DESIGN 6.3 widens, and
/// the encryption tables and `group_key_epochs` hold ciphertext and wrapped
/// key material.
const ARMED_REFUSE_ONLY: &[(&str, &str)] = &[
    ("claim_encryption", "T-DROP"),
    ("claim_version_encryption", "T-DROP"),
    ("communities", "T-DROP"),
    ("edge_encryption", "T-DROP"),
    ("evidence_encryption", "T-DROP"),
    ("experiment_entity_mentions", "T-DROP"),
    ("experiment_triples", "T-DROP"),
    ("group_key_epochs", "T-DROP"),
    // T-PLAN (migration 183, ruling R-74): workflow rows carry their plan's
    // tenancy; an elevated session reads them as its plain viewer does and
    // writes none.
    ("workflows", "T-PLAN"),
    // T-PLAN (migration 221, backlog 9928b61f): a workflow's outcome reports
    // inherit its row's tenancy; an elevated session reads them as its plain
    // viewer does and writes none.
    ("workflow_outcome_reports", "T-PLAN"),
    // T-PLAN (migration 240, backlog 88cf603b): a workflow's recorded runs
    // carry its tenancy; an elevated session reads them as its plain viewer
    // does and writes none.
    ("behavioral_executions", "T-PLAN"),
    // T-PLAN (migration 421, backlog 95c3f4fc): a provenance row carries its
    // record's tenancy; an elevated session reads it as its plain viewer does
    // and writes none, as for recorded runs.
    ("provenance_log", "T-PLAN"),
    // T-PLAN (migration 426, backlog 75d6dd3c): an experiment carries its
    // hypothesis's tenancy and a result its experiment's; an elevated session
    // reads them as its plain viewer does and writes none, as for recorded
    // runs.
    ("experiments", "T-PLAN"),
    ("experiment_results", "T-PLAN"),
    // T-PLAN (migration 471, backlog 915dc064): the record of what a resolution
    // claim settled carries that claim's tenancy; an elevated session reads it
    // as its plain viewer does and writes none.
    ("claim_resolutions", "T-PLAN"),
    // T-PLAN (migration 538): a lesson is read with its challenge and the claims
    // it names, whose own elevated arms its policy reads through; an elevated
    // session writes none.
    ("learning_events", "T-PLAN"),
    // T-PLAN (migration 472, backlog 75d6dd3c): an analysis carries the tenancy
    // of the claims it concludes on; an elevated session reads it as its plain
    // viewer does and writes none, as for experiments.
    ("analyses", "T-PLAN"),
    // T-PAPER (migration 246, backlog 34864fb5): a paper row carries its
    // ingest's tenancy; an elevated session reads it as its plain viewer does
    // and writes none, as for workflow rows.
    ("papers", "T-PAPER"),
    // T-SUBMIT (migration 380, backlog 7849aac6): a principal's own
    // packet-submit idempotency records; an elevated session reads them as its
    // plain viewer does and writes none.
    ("submit_idempotency_records", "T-SUBMIT"),
    // T-RUN (migration 425, backlog e85a6d5f): a principal's own workflow
    // runs; an elevated session reads them as its plain viewer does and
    // writes none.
    ("workflow_runs", "T-RUN"),
];

/// Tables armed by a migration AFTER 126, with the same policy shapes; listed
/// in the census arrays above like every other table.
const ARMED_AFTER_126: &[&str] = &[
    "workflows",
    "workflow_outcome_reports",
    "behavioral_executions",
    "papers",
    "submit_idempotency_records",
    "claim_embeddings",
    "provenance_log",
    "workflow_runs",
    "experiments",
    "experiment_results",
    "analyses",
    "evidence_embeddings",
    "claim_resolutions",
    "events",
    "learning_events",
];

/// No elevated policy, each for a reason. None grants the application a write
/// (`no_excluded_or_read_only_table_lets_the_application_write_unrefused`).
const EXCLUDED: &[(&str, &str)] = &[
    (
        "elevation_sessions",
        "the elevation record itself (125); read by epigraph_is_elevated()",
    ),
    ("elevation_tickets", "the elevation record itself (125)"),
    (
        "elevated_access",
        "the log of elevated reads (127): read by its subjects' admins and the audit reader, \
         written by the recorder definer while the caller IS elevated",
    ),
    (
        "pending_admin_acts",
        "the admin-act record itself (130): proposed by its definer while the caller IS \
         elevated, confirmed and consumed by definers",
    ),
    (
        "agent_prompt_blobs",
        "agent prompt files (161): written only by the attestor's registration definer, \
         read only through the prompt-history definer, which has its own admin arm",
    ),
    (
        "agent_prompt_snapshots",
        "agent prompt snapshots (161): written only by the attestor's registration definer, \
         read only through the prompt-history definer, which has its own admin arm",
    ),
    (
        "agent_prompt_snapshot_parts",
        "the parts of an agent prompt snapshot (459): written only by the attestor's \
         registration definer, read only through the prompt-history definers, which have their \
         own admin arm",
    ),
    (
        "agent_succession",
        "agent lineage (161): written only by the attestor's registration definer, read \
         only through the prompt-history definer, which has its own admin arm",
    ),
    (
        "group_role_bindings",
        "role-to-group bindings (165): maintenance-written governance, read only by the \
         derivation definers",
    ),
    (
        "role_agents",
        "role attachments (166): maintenance-written, read only through the role-agent \
         definers; an attachment confers no read and widens nothing",
    ),
    (
        "agent_scopes",
        "declared agent write scopes (356): maintenance-written through audited definers, \
         read only by maintenance and its definers; a scope only narrows a door, never widens it",
    ),
    (
        "admin_borrow_acts",
        "recorded claims:admin borrows (439): no application privilege on the table; written \
         only by the borrow's recorder definer and read only by the claims trigger, keyed on \
         the writing transaction",
    ),
    (
        "paper_ingest_records",
        "recorded paper ingest entries (366): no application privilege on the table; written \
         only by the walk's recorder definer (the walk refuses an elevated request) and read \
         only through the listing's reader definer, which applies its own paper and snapshot \
         gates",
    ),
    (
        "group_invitations",
        "team-group invitations (263): written only by the person-facing team-group \
         definers and read only through epigraph_my_group_invitations; the application role \
         holds SELECT and its policies admit no application row",
    ),
    ("person_authenticators", "passkey material (124)"),
    ("passkey_enrollments", "passkey enrollment state (124)"),
    (
        "role_assignments",
        "read by epigraph_is_elevated(); definer-written governance (123)",
    ),
    (
        "platform_roles",
        "read by epigraph_is_elevated(); a public catalog already (123)",
    ),
    (
        "operator_links",
        "read by epigraph_is_elevated(); definer-written (107)",
    ),
    ("instance_admins", "frozen legacy registry (123)"),
    (
        "evidence_visibility_pins",
        "definer-read, maintenance-written (110)",
    ),
    (
        "privatization_plans",
        "its admin read arm becomes elevated behind the admin-scope arming switch, later",
    ),
    (
        "privatization_plan_items",
        "its admin read arm becomes elevated behind the admin-scope arming switch, later",
    ),
    (
        "jobs",
        "bypass-only: the application reads and writes no row",
    ),
    (
        "rls_canary",
        "bypass-only boot canary: the application reads and writes no row",
    ),
    (
        "readable_set_epochs",
        "readable-set epochs (452): the application role holds SELECT only (every write is a \
         maintenance-owned definer trigger's), and no elevated read arm is added, so an elevated session reads only \
         what its tenancy admits",
    ),
    (
        "atlas_map_runs",
        "Atlas team maps (210): the application role holds SELECT only (the nightly writes on \
         the maintenance connection, the staleness epochs are written by a maintenance-owned \
         definer trigger), and no elevated read arm is added, so an elevated session reads only \
         what its tenancy admits",
    ),
    (
        "atlas_map_levels",
        "Atlas team maps (210): the application role holds SELECT only (the nightly writes on \
         the maintenance connection, the staleness epochs are written by a maintenance-owned \
         definer trigger), and no elevated read arm is added, so an elevated session reads only \
         what its tenancy admits",
    ),
    (
        "agent_identity_links",
        "agent identity links (371): written only through the two audited admin verbs, read \
         only through epigraph_agent_identity_links_of, which shows a link only where its \
         human is named to the session; a link confers no read and widens nothing",
    ),
    (
        "external_identifiers",
        "the external-identity crosswalk (423): the application role holds SELECT only (the \
         maintenance-owned sync trigger and maintenance write it), and its read policy is an \
         EXISTS on the record's own table under that table's row security, so an elevated \
         session reads exactly the rows whose records its elevated arms on claims, edges and \
         papers admit; no arm of its own is needed or added",
    ),
    (
        "experiment_entities",
        "the experiment entity registry (442): bypass-only, no application reader or writer; \
         the application role holds SELECT and its one policy admits no application row",
    ),
    (
        "tasks",
        "tasks (485): bypass-only, no application reader or writer; the application role holds \
         SELECT and its one policy admits no application row",
    ),
    (
        "source_artifacts",
        "source artifacts (537): bypass-only, no application writer; the application role holds \
         SELECT for the edge existence checks and its one policy admits no application row",
    ),
];

/// THE READ-PATH WRITE CENSUS (plan §1.5), checked in. An elevated READ breaks
/// if a read route or read tool writes, as a side effect, into a table the
/// elevated session may not write. Measured on the branch by a static scan:
/// (1) every `ScopedPool::read_as` / `acquire_as` site in `epigraph-api`
/// reaches only read repository calls; (2) no GET handler opens
/// `write_as` / `begin_as` / `begin_claim_write`; (3) the MCP read tools read
/// on the server's unstamped pool (never elevated); (4) the side-effect writes
/// that DO run while a request is elevated are listed here with how they stay
/// served. The scan follows no helper calls, so it is a heuristic; the
/// elevated-read tests through the real router and the MCP tool path
/// (`epigraph-api/tests/elevation_ceremony.rs`,
/// `epigraph-mcp/tests/elevated_request_viewer.rs`) are its measurement.
///
/// `(table, site, how it stays served while elevated)`. `allowed` = the
/// table carries no elevated refusal, so the write itself is admitted;
/// `unelevated` = the write runs on a connection stamped WITHOUT the
/// elevation (a detached task's scoped viewer, or a definer).
const READ_PATH_WRITES: &[(&str, &str, &str)] = &[
    (
        "recall_events",
        "MCP recall / recall_with_context audit (tools::recall::write_recall_audit)",
        "unelevated",
    ),
    (
        "security_events",
        "request-path audit appends (oauth / platform events)",
        "allowed",
    ),
    (
        "privatization_audit",
        "privatization read routes' audit appends",
        "allowed",
    ),
    (
        "elevated_access",
        "the per-access recorder (API response layer, MCP tool-call wrapper; definer 127)",
        "allowed",
    ),
];

/// The four STANDING admin read arms migration 129 rewrites so that, once the
/// admin-scope switch (128) is armed, they admit an elevated session instead of
/// a standing instance admin (plan EL-10). They read `epigraph_is_elevated()`
/// ONLY as the armed branch of `CASE WHEN epigraph_admin_scopes_armed()`, are
/// not elevated arms in 126's sense, and are pinned apart by
/// [`the_standing_admin_arms_read_elevation_only_through_the_switch`].
const SWITCH_ARMS: &[(&str, &str)] = &[
    ("security_events", "security_events_read"),
    ("privatization_audit", "privatization_audit_read"),
    ("privatization_plans", "privatization_plans_read"),
    ("privatization_plan_items", "privatization_plan_items_read"),
];

/// How the armed branch of a [`SWITCH_ARMS`] policy prints (whitespace
/// collapsed).
const SWITCH_BRANCH: &str = "CASE WHEN epigraph_admin_scopes_armed() THEN epigraph_is_elevated() \
                             ELSE epigraph_is_instance_admin(( SELECT epigraph_principal_id() AS \
                             epigraph_principal_id)) END";

const READ_ARM: &str = "( SELECT epigraph_is_elevated() AS epigraph_is_elevated)";
const REFUSAL: &str = "(NOT ( SELECT epigraph_is_elevated() AS epigraph_is_elevated))";

/// One expected or observed elevated policy: `(name, cmd, permissive, roles,
/// USING, WITH CHECK)`.
type Pol = (
    String,
    String,
    bool,
    Vec<String>,
    Option<String>,
    Option<String>,
);

/// One catalog row: `(table, name, cmd, permissive, roles, USING, WITH CHECK)`.
type PolRow = (
    String,
    String,
    String,
    bool,
    Vec<String>,
    Option<String>,
    Option<String>,
);

fn read_arm(t: &str) -> Pol {
    (
        format!("{t}_elevated_read"),
        "r".into(),
        true,
        vec!["epigraph_app".into()],
        Some(READ_ARM.into()),
        None,
    )
}

fn refusals(t: &str) -> Vec<Pol> {
    vec![
        (
            format!("{t}_elevated_no_insert"),
            "a".into(),
            false,
            vec!["epigraph_app".into()],
            None,
            Some(REFUSAL.into()),
        ),
        (
            format!("{t}_elevated_no_update"),
            "w".into(),
            false,
            vec!["epigraph_app".into()],
            Some(REFUSAL.into()),
            None,
        ),
        (
            format!("{t}_elevated_no_delete"),
            "d".into(),
            false,
            vec!["epigraph_app".into()],
            Some(REFUSAL.into()),
            None,
        ),
    ]
}

fn expected() -> BTreeMap<String, BTreeSet<Pol>> {
    let mut m: BTreeMap<String, BTreeSet<Pol>> = BTreeMap::new();
    for (t, _) in ARMED_READ_WRITE {
        let mut s: BTreeSet<Pol> = refusals(t).into_iter().collect();
        s.insert(read_arm(t));
        m.insert((*t).to_string(), s);
    }
    for (t, _) in ARMED_READ_ONLY {
        m.insert((*t).to_string(), [read_arm(t)].into_iter().collect());
    }
    for (t, _) in ARMED_REFUSE_ONLY {
        m.insert((*t).to_string(), refusals(t).into_iter().collect());
    }
    for (t, _) in EXCLUDED {
        m.insert((*t).to_string(), BTreeSet::new());
    }
    m
}

/// Every policy in `public` that names `epigraph_is_elevated` in either
/// expression, or whose name says it is an elevated policy, by table; the
/// [`SWITCH_ARMS`] aside.
async fn observed<'e, E: Executor<'e, Database = sqlx::Postgres>>(
    e: E,
) -> BTreeMap<String, BTreeSet<Pol>> {
    let switch_arms: Vec<String> = SWITCH_ARMS.iter().map(|(_, p)| (*p).to_string()).collect();
    let rows: Vec<PolRow> = sqlx::query_as(
        "SELECT c.relname::text, p.polname::text, p.polcmd::text, p.polpermissive, \
                ARRAY(SELECT CASE WHEN r = 0 THEN 'public' ELSE r::regrole::text END \
                        FROM unnest(p.polroles) r ORDER BY 1), \
                pg_get_expr(p.polqual, p.polrelid), pg_get_expr(p.polwithcheck, p.polrelid) \
           FROM pg_policy p JOIN pg_class c ON c.oid = p.polrelid \
          WHERE c.relnamespace = 'public'::regnamespace \
            AND p.polname <> ALL($1) \
            AND (p.polname LIKE '%\\_elevated\\_%' \
                 OR coalesce(pg_get_expr(p.polqual, p.polrelid), '') \
                    || coalesce(pg_get_expr(p.polwithcheck, p.polrelid), '') \
                    LIKE '%epigraph_is_elevated%')",
    )
    .bind(switch_arms)
    .fetch_all(e)
    .await
    .expect("the elevated policy catalog");
    let mut m: BTreeMap<String, BTreeSet<Pol>> = BTreeMap::new();
    for (t, name, cmd, permissive, roles, using, check) in rows {
        m.entry(t)
            .or_default()
            .insert((name, cmd, permissive, roles, using, check));
    }
    m
}

fn all_listed() -> Vec<&'static str> {
    ARMED_READ_WRITE
        .iter()
        .chain(ARMED_READ_ONLY)
        .chain(ARMED_REFUSE_ONLY)
        .chain(EXCLUDED)
        .map(|(t, _)| *t)
        .collect()
}

/// Every table in `public` with row security is in exactly one list, and
/// every listed table exists with row security.
///
/// Verified to fail with a list entry deleted (an unclassified table), with a
/// table listed twice, and with a new row-security table created in the test
/// database (unclassified).
#[sqlx::test(migrations = "../../migrations")]
async fn every_row_security_table_is_classified_exactly_once(pool: PgPool) {
    let catalog: BTreeSet<String> = sqlx::query_scalar(
        "SELECT relname::text FROM pg_class \
          WHERE relnamespace = 'public'::regnamespace AND relkind = 'r' AND relrowsecurity",
    )
    .fetch_all(&pool)
    .await
    .expect("row-security tables")
    .into_iter()
    .collect();
    assert!(
        catalog.len() >= 40,
        "CALIBRATION: the row-security set collapsed ({}), every assertion below is vacuous",
        catalog.len()
    );

    let listed = all_listed();
    let mut seen = BTreeSet::new();
    let twice: Vec<&str> = listed
        .iter()
        .copied()
        .filter(|t| !seen.insert(*t))
        .collect();
    assert!(
        twice.is_empty(),
        "listed in more than one census list (or twice in one): {twice:?}"
    );
    let listed: BTreeSet<String> = listed.into_iter().map(str::to_string).collect();
    let unclassified: Vec<&String> = catalog.difference(&listed).collect();
    assert!(
        unclassified.is_empty(),
        "row-security tables in no census list: {unclassified:?}. Place each in \
         migration 126's census (armed read + refusal, read only, refusal only, or \
         excluded with a reason), arm it in a migration if it is armed, and list it here."
    );
    let stale: Vec<&String> = listed.difference(&catalog).collect();
    assert!(
        stale.is_empty(),
        "listed but not a row-security table: {stale:?}"
    );
}

/// Each armed table carries EXACTLY its elevated policies (the read arm, the
/// three refusals, or both), each with its command, kind, role
/// (`epigraph_app` only: a definer runs as `epigraph_maintenance` and must
/// not meet them) and expression text; an excluded table carries none, and no
/// other policy anywhere reads `epigraph_is_elevated()`.
///
/// Verified to fail with a refusal dropped (missing), with the read arm
/// created RESTRICTIVE and a refusal PERMISSIVE (kind swapped), with a refusal
/// `TO public`, with the read arm's USING widened to `true`, and with an
/// excluded table (`role_assignments`) given a read arm.
#[sqlx::test(migrations = "../../migrations")]
async fn every_armed_table_carries_exactly_its_elevated_policies(pool: PgPool) {
    let want = expected();
    let got = observed(&pool).await;
    assert!(
        got.values().map(BTreeSet::len).sum::<usize>() >= 100,
        "CALIBRATION: migration 126's policies are absent; every assertion is vacuous"
    );
    let mut wrong = Vec::new();
    for (t, w) in &want {
        let g = got.get(t).cloned().unwrap_or_default();
        if &g != w {
            let missing: Vec<_> = w.difference(&g).collect();
            let extra: Vec<_> = g.difference(w).collect();
            wrong.push(format!("{t}: missing {missing:?}; unexpected {extra:?}"));
        }
    }
    for (t, g) in &got {
        if !want.contains_key(t) {
            wrong.push(format!("{t} (not a listed table): {g:?}"));
        }
    }
    assert!(
        wrong.is_empty(),
        "the elevated policies differ from the census:\n  {}",
        wrong.join("\n  ")
    );
}

/// The [`SWITCH_ARMS`] (migration 129) are the only other policies that read
/// `epigraph_is_elevated()`, and each reads it exactly once, as the ARMED
/// branch of the admin-scope switch with the standing instance-admin call as
/// the unarmed one; each stays a PERMISSIVE `SELECT` policy `TO PUBLIC` on its
/// table. So excluding them from [`observed`] hides no elevated arm.
///
/// Verified to fail with `security_events_read`'s CASE replaced by a bare
/// `epigraph_is_elevated()` (no switch), and with the CASE's branches swapped
/// (`privatization_plans_read`).
#[sqlx::test(migrations = "../../migrations")]
async fn the_standing_admin_arms_read_elevation_only_through_the_switch(pool: PgPool) {
    type SwitchArmRow = (String, String, String, bool, Vec<String>, Option<String>);
    let rows: Vec<SwitchArmRow> = sqlx::query_as(
        "SELECT c.relname::text, p.polname::text, p.polcmd::text, p.polpermissive, \
                ARRAY(SELECT CASE WHEN r = 0 THEN 'public' ELSE r::regrole::text END \
                        FROM unnest(p.polroles) r ORDER BY 1), \
                pg_get_expr(p.polqual, p.polrelid) \
           FROM pg_policy p JOIN pg_class c ON c.oid = p.polrelid \
          WHERE c.relnamespace = 'public'::regnamespace \
            AND p.polname = ANY($1)",
    )
    .bind(
        SWITCH_ARMS
            .iter()
            .map(|(_, p)| (*p).to_string())
            .collect::<Vec<_>>(),
    )
    .fetch_all(&pool)
    .await
    .expect("the switch arms");
    assert_eq!(
        rows.len(),
        SWITCH_ARMS.len(),
        "every switch arm exists: {rows:?}"
    );
    for (t, name, cmd, permissive, roles, qual) in rows {
        assert!(
            SWITCH_ARMS.contains(&(t.as_str(), name.as_str())),
            "{name} is on {t}, not where the census lists it"
        );
        assert_eq!(
            (cmd.as_str(), permissive, roles),
            ("r", true, vec!["public".to_string()]),
            "{name} stays a permissive SELECT policy TO PUBLIC"
        );
        let qual = qual.unwrap_or_default();
        let flat = qual.split_whitespace().collect::<Vec<_>>().join(" ");
        let want = SWITCH_BRANCH
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        assert_eq!(
            flat.matches("epigraph_is_elevated").count(),
            1,
            "{name} reads epigraph_is_elevated() exactly once: {flat}"
        );
        assert!(
            flat.contains(&want),
            "{name} reads elevation only as the armed branch of the switch: {flat}"
        );
    }
}

/// The privilege invariant behind the census: every row-security table on
/// which the APPLICATION holds INSERT, UPDATE or DELETE (table-level, or
/// UPDATE on any column, as `agents` has) refuses that write to an elevated
/// session, unless it is a T-AUDIT table (read only, by design) or a
/// bypass-only table (whose only policy admits no application row at all).
/// So an elevated session can write nothing an ordinary one could, except
/// the audit trail.
///
/// Verified to fail with a T-DROP table moved to the excluded list and its
/// refusals dropped (a writable table without refusal), and with an
/// application UPDATE granted on an excluded table.
#[sqlx::test(migrations = "../../migrations")]
async fn no_excluded_or_read_only_table_lets_the_application_write_unrefused(pool: PgPool) {
    let writable: Vec<(String, bool, bool, bool)> = sqlx::query_as(
        "SELECT c.relname::text, \
                has_table_privilege('epigraph_app', c.oid, 'INSERT'), \
                has_table_privilege('epigraph_app', c.oid, 'UPDATE') \
                  OR has_any_column_privilege('epigraph_app', c.oid, 'UPDATE'), \
                has_table_privilege('epigraph_app', c.oid, 'DELETE') \
           FROM pg_class c \
          WHERE c.relnamespace = 'public'::regnamespace AND c.relkind = 'r' \
            AND c.relrowsecurity",
    )
    .fetch_all(&pool)
    .await
    .expect("application privileges");
    let refused: BTreeSet<&str> = ARMED_READ_WRITE
        .iter()
        .chain(ARMED_REFUSE_ONLY)
        .map(|(t, _)| *t)
        .collect();
    let audit: BTreeSet<&str> = ARMED_READ_ONLY.iter().map(|(t, _)| *t).collect();
    const BYPASS_ONLY: &[&str] = &["jobs", "rls_canary"];
    let mut writable_count = 0;
    let mut unrefused = Vec::new();
    for (t, ins, upd, del) in &writable {
        if !(ins | upd | del) {
            continue;
        }
        writable_count += 1;
        if refused.contains(t.as_str()) {
            continue;
        }
        if audit.contains(t.as_str()) && !upd && !del {
            continue;
        }
        if BYPASS_ONLY.contains(&t.as_str()) {
            continue;
        }
        unrefused.push(format!("{t} (insert={ins}, update={upd}, delete={del})"));
    }
    assert!(
        writable_count >= 30,
        "CALIBRATION: the application-writable set collapsed ({writable_count})"
    );
    assert!(
        unrefused.is_empty(),
        "the application may write these row-security tables and an elevated session is \
         not refused: {unrefused:?}"
    );

    // The two bypass-only tables really are: their policies name no session
    // predicate beyond the two bypass helpers.
    for t in BYPASS_ONLY {
        let bodies: Vec<String> = sqlx::query_scalar(
            "SELECT coalesce(pg_get_expr(polqual, polrelid), '') || ' ' || \
                    coalesce(pg_get_expr(polwithcheck, polrelid), '') \
               FROM pg_policy WHERE polrelid = $1::regclass",
        )
        .bind(*t)
        .fetch_all(&pool)
        .await
        .expect("bypass-only bodies");
        assert!(!bodies.is_empty(), "{t} has a policy");
        for b in bodies {
            let rest = b
                .replace("( SELECT epigraph_bypass() AS epigraph_bypass)", "")
                .replace(
                    "( SELECT epigraph_definer_bypass() AS epigraph_definer_bypass)",
                    "",
                )
                .replace(['(', ')', ' '], "")
                .replace("OR", "");
            assert!(
                rest.is_empty(),
                "{t} is listed bypass-only but a policy admits more: {b}"
            );
        }
    }
}

/// The read-path write census is consistent with the catalog: an `allowed`
/// write lands on a table that carries no elevated refusal, an `unelevated`
/// one may land on a refused table (it does not run as the elevated viewer),
/// and every census table is classified.
///
/// Verified to fail with `security_events` given 126's refusals (an
/// `allowed` entry on a refused table).
#[sqlx::test(migrations = "../../migrations")]
async fn the_read_path_write_census_matches_the_catalog(pool: PgPool) {
    let got = observed(&pool).await;
    let listed: BTreeSet<&str> = all_listed().into_iter().collect();
    for (t, site, how) in READ_PATH_WRITES {
        assert!(listed.contains(t), "{t} ({site}) is not classified");
        let refuses = got
            .get(*t)
            .is_some_and(|s| s.iter().any(|p| !p.2 && p.0.contains("_elevated_no_")));
        match *how {
            "allowed" => assert!(
                !refuses,
                "{t}: {site} writes while the request is elevated, and the table refuses \
                 an elevated write"
            ),
            "unelevated" => {}
            other => panic!("{t}: unknown census decision {other}"),
        }
    }
}

// =====================================================================
// The lock plan, measured by running the file again
// =====================================================================

async fn lock_timeout(conn: &mut sqlx::PgConnection) -> String {
    sqlx::query_scalar("SELECT current_setting('lock_timeout')")
        .fetch_one(&mut *conn)
        .await
        .expect("lock_timeout")
}

/// Drop every elevated policy, as a stand-in for "126 not yet applied".
async fn disarm(conn: &mut sqlx::PgConnection) {
    sqlx::raw_sql(
        "DO $$ DECLARE r record; BEGIN \
           FOR r IN SELECT p.polname, c.relname FROM pg_policy p \
                      JOIN pg_class c ON c.oid = p.polrelid \
                     WHERE c.relnamespace = 'public'::regnamespace \
                       AND p.polname LIKE '%\\_elevated\\_%' LOOP \
             EXECUTE format('DROP POLICY %I ON public.%I', r.polname, r.relname); \
           END LOOP; END $$",
    )
    .execute(&mut *conn)
    .await
    .expect("disarm");
}

/// 126 names two harvester tables that migration 354 dropped, so its file
/// re-runs only where they exist: `docs/runbooks/354-undo.sql` recreates them
/// (in their pre-354 shape, 126's elevated policies included) before a rerun.
/// 370 re-states two of 354's bodies, so its undo runs first; the later
/// re-statements' undos run before that, newest first.
async fn restore_126_tables(pool: &PgPool) {
    // 545 edits bodies of 516, 482 and 479, and 544 re-states 482's, so their undos run
    // before those.
    for undo in [
        include_str!("../../../docs/runbooks/570-undo.sql"),
        include_str!("../../../docs/runbooks/569-undo.sql"),
        include_str!("../../../docs/runbooks/545-undo.sql"),
        include_str!("../../../docs/runbooks/544-undo.sql"),
    ] {
        sqlx::raw_sql(undo)
            .execute(pool)
            .await
            .expect("the undos of 545 and 544 apply at head");
    }
    // 517 re-states functions of 503, 476 and 406, so its undo runs next.
    let undo_517 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/517-undo.sql"),
    )
    .expect("517-undo.sql");
    sqlx::raw_sql(&undo_517)
        .execute(pool)
        .await
        .expect("the 517 undo applies at head");
    // 516 re-states 455's narrowing and calls 476's functions, so its undo runs
    // before theirs.
    let undo_516 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/516-undo.sql"),
    )
    .expect("516-undo.sql");
    sqlx::raw_sql(&undo_516)
        .execute(pool)
        .await
        .expect("the 516 undo applies at head");
    // 503 re-states 476's merge functions, so its undo runs next.
    let undo_503 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/503-undo.sql"),
    )
    .expect("503-undo.sql");
    sqlx::raw_sql(&undo_503)
        .execute(pool)
        .await
        .expect("the 503 undo applies at head");
    // 554 re-states 484's attach trigger, so its undo runs next.
    let undo_554 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/554-undo.sql"),
    )
    .expect("554-undo.sql");
    sqlx::raw_sql(&undo_554)
        .execute(pool)
        .await
        .expect("the 554 undo applies at head");
    // 484 re-states 479's attach trigger, so its undo runs next.
    let undo_484 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/484-undo.sql"),
    )
    .expect("484-undo.sql");
    sqlx::raw_sql(&undo_484)
        .execute(pool)
        .await
        .expect("the 484 undo applies at head");
    // 479 re-states 456's share, so its undo runs next.
    let undo_479 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/479-undo.sql"),
    )
    .expect("479-undo.sql");
    sqlx::raw_sql(&undo_479)
        .execute(pool)
        .await
        .expect("the 479 undo applies at head");
    // 476 re-states 406's paper step, so its undo runs next.
    let undo_476 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/476-undo.sql"),
    )
    .expect("476-undo.sql");
    sqlx::raw_sql(&undo_476)
        .execute(pool)
        .await
        .expect("the 476 undo applies at head");
    // 456 re-states 455's share, so its undo runs next.
    let undo_456 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/456-undo.sql"),
    )
    .expect("456-undo.sql");
    sqlx::raw_sql(&undo_456)
        .execute(pool)
        .await
        .expect("the 456 undo applies next");
    // 546 re-states 491's propagation, reads columns of 472 and 426, and reads
    // the hold 482's undo removes, so its undo runs before theirs.
    let undo_546 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/546-undo.sql"),
    )
    .expect("546-undo.sql");
    sqlx::raw_sql(&undo_546)
        .execute(pool)
        .await
        .expect("the 546 undo applies at head");
    // 482 re-states 413's edge tenancy and 455's publicize, so its undo runs
    // before theirs (its runbook's ORDER note).
    let undo_482 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/482-undo.sql"),
    )
    .expect("482-undo.sql");
    sqlx::raw_sql(&undo_482)
        .execute(pool)
        .await
        .expect("the 482 undo applies at head");
    // 455 re-states 430's share, 413's publicize and 396's narrow, so its undo
    // runs before theirs (its runbook's ORDER note).
    let undo_455 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/455-undo.sql"),
    )
    .expect("455-undo.sql");
    sqlx::raw_sql(&undo_455)
        .execute(pool)
        .await
        .expect("the 455 undo applies next");
    // 430 re-states 406's share (and 253's legacy re-own), and 406's undo
    // refuses a share body that is not 406's, so 430's undo runs next (its
    // runbook's ORDER note).
    let undo_430 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/430-undo.sql"),
    )
    .expect("430-undo.sql");
    sqlx::raw_sql(&undo_430)
        .execute(pool)
        .await
        .expect("the 430 undo applies next");
    // 494 re-states 426's stamp, 472's record oracle and 475's principal rule,
    // so its undo runs before theirs.
    let undo_494 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/494-undo.sql"),
    )
    .expect("494-undo.sql");
    sqlx::raw_sql(&undo_494)
        .execute(pool)
        .await
        .expect("the 494 undo applies at head");
    // 475 re-states 406's and 368's edge followers, and its triggers name columns
    // that 405's undo drops, so its undo runs before theirs and 470's.
    let undo_475 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/475-undo.sql"),
    )
    .expect("475-undo.sql");
    sqlx::raw_sql(&undo_475)
        .execute(pool)
        .await
        .expect("the 475 undo applies at head");
    // 472 re-states 426's `epigraph_node_tenancy` and 421's record oracle (the
    // analysis arms), whose bodies their undos check, so its undo runs first.
    let undo_472 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/472-undo.sql"),
    )
    .expect("472-undo.sql");
    sqlx::raw_sql(&undo_472)
        .execute(pool)
        .await
        .expect("the 472 undo applies at head");
    // 470's follow triggers name columns that 426's and 405's undos drop, so
    // 470's undo runs before theirs.
    let undo_470 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/470-undo.sql"),
    )
    .expect("470-undo.sql");
    sqlx::raw_sql(&undo_470)
        .execute(pool)
        .await
        .expect("the 470 undo applies at head");
    // 426 re-states 405's `epigraph_node_tenancy` (the experiment arms),
    // whose body 405's undo checks, so its undo runs before 405's.
    let undo_426 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/426-undo.sql"),
    )
    .expect("426-undo.sql");
    sqlx::raw_sql(&undo_426)
        .execute(pool)
        .await
        .expect("the 426 undo applies at head");
    // 457's INSERT trigger on `provenance_log` reads a column 421's undo drops,
    // so 457's undo runs before it.
    let undo_457 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/457-undo.sql"),
    )
    .expect("457-undo.sql");
    sqlx::raw_sql(&undo_457)
        .execute(pool)
        .await
        .expect("the 457 undo applies at head");
    // 519's INSERT trigger on `provenance_log` runs 421's append-only function,
    // which 421's undo drops, so 519's undo runs before it.
    let undo_519 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/519-undo.sql"),
    )
    .expect("519-undo.sql");
    sqlx::raw_sql(&undo_519)
        .execute(pool)
        .await
        .expect("the 519 undo applies at head");
    // 421's follow arm on `agents` names 405's `scope_group_id`, which 405's
    // undo drops, so 421's undo runs first.
    let undo_421 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/421-undo.sql"),
    )
    .expect("421-undo.sql");
    sqlx::raw_sql(&undo_421)
        .execute(pool)
        .await
        .expect("the 421 undo applies at head");
    // 449's `evidence_embeddings` references 420's `embedding_spaces`, which
    // 420's undo drops, so 449's undo runs first.
    let undo_449 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/449-undo.sql"),
    )
    .expect("449-undo.sql");
    sqlx::raw_sql(&undo_449)
        .execute(pool)
        .await
        .expect("the 449 undo applies at head");
    // 491 re-states 420's propagation, whose body 420's undo checks, so its
    // undo runs first.
    let undo_491 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/491-undo.sql"),
    )
    .expect("491-undo.sql");
    sqlx::raw_sql(&undo_491)
        .execute(pool)
        .await
        .expect("the 491 undo applies at head");
    // 420 re-states 405's propagation (the vector store in its derived
    // list), whose body 405's undo checks, so its undo runs first.
    let undo_420 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/420-undo.sql"),
    )
    .expect("420-undo.sql");
    sqlx::raw_sql(&undo_420)
        .execute(pool)
        .await
        .expect("the 420 undo applies at head");
    // 413 re-states publicize again (the source-owned edge rule) and is the
    // newest, so its undo runs before 406's.
    let undo_413 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/413-undo.sql"),
    )
    .expect("413-undo.sql");
    sqlx::raw_sql(&undo_413)
        .execute(pool)
        .await
        .expect("the 413 undo applies at head");
    // 406 re-states 370's publicize and share (the paper step), whose bodies
    // 370's undo checks, so its undo runs before 370's.
    let undo_406 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/406-undo.sql"),
    )
    .expect("406-undo.sql");
    sqlx::raw_sql(&undo_406)
        .execute(pool)
        .await
        .expect("the 406 undo applies at head");
    // 405 re-states 354's propagation (the agent arm), so its undo runs
    // before 354's.
    let undo_405 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/405-undo.sql"),
    )
    .expect("405-undo.sql");
    sqlx::raw_sql(&undo_405)
        .execute(pool)
        .await
        .expect("the 405 undo applies at head");
    let undo_370 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/370-undo.sql"),
    )
    .expect("370-undo.sql");
    sqlx::raw_sql(&undo_370)
        .execute(pool)
        .await
        .expect("the 370 undo applies at head");
    let undo = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/354-undo.sql"),
    )
    .expect("354-undo.sql");
    sqlx::raw_sql(&undo)
        .execute(pool)
        .await
        .expect("the 354 undo applies at head");
}

/// Running 126 again changes nothing: the same policies, the same bodies, and
/// the migrator connection's `lock_timeout` is what it was before (each
/// block's timeout is transaction-local).
///
/// Verified to fail with one block's `set_config(..., true)` made `false`
/// (the timeout outlives the file), and with a `DROP POLICY IF EXISTS`
/// removed (the rerun fails: the policy already exists).
#[sqlx::test(migrations = "../../migrations")]
async fn rerunning_126_changes_nothing(pool: PgPool) {
    restore_126_tables(&pool).await;
    let before = observed(&pool).await;
    let mut conn = pool.acquire().await.expect("a connection");
    let timeout_before = lock_timeout(&mut conn).await;
    sqlx::raw_sql(MIGRATION_126)
        .execute(&mut *conn)
        .await
        .expect("126 reruns cleanly");
    assert_eq!(
        lock_timeout(&mut conn).await,
        timeout_before,
        "the per-table lock timeout must not outlive the file on the migrator's connection"
    );
    assert_eq!(observed(&mut *conn).await, before, "a rerun is a no-op");
    // The census is head's, which has no harvester table.
    let before: BTreeMap<String, BTreeSet<Pol>> = before
        .into_iter()
        .filter(|(t, _)| !t.starts_with("harvester_"))
        .collect();
    // `restore_126_tables` runs 455's, 430's and 494's undos, which change no policy,
    // then 472's, which drops `analyses`'s policies, then
    // 426's, which drops the `experiments` and `experiment_results` policies,
    // then 421's, which drops `provenance_log`'s, 449's, which drops
    // `evidence_embeddings` with its policies, and 420's, which drops
    // `claim_embeddings` with its own; the rest of head's census holds.
    assert_eq!(
        before,
        expected()
            .into_iter()
            .filter(|(t, s)| {
                !s.is_empty()
                    && !matches!(
                        t.as_str(),
                        "claim_embeddings"
                            | "provenance_log"
                            | "analyses"
                            | "experiments"
                            | "experiment_results"
                            | "evidence_embeddings"
                    )
            })
            .collect()
    );
}

/// A held lock on ONE table fails the file at that table within its lock
/// timeout; the tables committed before it stay armed, the table and those
/// after it are not, the migrator connection keeps its own `lock_timeout`;
/// and once the lock is released a rerun arms everything.
///
/// The held lock is `ACCESS SHARE` (any reader's), which `CREATE POLICY`'s
/// ACCESS EXCLUSIVE waits for.
///
/// Verified to fail with the `COMMIT;` after `claim_versions` removed (its
/// block and the ones before it back to the previous COMMIT roll back with
/// the failure, so `claim_versions` is not armed) and with one block's lock
/// timeout removed (the file waits for the lock: the 20 s bound fires).
#[sqlx::test(migrations = "../../migrations")]
async fn a_held_lock_fails_one_table_and_a_rerun_resumes(pool: PgPool) {
    restore_126_tables(&pool).await;
    let full = observed(&pool).await;
    let url = {
        let db: String = sqlx::query_scalar("SELECT current_database()")
            .fetch_one(&pool)
            .await
            .expect("db");
        let base = std::env::var("DATABASE_URL").expect("DATABASE_URL");
        let (head, _) = base.rsplit_once('/').expect("a database url");
        format!("{head}/{db}")
    };
    let mut migrator = sqlx::PgConnection::connect(&url).await.expect("migrator");
    let mut holder = sqlx::PgConnection::connect(&url).await.expect("holder");
    disarm(&mut migrator).await;
    assert!(
        observed(&mut migrator).await.is_empty(),
        "CALIBRATION: disarmed"
    );
    let timeout_before = lock_timeout(&mut migrator).await;

    holder
        .execute("BEGIN; LOCK TABLE public.claims IN ACCESS SHARE MODE")
        .await
        .expect("hold a reader's lock on claims");
    let started = std::time::Instant::now();
    let failed = tokio::time::timeout(
        std::time::Duration::from_secs(20),
        sqlx::raw_sql(MIGRATION_126).execute(&mut migrator),
    )
    .await
    .expect("the file must fail within its lock timeout, not wait for the lock");
    let elapsed = started.elapsed();
    let err = failed.expect_err("126 must fail on the locked table");
    let code = err
        .as_database_error()
        .and_then(|d| d.code())
        .map(|c| c.to_string());
    assert_eq!(code.as_deref(), Some("55P03"), "lock_not_available: {err}");
    assert!(
        elapsed >= std::time::Duration::from_secs(2),
        "the lock timeout waited ({elapsed:?})"
    );
    assert_eq!(
        lock_timeout(&mut migrator).await,
        timeout_before,
        "the failed block's lock timeout did not outlive it"
    );

    let partial = observed(&mut migrator).await;
    let armed: BTreeSet<&str> = partial.keys().map(String::as_str).collect();
    let before_claims: BTreeSet<&str> = [
        "agents",
        "challenges",
        "claim_cluster_membership",
        "claim_clusters",
        "claim_frames",
        "claim_neighborhood_membership",
        "claim_signature_revocations",
        "claim_versions",
    ]
    .into_iter()
    .collect();
    assert_eq!(
        armed, before_claims,
        "exactly the tables committed before the locked one are armed"
    );
    for t in &before_claims {
        assert_eq!(partial.get(*t), full.get(*t), "{t} is armed completely");
    }

    holder.execute("ROLLBACK").await.expect("release");
    sqlx::raw_sql(MIGRATION_126)
        .execute(&mut migrator)
        .await
        .expect("the rerun finishes");
    // 126 re-arms what 126 arms; a table armed by a LATER migration (which
    // `disarm` also cleared) is not 126's to restore.
    let full_126: BTreeMap<String, BTreeSet<Pol>> = full
        .into_iter()
        .filter(|(t, _)| !ARMED_AFTER_126.contains(&t.as_str()))
        .collect();
    assert_eq!(observed(&mut migrator).await, full_126, "the rerun resumed");
}

// =====================================================================
// The undo
// =====================================================================

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

fn up_to(max: i64) -> sqlx::migrate::Migrator {
    sqlx::migrate::Migrator {
        migrations: std::borrow::Cow::Owned(
            MIGRATOR
                .migrations
                .iter()
                .filter(|m| m.version <= max)
                .cloned()
                .collect(),
        ),
        ignore_missing: false,
        locking: true,
        no_tx: false,
    }
}

/// Run `migrator` on one connection and reset it: 001's pg_dump header leaves
/// session-level SETs behind.
async fn migrate(pool: &PgPool, migrator: &sqlx::migrate::Migrator) {
    let mut conn = pool.acquire().await.expect("acquire");
    migrator.run(&mut *conn).await.expect("migrate");
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
}

/// Every policy in `public`, by table and name, with its kind, command,
/// roles and both expressions.
async fn policies(pool: &PgPool) -> BTreeSet<String> {
    sqlx::query_scalar(
        "SELECT c.relname || '.' || p.polname || ' ' || p.polcmd::text || ' ' || \
                p.polpermissive::text || ' ' || p.polroles::regrole[]::text || ' ' || \
                coalesce(pg_get_expr(p.polqual, p.polrelid), '-') || ' ' || \
                coalesce(pg_get_expr(p.polwithcheck, p.polrelid), '-') \
           FROM pg_policy p JOIN pg_class c ON c.oid = p.polrelid \
          WHERE c.relnamespace = 'public'::regnamespace",
    )
    .fetch_all(pool)
    .await
    .expect("policies")
    .into_iter()
    .collect()
}

fn runbook(name: &str) -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../docs/runbooks")
            .join(name),
    )
    .unwrap_or_else(|e| panic!("{name}: {e}"))
}

/// `docs/runbooks/126-undo.sql`, applied to a database that went 125 -> 126,
/// returns its policy set exactly to the same database's at 125; a rerun is a
/// no-op; and 125's undo, which refuses while any policy reads
/// `epigraph_is_elevated()`, then applies (the deploy order: 126-undo BEFORE
/// 125-undo). Cut at 126, not head, so a later migration cannot break it.
///
/// Verified to fail with one table's DROP of its read arm removed from the
/// undo (the policy is left behind, and 125-undo refuses).
#[sqlx::test(migrations = false)]
async fn the_undo_returns_the_policies_to_125_and_unblocks_its_undo(pool: PgPool) {
    migrate(&pool, &up_to(125)).await;
    let at_125 = policies(&pool).await;
    migrate(&pool, &up_to(126)).await;
    assert_ne!(
        policies(&pool).await,
        at_125,
        "CALIBRATION: 126 changed the policy set"
    );

    let undo = runbook("126-undo.sql");
    sqlx::raw_sql(&undo)
        .execute(&pool)
        .await
        .expect("the undo applies");
    let after = policies(&pool).await;
    let left: Vec<&String> = after.difference(&at_125).collect();
    let lost: Vec<&String> = at_125.difference(&after).collect();
    assert!(
        left.is_empty() && lost.is_empty(),
        "the policies are not 125's after the undo; left behind: {left:?}; lost: {lost:?}"
    );
    sqlx::raw_sql(&undo)
        .execute(&pool)
        .await
        .expect("the undo reruns");
    assert_eq!(policies(&pool).await, at_125, "a rerun is a no-op");

    sqlx::raw_sql(&runbook("125-undo.sql"))
        .execute(&pool)
        .await
        .expect("125-undo applies once 126 is undone");
}
