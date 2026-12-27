//! Migration 475 (backlog 34864fb5): when an author node may be given to a
//! group, and what happens to its edges.
//!
//! * `AGN01`: a principal is never given to a group, whatever its key kind.
//! * `AGN02`: nor is a node that something outside the group names; a move
//!   between groups needs the act that names it.
//! * An admitted narrowing hides the node and its edges in the same statement.
//! * A paper or a workflow that moves keeps the author's group on the edge.
//! * An edge declared private to a node's group outlives the node's widening
//!   (migration 450's rule, on an author node).
//! * `docs/runbooks/475-undo.sql`.
//!
//! The writes run as `epigraph_maintenance` (no superuser, row security on),
//! the reads as `epigraph_app` with a stamped session.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::repos::privatization::PrivatizationRepository;
use epigraph_db::visibility::Viewer;
use epigraph_db::AgentRepository;
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

const WORLD: Uuid = Uuid::nil();
/// The reserved memberless group (migration 062) a held edge names.
const NOBODY: Uuid = Uuid::from_u128(0xdead);

type Tuple = (Uuid, String, Option<Uuid>);

fn t(owner: Uuid, co: Option<Uuid>) -> Tuple {
    (owner, "group".to_string(), co)
}

fn key(name: &str) -> Vec<u8> {
    epigraph_crypto::did_key::did_key_for_author(None, name)
        .1
        .to_vec()
}

/// A public author node, made by the call the document ingest makes.
async fn author(pool: &PgPool, name: &str) -> Uuid {
    let mut conn = pool.acquire().await.expect("acquire");
    let agent = epigraph_core::Agent::new(
        key(name).try_into().expect("32 bytes"),
        Some(name.to_string()),
    );
    AgentRepository::create_seed_derived_conn(&mut conn, &agent)
        .await
        .expect("a public author node")
        .id
        .into()
}

async fn paper(pool: &PgPool, vis: &str, owner: Uuid) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO papers (doi, title, visibility, owner_group_id) \
         VALUES ($1, 'A Synthetic Preprint', $2, $3) RETURNING id",
    )
    .bind(format!("10.5555/{}", Uuid::new_v4()))
    .bind(vis)
    .bind(owner)
    .fetch_one(pool)
    .await
    .expect("paper")
}

async fn workflow(pool: &PgPool, owner: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO workflows (id, canonical_name, goal, generation, metadata, visibility, \
                                owner_group_id) \
         VALUES ($1, $2, 'a goal', 0, '{}'::jsonb, 'group', $3)",
    )
    .bind(id)
    .bind(format!("wf-{id}"))
    .bind(owner)
    .execute(pool)
    .await
    .expect("workflow");
    id
}

async fn edge(pool: &PgPool, src: (Uuid, &str), tgt: (Uuid, &str), relationship: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, $2, $3, $4, $5) RETURNING id",
    )
    .bind(src.0)
    .bind(src.1)
    .bind(tgt.0)
    .bind(tgt.1)
    .bind(relationship)
    .fetch_one(pool)
    .await
    .expect("edge")
}

async fn declared(
    pool: &PgPool,
    node: Uuid,
    target: (Uuid, &str),
    owner: Uuid,
    co: Option<Uuid>,
) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            visibility, owner_group_id, co_owner_group_id) \
         VALUES ($1, 'agent', $2, $3, 'authored', 'group', $4, $5) RETURNING id",
    )
    .bind(node)
    .bind(target.0)
    .bind(target.1)
    .bind(owner)
    .bind(co)
    .fetch_one(pool)
    .await
    .expect("a declared edge")
}

async fn tuple(pool: &PgPool, edge: Uuid) -> Tuple {
    sqlx::query_as(
        "SELECT owner_group_id, visibility::text, co_owner_group_id FROM edges WHERE id = $1",
    )
    .bind(edge)
    .fetch_one(pool)
    .await
    .expect("edge tuple")
}

async fn scope_of(pool: &PgPool, node: Uuid) -> Option<Uuid> {
    sqlx::query_scalar("SELECT scope_group_id FROM agents WHERE id = $1")
        .bind(node)
        .fetch_one(pool)
        .await
        .expect("scope")
}

/// `epigraph.author_widening_act` names this transaction and `node`.
async fn declare_act(conn: &mut PgConnection, node: Uuid) {
    sqlx::query(
        "SELECT set_config('epigraph.author_widening_act', \
                           pg_current_xact_id()::text || ':' || $1::text, true)",
    )
    .bind(node.to_string())
    .execute(&mut *conn)
    .await
    .expect("declare the act");
}

async fn set_scope(
    conn: &mut PgConnection,
    node: Uuid,
    group: Option<Uuid>,
) -> Result<u64, (String, String)> {
    sqlx::query(
        "UPDATE agents SET scope_group_id = $2, \
                scoped_name_key = CASE WHEN $2::uuid IS NULL THEN NULL \
                                       ELSE sha256(convert_to(id::text, 'UTF8')) END \
          WHERE id = $1",
    )
    .bind(node)
    .bind(group)
    .execute(&mut *conn)
    .await
    .map(|r| r.rows_affected())
    .map_err(|e| {
        let db = e.as_database_error().expect("a database refusal");
        (
            db.code().map(|c| c.to_string()).unwrap_or_default(),
            db.message().to_string(),
        )
    })
}

/// Give `node` to `group` on a maintenance session, in one transaction; `act`
/// declares the widening act first.
async fn re_scope(
    pool: &PgPool,
    node: Uuid,
    group: Option<Uuid>,
    act: bool,
) -> Result<(), (String, String)> {
    fixture::as_role(pool, "epigraph_maintenance", |mut conn| async move {
        use sqlx::Connection;
        let mut tx = conn.begin().await.expect("begin");
        if act {
            declare_act(&mut tx, node).await;
        }
        let r = set_scope(&mut tx, node, group).await;
        match &r {
            Ok(n) => {
                assert_eq!(*n, 1, "the maintenance role reaches the row");
                tx.commit().await.expect("commit");
            }
            Err(_) => tx.rollback().await.expect("rollback"),
        }
        (conn, r.map(|_| ()))
    })
    .await
}

#[track_caller]
fn assert_refused(r: Result<(), (String, String)>, code: &str) -> String {
    let (state, message) = r.expect_err("the narrowing must be refused");
    assert_eq!(state, "42501", "{message}");
    assert!(message.starts_with(&format!("{code}: ")), "{message}");
    assert!(message.contains("nothing was changed"), "{message}");
    message
}

/// Whether a session of `agent` on the application role reads row `id` of
/// `table`.
async fn reads(pool: &PgPool, agent: Uuid, table: &str, id: Uuid) -> bool {
    let v = Viewer::resolve(pool, agent).await.expect("viewer");
    let groups = v
        .group_bind()
        .expect("scoped viewer")
        .iter()
        .map(Uuid::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let sql = format!("SELECT count(*) FROM {table} WHERE id = $1");
    fixture::as_role(pool, "epigraph_app", |mut conn| async move {
        sqlx::query(
            "SELECT set_config('epigraph.group_ids', $1, false), \
                    set_config('epigraph.writable_group_ids', '', false), \
                    set_config('epigraph.principal_id', $2, false)",
        )
        .bind(&groups)
        .bind(agent.to_string())
        .execute(&mut *conn)
        .await
        .expect("stamp");
        let n: i64 = sqlx::query_scalar(&sql)
            .bind(id)
            .fetch_one(&mut *conn)
            .await
            .expect("read");
        (conn, n == 1)
    })
    .await
}

// =====================================================================
// 1. A paper or a workflow that moves keeps the author's group
// =====================================================================

/// The node is g's; the paper goes from g to h. Before 475 the re-meet read
/// the node as public and gave the edge to h alone, so h's members read which
/// of g's author nodes wrote it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_moved_paper_or_workflow_keeps_the_authors_group_on_the_edge(pool: PgPool) {
    let (_, g) = fixture::seed_agent_with_group(&pool, "move-g").await;
    let (hh, h) = fixture::seed_agent_with_group(&pool, "move-h").await;
    let node: Uuid = {
        let mut conn = pool.acquire().await.expect("acquire");
        let k: [u8; 32] = key("Osric Fennimore").try_into().expect("32 bytes");
        AgentRepository::create_group_author_conn(&mut conn, g, &k, "Osric Fennimore")
            .await
            .expect("g's author node")
    };
    let doc = paper(&pool, "group", g).await;
    let plan = workflow(&pool, g).await;
    let wrote = edge(&pool, (node, "agent"), (doc, "paper"), "authored").await;
    let planned = edge(&pool, (node, "agent"), (plan, "workflow"), "AUTHORED").await;
    for e in [wrote, planned] {
        assert_eq!(tuple(&pool, e).await, t(g, None), "fixture");
    }
    fixture::as_role(&pool, "epigraph_maintenance", |mut conn| async move {
        use sqlx::Connection;
        let mut tx = conn.begin().await.expect("begin");
        sqlx::query(
            "SELECT set_config('epigraph.paper_widening_act', \
                               pg_current_xact_id()::text || ':' || $1::text, true)",
        )
        .bind(doc.to_string())
        .execute(&mut *tx)
        .await
        .expect("406's act");
        for (table, id) in [("papers", doc), ("workflows", plan)] {
            let n = sqlx::query(&format!(
                "UPDATE {table} SET owner_group_id = $2 WHERE id = $1"
            ))
            .bind(id)
            .bind(h)
            .execute(&mut *tx)
            .await
            .expect("move")
            .rows_affected();
            assert_eq!(n, 1, "{table}");
        }
        tx.commit().await.expect("commit");
        (conn, ())
    })
    .await;
    assert_eq!(tuple(&pool, wrote).await, t(g, Some(h)), "the paper's edge");
    assert_eq!(
        tuple(&pool, planned).await,
        t(g, Some(h)),
        "the workflow's edge"
    );
    assert!(
        !reads(&pool, hh, "agents", node).await,
        "h's member does not read g's node, so the edge must keep g"
    );
    for e in [wrote, planned] {
        assert!(
            !reads(&pool, hh, "edges", e).await,
            "nor an edge that names it"
        );
    }
}

// =====================================================================
// 2. AGN01: a principal
// =====================================================================

/// Every place a principal shows, as `(table, column)`.
const PRINCIPAL_ARMS: &[(&str, &str)] = &[
    ("system_agents", "agent_id"),
    ("oauth_clients", "agent_id"),
    ("human_operators", "agent_id"),
    ("operator_links", "agent_id"),
    ("operator_links", "operator_id"),
    ("author_binding_clients", "agent_id"),
    ("author_binding_clients", "operator_id"),
    ("group_memberships", "agent_id"),
    ("platform_roles", "role_node_id"),
    ("role_assignments", "holder_person_id"),
    ("role_assignments", "granted_by"),
    ("role_agents", "agent_id"),
    ("instance_admins", "agent_id"),
    ("agent_keys", "agent_id"),
    ("agent_scopes", "agent_id"),
    ("agent_prompt_snapshots", "agent_id"),
    ("agent_succession", "child_agent_id"),
    ("agent_succession", "parent_agent_id"),
    ("person_authenticators", "person_agent_id"),
    ("agent_identity_links", "human_agent_id"),
    ("claims", "agent_id"),
    ("claims", "signer_id"),
    ("evidence", "signer_id"),
    ("edges", "signer_id"),
    ("claim_encryption", "pre_seal_signer_id"),
    ("evidence_encryption", "pre_seal_signer_id"),
    ("claim_signature_revocations", "previous_signer_id"),
    ("claim_signature_revocations", "revoked_by"),
    ("mass_functions", "source_agent_id"),
    ("challenges", "challenger_id"),
    ("challenges", "resolved_by"),
    ("analyses", "agent_id"),
    ("experiments", "created_by"),
    ("experiments", "controller_agent_id"),
    ("experiments", "revision_signer_id"),
    ("perspectives", "owner_agent_id"),
    ("paper_ingest_records", "ingested_by"),
    ("paper_ingest_records", "human_id"),
    ("workflow_executions", "created_by"),
    ("agent_identity_links", "approved_by"),
    ("agent_identity_links", "revoked_by"),
    ("agent_keys", "revoked_by"),
    ("group_invitations", "invited_by"),
    ("group_invitations", "invitee_agent_id"),
    ("groups", "created_by_agent_id"),
    ("person_team_groups", "created_by"),
    ("instance_admins", "granted_by"),
    ("passkey_enrollments", "person_agent_id"),
    ("team_authority_readers", "agent_id"),
    ("elevated_access", "person_agent_id"),
    ("elevation_sessions", "person_agent_id"),
    ("elevation_tickets", "person_agent_id"),
    ("pending_admin_acts", "proposed_by"),
    ("admin_borrow_acts", "caller"),
    ("admin_borrow_acts", "server_agent"),
    ("claim_versions", "created_by"),
    ("claims", "retired_by"),
    ("claims", "candidate_decided_by"),
    ("edges", "candidate_decided_by"),
    ("match_candidates", "decided_by"),
    ("claim_withdrawals", "retired_by"),
    ("claim_withdrawals", "reverted_by"),
    ("mass_functions", "retracted_by"),
    ("evidence_visibility_pins", "pinned_by"),
    ("privatization_plans", "created_by"),
    ("privatization_plans", "approved_by"),
    ("privatization_plans", "dispatched_by"),
    ("privatization_audit", "actor_agent_id"),
    ("paper_correction_audit", "principal_id"),
    ("paper_merges", "principal_id"),
    ("workflow_outcome_reports", "reporter_id"),
    ("bug_report_intake_marks", "reporter_id"),
    ("activities", "agent_id"),
    ("agent_spans", "agent_id"),
    ("agent_spans", "user_id"),
    ("agent_state_history", "agent_id"),
    ("agent_state_history", "changed_by"),
    ("agent_capabilities", "agent_id"),
    ("recall_events", "agent_id"),
    ("security_events", "agent_id"),
    ("source_artifacts", "agent_id"),
    ("tasks", "assigned_agent"),
    ("webhook_subscriptions", "agent_id"),
];

/// Foreign keys to `agents` that show no principal; 475's header has the reason
/// for each it lists.
const NOT_COUNTED: &[(&str, &str)] = &[
    ("agent_identity_links", "ingest_agent_id"),
    ("agents", "parent_agent_id"),
    ("events", "actor_id"),
    // 476: the node that was merged or kept apart, not an act of it (its header,
    // section 5).
    ("agent_merges", "merged_agent_id"),
    ("agent_merges", "merged_into"),
    ("agent_kept_distinct", "agent_low"),
    ("agent_kept_distinct", "agent_high"),
];

/// Every foreign key to `agents` is read by the rule or is in [`NOT_COUNTED`].
/// A new one fails here: add it to `epigraph_agent_principal_reason` (in a new
/// migration) or to the list, with its reason.
#[sqlx::test(migrations = "../../migrations")]
async fn every_foreign_key_to_agents_is_counted_or_listed(pool: PgPool) {
    let keys: Vec<(String, String)> = sqlx::query_as(
        "SELECT c.conrelid::regclass::text, a.attname::text \
           FROM pg_constraint c \
           JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = ANY (c.conkey) \
          WHERE c.contype = 'f' AND c.confrelid = 'public.agents'::regclass",
    )
    .fetch_all(&pool)
    .await
    .expect("foreign keys");
    let listed = |t: &str, c: &str, list: &[(&str, &str)]| list.contains(&(t, c));
    let missing: Vec<_> = keys
        .iter()
        .filter(|(t, c)| !listed(t, c, PRINCIPAL_ARMS) && !listed(t, c, NOT_COUNTED))
        .collect();
    assert!(
        missing.is_empty(),
        "neither counted nor listed: {missing:?}"
    );
    for (t, c) in NOT_COUNTED {
        assert!(
            keys.iter().any(|(kt, kc)| kt == t && kc == c),
            "{t}.{c} is no foreign key to agents any more"
        );
        assert!(!listed(t, c, PRINCIPAL_ARMS), "{t}.{c} is in both lists");
    }
}

/// The rule's columns on the tables that grow with the graph have an index
/// that a maintenance session's lookup can use under row security.
#[sqlx::test(migrations = "../../migrations")]
async fn the_rule_reads_no_large_table_whole(pool: PgPool) {
    for (table, column, index) in [
        (
            "mass_functions",
            "source_agent_id",
            "idx_mass_functions_source_agent",
        ),
        (
            "mass_functions",
            "retracted_by",
            "idx_mass_functions_retracted_by",
        ),
        ("claims", "retired_by", "idx_claims_retired_by"),
        (
            "claims",
            "candidate_decided_by",
            "idx_claims_candidate_decided_by",
        ),
        (
            "edges",
            "candidate_decided_by",
            "idx_edges_candidate_decided_by",
        ),
        (
            "privatization_audit",
            "actor_agent_id",
            "idx_privatization_audit_actor",
        ),
    ] {
        let plan = fixture::as_role(&pool, "epigraph_maintenance", |mut conn| async move {
            sqlx::query("SET enable_seqscan = off")
                .execute(&mut *conn)
                .await
                .expect("set");
            let plan: Vec<String> = sqlx::query_scalar(&format!(
                "EXPLAIN SELECT 1 FROM public.{table} x WHERE x.{column} = '{WORLD}'"
            ))
            .fetch_all(&mut *conn)
            .await
            .expect("explain");
            sqlx::query("RESET enable_seqscan")
                .execute(&mut *conn)
                .await
                .expect("reset");
            (conn, plan.join("\n"))
        })
        .await;
        assert!(plan.contains(index), "{table}.{column}: {plan}");
    }
}

/// The guard waits for a transaction that is adding a row with a foreign key
/// to the agent, and then counts that row.
#[sqlx::test(migrations = "../../migrations")]
async fn the_guard_waits_for_a_row_in_flight(pool: PgPool) {
    let (_, g) = fixture::seed_agent_with_group(&pool, "flight-g").await;
    let node = author(&pool, "Row In Flight").await;
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query(
        "INSERT INTO activities (activity_type, started_at, agent_id) \
         VALUES ('fixture', now(), $1)",
    )
    .bind(node)
    .execute(&mut *tx)
    .await
    .expect("an uncommitted act");
    let narrowing = tokio::spawn({
        let pool = pool.clone();
        async move { re_scope(&pool, node, Some(g), false).await }
    });
    for _ in 0..100 {
        let waiting: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
                             WHERE datname = current_database() AND wait_event_type = 'Lock')",
        )
        .fetch_one(&pool)
        .await
        .expect("activity");
        if waiting || narrowing.is_finished() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    tx.commit().await.expect("commit the act");
    assert_refused(narrowing.await.expect("join"), "AGN01");
    assert_eq!(scope_of(&pool, node).await, None);
}

/// Write one row of `table` that names `node` in `column` and nothing else:
/// the table's own constraints are taken off first, in the transaction the
/// caller rolls back.
async fn bare_row(tx: &mut PgConnection, table: &str, column: &str, node: Uuid) {
    let strip: Vec<String> = sqlx::query_scalar(
        "SELECT format('ALTER TABLE public.%I DROP CONSTRAINT IF EXISTS %I CASCADE', $1::text, conname) \
           FROM pg_constraint \
          WHERE conrelid = ('public.' || $1)::regclass AND contype IN ('c', 'p', 'f', 'u') \
         UNION ALL \
         SELECT format('ALTER TABLE public.%I ALTER COLUMN %I DROP NOT NULL', $1::text, attname) \
           FROM pg_attribute \
          WHERE attrelid = ('public.' || $1)::regclass AND attnum > 0 AND NOT attisdropped \
            AND attnotnull AND attidentity = ''",
    )
    .bind(table)
    .fetch_all(&mut *tx)
    .await
    .expect("constraints");
    sqlx::query("SET LOCAL session_replication_role = 'replica'")
        .execute(&mut *tx)
        .await
        .expect("no triggers for the fixture row");
    for s in strip {
        sqlx::query(&s).execute(&mut *tx).await.expect("strip");
    }
    sqlx::query(&format!(
        "INSERT INTO public.{table} ({column}) VALUES ($1)"
    ))
    .bind(node)
    .execute(&mut *tx)
    .await
    .unwrap_or_else(|e| panic!("{table}.{column}: {e}"));
    sqlx::query("SET LOCAL session_replication_role = 'origin'")
        .execute(&mut *tx)
        .await
        .expect("triggers again");
}

/// A row in any of [`PRINCIPAL_ARMS`] refuses the narrowing to a maintenance
/// session, so row security hides none of them from the rule. The same node
/// with no such row is admitted.
#[sqlx::test(migrations = "../../migrations")]
async fn a_seed_derived_principal_is_refused_whatever_shows_it(pool: PgPool) {
    let (_, g) = fixture::seed_agent_with_group(&pool, "arms-g").await;
    let node = author(&pool, "Merewen Ashdown").await;
    for (table, column) in PRINCIPAL_ARMS {
        let mut tx = pool.begin().await.expect("begin");
        bare_row(&mut tx, table, column, node).await;
        sqlx::query("SET LOCAL SESSION AUTHORIZATION epigraph_maintenance")
            .execute(&mut *tx)
            .await
            .expect("maintenance session");
        let r = set_scope(&mut tx, node, Some(g)).await.map(|_| ());
        assert!(r.is_err(), "{table}.{column} does not show a principal");
        assert_refused(r, "AGN01");
        tx.rollback().await.expect("rollback");
    }
    // Every table the rule reads is in the list above, and the reverse.
    let src: String = sqlx::query_scalar(
        "SELECT prosrc FROM pg_proc WHERE proname = 'epigraph_agent_principal_reason'",
    )
    .fetch_one(&pool)
    .await
    .expect("body");
    let arms = src.matches(" = p_agent").count();
    assert_eq!(
        arms,
        PRINCIPAL_ARMS.len() + 2,
        "one row here per column read (and the node's own key kind and type)"
    );
    re_scope(&pool, node, Some(g), false)
        .await
        .expect("CALIBRATION: with none of those rows the node is an author");
    assert_eq!(scope_of(&pool, node).await, Some(g));
}

/// A member of a group and a role node are refused through the ordinary
/// write paths, under the act setting too, and whether the row has a group
/// already or not.
#[sqlx::test(migrations = "../../migrations")]
async fn a_member_and_a_role_node_are_refused_under_the_act_too(pool: PgPool) {
    let (member, g) = fixture::seed_agent_with_group(&pool, "agn01-member").await;
    let role = author(&pool, "Role Holder").await;
    sqlx::query("UPDATE agents SET agent_type = 'role' WHERE id = $1")
        .bind(role)
        .execute(&pool)
        .await
        .expect("a role node");
    let signer: Uuid = sqlx::query_scalar(
        "INSERT INTO agents (public_key, display_name) VALUES (sha256('signer'), 'Signer') \
         RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .expect("an agent with its own key");
    sqlx::query("UPDATE agents SET key_kind = 'seed-derived' WHERE id = $1")
        .bind(member)
        .execute(&pool)
        .await
        .expect("seed-derived");
    for act in [false, true] {
        for (who, why) in [
            (member, "a member of a group"),
            (role, "a role node"),
            (signer, "the holder of its own key"),
        ] {
            let message = assert_refused(re_scope(&pool, who, Some(g), act).await, "AGN01");
            assert!(message.contains(why), "{message}");
        }
    }

    // A node of g that became a member afterwards is not moved to h.
    let (_, h) = fixture::seed_agent_with_group(&pool, "agn01-other").await;
    let node = author(&pool, "Later Member").await;
    re_scope(&pool, node, Some(g), false).await.expect("narrow");
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'reader')",
    )
    .bind(g)
    .bind(node)
    .execute(&pool)
    .await
    .expect("a membership");
    let message = assert_refused(re_scope(&pool, node, Some(h), true).await, "AGN01");
    assert!(message.contains("a member of a group"), "{message}");
    assert_eq!(scope_of(&pool, node).await, Some(g));
}

// =====================================================================
// 3. AGN02: something outside the group names the node
// =====================================================================

#[sqlx::test(migrations = "../../migrations")]
async fn a_node_named_from_outside_the_group_is_refused(pool: PgPool) {
    let (a, g) = fixture::seed_agent_with_group(&pool, "agn02-g").await;
    let (_, h) = fixture::seed_agent_with_group(&pool, "agn02-h").await;
    let own = paper(&pool, "group", g).await;

    // Another group's paper: its edge is that group's.
    let n = author(&pool, "Case One").await;
    edge(&pool, (n, "agent"), (own, "paper"), "authored").await;
    let theirs = paper(&pool, "group", h).await;
    let e = edge(&pool, (n, "agent"), (theirs, "paper"), "authored").await;
    let message = assert_refused(re_scope(&pool, n, Some(g), false).await, "AGN02");
    assert!(message.contains("named by 1 edge(s)"), "{message}");
    // Retracted, it still names the node.
    sqlx::query("UPDATE edges SET valid_to = now() - interval '1 day' WHERE id = $1")
        .bind(e)
        .execute(&pool)
        .await
        .expect("retract");
    assert_refused(re_scope(&pool, n, Some(g), false).await, "AGN02");

    // A public paper, a public claim and another public agent.
    let public = paper(&pool, "public", WORLD).await;
    let claim = fixture::seed_public_claim(&pool, a, "a public claim").await;
    for (i, target) in [(public, "paper"), (claim, "claim"), (a, "agent")]
        .into_iter()
        .enumerate()
    {
        let n = author(&pool, &format!("Public Case {i}")).await;
        edge(&pool, (n, "agent"), target, "authored").await;
        assert_refused(re_scope(&pool, n, Some(g), false).await, "AGN02");
    }

    // An edge declared to g and h: its tuple names both.
    let n = author(&pool, "Declared Case").await;
    let e = declared(&pool, n, (own, "paper"), g, Some(h)).await;
    assert_eq!(tuple(&pool, e).await, t(g, Some(h)), "fixture");
    assert_refused(re_scope(&pool, n, Some(g), false).await, "AGN02");

    // An agent whose parent the node is.
    let n = author(&pool, "Parent Case").await;
    let child = author(&pool, "Child Case").await;
    sqlx::query("UPDATE agents SET parent_agent_id = $2 WHERE id = $1")
        .bind(child)
        .bind(n)
        .execute(&pool)
        .await
        .expect("child");
    assert_refused(re_scope(&pool, n, Some(g), false).await, "AGN02");

    // A live link from the author record to its person.
    let n = author(&pool, "Linked Case").await;
    let (human, _) = fixture::seed_human_operator(&pool, "agn02-human").await;
    let link: Uuid = sqlx::query_scalar(
        "INSERT INTO agent_identity_links (ingest_agent_id, human_agent_id, approved_by, reason) \
         VALUES ($1, $2, $2, 'fixture') RETURNING id",
    )
    .bind(n)
    .bind(human)
    .fetch_one(&pool)
    .await
    .expect("link");
    assert_refused(re_scope(&pool, n, Some(g), false).await, "AGN02");
    sqlx::query(
        "UPDATE agent_identity_links SET revoked_at = now(), revoked_by = $2, \
                revoke_reason = 'fixture' WHERE id = $1",
    )
    .bind(link)
    .bind(human)
    .execute(&pool)
    .await
    .expect("revoke the link");
    re_scope(&pool, n, Some(g), false)
        .await
        .expect("a revoked link names nobody");
}

/// Each group an edge names, in its tuple or its declaration, counts on its
/// own; so does the far end's group. The world and the reserved owner do not.
#[sqlx::test(migrations = "../../migrations")]
async fn each_group_an_edge_names_counts_on_its_own(pool: PgPool) {
    let (_, g) = fixture::seed_agent_with_group(&pool, "named-g").await;
    let (_, h) = fixture::seed_agent_with_group(&pool, "named-h").await;
    let node = author(&pool, "Named Case").await;
    let own = paper(&pool, "group", g).await;
    let theirs = paper(&pool, "group", h).await;
    let e = edge(&pool, (node, "agent"), (own, "paper"), "authored").await;
    let no = None::<Uuid>;
    // (owner, co-owner, declared owner, declared co-owner, far end), counted.
    for (row, want) in [
        ((g, no, no, no, own), 0),
        ((h, no, no, no, own), 1),
        ((g, Some(h), no, no, own), 1),
        ((g, no, Some(h), no, own), 1),
        ((g, no, no, Some(h), own), 1),
        ((g, no, no, no, theirs), 1),
        ((WORLD, no, no, no, own), 0),
        ((g, Some(NOBODY), no, no, own), 0),
    ] {
        let mut tx = pool.begin().await.expect("begin");
        sqlx::query("SET LOCAL session_replication_role = 'replica'")
            .execute(&mut *tx)
            .await
            .expect("no triggers");
        sqlx::query(
            "UPDATE edges SET owner_group_id = $2, co_owner_group_id = $3, \
                    visibility = CASE WHEN $2 = $7 THEN 'public' ELSE 'group' END, \
                    declared_owner_group_id = $4, declared_co_owner_group_id = $5, \
                    target_id = $6 WHERE id = $1",
        )
        .bind(e)
        .bind(row.0)
        .bind(row.1)
        .bind(row.2)
        .bind(row.3)
        .bind(row.4)
        .bind(WORLD)
        .execute(&mut *tx)
        .await
        .expect("the row as named");
        let n: i64 = sqlx::query_scalar("SELECT public.epigraph_agent_foreign_references($1, $2)")
            .bind(node)
            .bind(g)
            .fetch_one(&mut *tx)
            .await
            .expect("count");
        assert_eq!(n, want, "{row:?}");
        tx.rollback().await.expect("rollback");
    }
}

/// The reference count takes the node at either end of an edge. A group's own
/// private edge to a public agent does not count, nor does a child node of the
/// same group.
#[sqlx::test(migrations = "../../migrations")]
async fn the_reference_count_takes_both_ends_and_leaves_the_groups_own(pool: PgPool) {
    let (a, g) = fixture::seed_agent_with_group(&pool, "count-g").await;
    let (_, h) = fixture::seed_agent_with_group(&pool, "count-h").await;
    let count = |n: Uuid| {
        let pool = pool.clone();
        async move {
            fixture::as_role(&pool, "epigraph_maintenance", |mut conn| async move {
                let c: i64 =
                    sqlx::query_scalar("SELECT public.epigraph_agent_foreign_references($1, $2)")
                        .bind(n)
                        .bind(g)
                        .fetch_one(&mut *conn)
                        .await
                        .expect("count");
                (conn, c)
            })
            .await
        }
    };
    let n = author(&pool, "Target Case").await;
    let public = paper(&pool, "public", WORLD).await;
    edge(&pool, (public, "paper"), (n, "agent"), "authored").await;
    assert_eq!(count(n).await, 1, "the node as an edge's target");

    let n = author(&pool, "Private Edge Case").await;
    let own = declared(&pool, n, (a, "agent"), g, None).await;
    assert_eq!(tuple(&pool, own).await, t(g, None), "fixture");
    assert_eq!(count(n).await, 0, "the group's own private edge");

    let n = author(&pool, "Parent Of Own Case").await;
    for (name, owner, want) in [("Own Child", g, 0), ("Other Child", h, 1)] {
        let child = author(&pool, name).await;
        re_scope(&pool, child, Some(owner), false)
            .await
            .expect("a child node of a group");
        sqlx::query("UPDATE agents SET parent_agent_id = $2 WHERE id = $1")
            .bind(child)
            .bind(n)
            .execute(&pool)
            .await
            .expect("child");
        assert_eq!(count(n).await, want, "{name}");
    }
}

/// A held edge shows its declared owner and the reserved group only; the
/// declared co-owner still counts.
#[sqlx::test(migrations = "../../migrations")]
async fn a_held_edges_declared_group_counts(pool: PgPool) {
    let (_, g) = fixture::seed_agent_with_group(&pool, "held-g").await;
    let (_, h) = fixture::seed_agent_with_group(&pool, "held-h").await;
    let (_, k) = fixture::seed_agent_with_group(&pool, "held-k").await;
    let node = author(&pool, "Held Node").await;
    let plan = workflow(&pool, g).await;
    let e = declared(&pool, node, (plan, "workflow"), g, Some(h)).await;
    // The workflow leaves for k: g, h and k do not fit, so the edge is held.
    sqlx::query("UPDATE workflows SET owner_group_id = $2 WHERE id = $1")
        .bind(plan)
        .bind(k)
        .execute(&pool)
        .await
        .expect("move the workflow");
    assert_eq!(tuple(&pool, e).await, t(g, Some(NOBODY)), "fixture: held");
    let n: i64 = sqlx::query_scalar("SELECT public.epigraph_agent_foreign_references($1, $2)")
        .bind(node)
        .bind(k)
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(n, 1);
    // Were it counted by its tuple alone, the far end being k's own row would
    // leave only g to refuse it; for g the declared h must.
    sqlx::query("UPDATE workflows SET owner_group_id = $2 WHERE id = $1")
        .bind(plan)
        .bind(g)
        .execute(&pool)
        .await
        .expect("move it back");
    sqlx::query("UPDATE edges SET co_owner_group_id = $2 WHERE id = $1")
        .bind(e)
        .bind(NOBODY)
        .execute(&pool)
        .await
        .expect("ask for a hold");
    assert_refused(re_scope(&pool, node, Some(g), false).await, "AGN02");
}

/// The move between groups: only inside the act that names this transaction
/// and this node, and never the way to take a public node.
#[sqlx::test(migrations = "../../migrations")]
async fn a_node_moves_between_groups_only_under_its_act(pool: PgPool) {
    let (a, g) = fixture::seed_agent_with_group(&pool, "act-g").await;
    let (_, h) = fixture::seed_agent_with_group(&pool, "act-h").await;
    let node = author(&pool, "Moving Node").await;
    let other = author(&pool, "Other Node").await;
    re_scope(&pool, node, Some(g), false).await.expect("narrow");

    assert_refused(re_scope(&pool, node, Some(h), false).await, "AGN02");
    for value in [
        "on".to_string(),
        format!("0:{node}"),
        "xact:other".to_string(),
    ] {
        let r = fixture::as_role(&pool, "epigraph_maintenance", |mut conn| {
            let value = value.clone();
            async move {
                use sqlx::Connection;
                let mut tx = conn.begin().await.expect("begin");
                if value == "xact:other" {
                    declare_act(&mut tx, other).await;
                } else {
                    sqlx::query("SELECT set_config('epigraph.author_widening_act', $1, true)")
                        .bind(&value)
                        .execute(&mut *tx)
                        .await
                        .expect("a stale value");
                }
                let r = set_scope(&mut tx, node, Some(h)).await.map(|_| ());
                tx.rollback().await.expect("rollback");
                (conn, r)
            }
        })
        .await;
        assert_refused(r, "AGN02");
    }

    // The act does not take a public node that others name.
    let claim = fixture::seed_public_claim(&pool, a, "a public claim").await;
    edge(&pool, (other, "agent"), (claim, "claim"), "authored").await;
    assert_refused(re_scope(&pool, other, Some(h), true).await, "AGN02");

    let doc = paper(&pool, "group", g).await;
    let out = edge(&pool, (node, "agent"), (doc, "paper"), "authored").await;
    let into = edge(&pool, (doc, "paper"), (node, "agent"), "mentions").await;
    for e in [out, into] {
        assert_eq!(tuple(&pool, e).await, t(g, None), "before");
    }
    re_scope(&pool, node, Some(h), true)
        .await
        .expect("under its own act the node moves");
    assert_eq!(scope_of(&pool, node).await, Some(h));
    // Its edges have both groups now, whichever end the node is.
    assert_eq!(tuple(&pool, out).await, t(h, Some(g)));
    assert_eq!(tuple(&pool, into).await, t(g, Some(h)));

    // The key alone may change, and the node may be made public again.
    sqlx::query("UPDATE agents SET scoped_name_key = sha256('retired') WHERE id = $1")
        .bind(node)
        .execute(&pool)
        .await
        .expect("a key change in place");
    re_scope(&pool, node, None, false)
        .await
        .expect("a widening passes");
    assert_eq!(scope_of(&pool, node).await, None);
}

/// The setting is no permission: a login outside the maintenance role that
/// writes it is refused, by privilege as the schema stands, and by the guard
/// even where it has been given every privilege the UPDATE needs.
#[sqlx::test(migrations = "../../migrations")]
async fn a_plain_login_gains_nothing_from_the_act_setting(pool: PgPool) {
    let (_, g) = fixture::seed_agent_with_group(&pool, "plain-g").await;
    let (_, h) = fixture::seed_agent_with_group(&pool, "plain-h").await;
    let node = author(&pool, "Plain Login Node").await;
    re_scope(&pool, node, Some(g), false).await.expect("narrow");
    let role = format!("plain_{}", Uuid::new_v4().simple());
    sqlx::query(&format!("CREATE ROLE {role} LOGIN NOSUPERUSER"))
        .execute(&pool)
        .await
        .expect("a plain login");
    let attempt = || {
        let (pool, role) = (pool.clone(), role.clone());
        async move {
            let mut tx = pool.begin().await.expect("begin");
            sqlx::query(&format!("SET LOCAL SESSION AUTHORIZATION {role}"))
                .execute(&mut *tx)
                .await
                .expect("the plain login");
            declare_act(&mut tx, node).await;
            let r = set_scope(&mut tx, node, Some(h)).await;
            tx.rollback().await.expect("rollback");
            r
        }
    };
    let (state, message) = attempt().await.expect_err("no privilege");
    assert_eq!(state, "42501");
    assert!(message.contains("permission denied"), "{message}");

    for s in [
        format!("GRANT USAGE ON SCHEMA public TO {role}"),
        format!("GRANT SELECT, UPDATE ON agents TO {role}"),
        format!("GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA public TO {role}"),
        format!("CREATE POLICY probe_all ON agents TO {role} USING (true) WITH CHECK (true)"),
    ] {
        sqlx::query(&s).execute(&pool).await.expect("grant");
    }
    assert_refused(attempt().await.map(|_| ()), "AGN02");
    assert_eq!(scope_of(&pool, node).await, Some(g));
    re_scope(&pool, node, Some(h), true)
        .await
        .expect("CALIBRATION: the maintenance role moves it with the same setting");
    for s in [
        "DROP POLICY probe_all ON agents".to_string(),
        format!("DROP OWNED BY {role}"),
        format!("DROP ROLE {role}"),
    ] {
        sqlx::query(&s).execute(&pool).await.expect("clean up");
    }
}

/// The guard holds, and the act passes, inside a maintenance-owned definer an
/// application session calls (the shape of the widening acts).
#[sqlx::test(migrations = "../../migrations")]
async fn the_guard_reads_the_same_inside_a_definer(pool: PgPool) {
    use sqlx::Executor;
    let (member, g) = fixture::seed_agent_with_group(&pool, "definer-g").await;
    let (_, h) = fixture::seed_agent_with_group(&pool, "definer-h").await;
    sqlx::query("UPDATE agents SET key_kind = 'seed-derived' WHERE id = $1")
        .bind(member)
        .execute(&pool)
        .await
        .expect("seed-derived");
    let node = author(&pool, "Definer Node").await;
    re_scope(&pool, node, Some(g), false).await.expect("narrow");
    pool.execute(
        "CREATE FUNCTION public.probe_move(p uuid, g uuid) RETURNS void \
         LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$ \
         BEGIN \
           PERFORM set_config('epigraph.author_widening_act', \
                              pg_current_xact_id()::text || ':' || p::text, true); \
           UPDATE public.agents SET scope_group_id = g, \
                  scoped_name_key = sha256(convert_to(p::text, 'UTF8')) WHERE id = p; \
         END $f$; \
         ALTER FUNCTION public.probe_move(uuid, uuid) OWNER TO epigraph_maintenance; \
         GRANT EXECUTE ON FUNCTION public.probe_move(uuid, uuid) TO epigraph_app;",
    )
    .await
    .expect("probe definer");
    let (moved, refused) = fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
        let mut out = Vec::new();
        for id in [node, member] {
            out.push(
                sqlx::query("SELECT public.probe_move($1, $2)")
                    .bind(id)
                    .bind(h)
                    .execute(&mut *conn)
                    .await
                    .map(|_| ())
                    .map_err(|e| e.to_string()),
            );
        }
        let refused = out.pop().expect("two");
        (conn, (out.pop().expect("two"), refused))
    })
    .await;
    moved.expect("the act moves the node");
    assert!(refused.expect_err("a principal").contains("AGN01"));
    assert_eq!(scope_of(&pool, node).await, Some(h));
}

/// The application role sets neither column, on its own row or a node.
#[sqlx::test(migrations = "../../migrations")]
async fn the_application_role_cannot_set_the_columns(pool: PgPool) {
    let (a, g) = fixture::seed_agent_with_group(&pool, "app-g").await;
    let node = author(&pool, "App Node").await;
    let errors = fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
        sqlx::query(
            "SELECT set_config('epigraph.group_ids', $1, false), \
                    set_config('epigraph.writable_group_ids', $1, false), \
                    set_config('epigraph.principal_id', $2, false)",
        )
        .bind(g.to_string())
        .bind(a.to_string())
        .execute(&mut *conn)
        .await
        .expect("stamp");
        let mut errors = Vec::new();
        for id in [a, node] {
            for set in [
                "scope_group_id = $2::uuid",
                "scoped_name_key = sha256(convert_to($2::text, 'UTF8'))",
                "scope_group_id = $2::uuid, \
                 scoped_name_key = sha256(convert_to('x', 'UTF8'))",
            ] {
                let e = sqlx::query(&format!(
                    "UPDATE agents SET {} WHERE id = $1",
                    set.replace("$2", &format!("'{g}'"))
                ))
                .bind(id)
                .execute(&mut *conn)
                .await
                .expect_err("no UPDATE on the column");
                errors.push(e.to_string());
            }
        }
        for call in [
            "SELECT public.epigraph_agent_principal_reason($1)",
            "SELECT public.epigraph_agent_foreign_references($1, $1)::text",
        ] {
            let e = sqlx::query(call)
                .bind(a)
                .execute(&mut *conn)
                .await
                .expect_err("not the application's to call");
            errors.push(e.to_string());
        }
        (conn, errors)
    })
    .await;
    assert_eq!(errors.len(), 8);
    for e in errors {
        assert!(e.contains("permission denied"), "{e}");
    }
}

// =====================================================================
// 4. An admitted narrowing
// =====================================================================

/// The node and an edge every reader could see are hidden from a stranger by
/// the one UPDATE; a member and a member by role read both.
#[sqlx::test(migrations = "../../migrations")]
async fn an_admitted_narrowing_hides_the_node_and_its_edges_at_once(pool: PgPool) {
    let (admin, _) = fixture::seed_human_operator(&pool, "hide-admin").await;
    let (by_role, _) = fixture::seed_human_operator(&pool, "hide-by-role").await;
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "hide-stranger").await;
    let team = fixture::verb_team_group(&pool, "hide team", admin).await;
    fixture::bind_new_role_to_group(&pool, "role:hide-reader", team, "reader", false).await;
    fixture::grant_role_now(&pool, "role:hide-reader", by_role).await;

    let node = author(&pool, "Hidden Author").await;
    let doc = paper(&pool, "group", team).await;
    let wrote = edge(&pool, (node, "agent"), (doc, "paper"), "authored").await;
    // As an edge from before the paper had an owner: public.
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SET LOCAL session_replication_role = 'replica'")
        .execute(&mut *tx)
        .await
        .expect("no triggers");
    sqlx::query(
        "UPDATE edges SET visibility = 'public', owner_group_id = $2, co_owner_group_id = NULL, \
                declared_owner_group_id = NULL, declared_co_owner_group_id = NULL WHERE id = $1",
    )
    .bind(wrote)
    .bind(WORLD)
    .execute(&mut *tx)
    .await
    .expect("an old public edge");
    tx.commit().await.expect("commit");

    for who in [admin, by_role, stranger] {
        assert!(reads(&pool, who, "agents", node).await, "public before");
        assert!(reads(&pool, who, "edges", wrote).await, "public before");
    }
    re_scope(&pool, node, Some(team), false)
        .await
        .expect("only the team's paper names it");
    assert_eq!(tuple(&pool, wrote).await, t(team, None));
    assert!(!reads(&pool, stranger, "agents", node).await);
    assert!(!reads(&pool, stranger, "edges", wrote).await);
    for who in [admin, by_role] {
        assert!(reads(&pool, who, "agents", node).await, "a member reads it");
        assert!(reads(&pool, who, "edges", wrote).await, "a member reads it");
    }
}

/// A declared edge goes through 470's follower and this one: into a hold when
/// the node's group leaves its declaration no room, and out of it again.
#[sqlx::test(migrations = "../../migrations")]
async fn a_declared_edge_is_held_and_restored_through_both_followers(pool: PgPool) {
    let (_, g) = fixture::seed_agent_with_group(&pool, "both-g").await;
    let (_, h) = fixture::seed_agent_with_group(&pool, "both-h").await;
    let (_, k) = fixture::seed_agent_with_group(&pool, "both-k").await;
    let node = author(&pool, "Declared Node").await;
    let doc = paper(&pool, "group", g).await;
    let e = declared(&pool, node, (doc, "paper"), g, None).await;
    let plain = edge(&pool, (node, "agent"), (doc, "paper"), "authored").await;
    re_scope(&pool, node, Some(g), false).await.expect("narrow");
    assert_eq!(tuple(&pool, e).await, t(g, None), "nothing to add");
    // Declared to g and h by a member of both, then the node moves to k.
    sqlx::query(
        "UPDATE edges SET co_owner_group_id = $2, declared_co_owner_group_id = $2 WHERE id = $1",
    )
    .bind(e)
    .bind(h)
    .execute(&pool)
    .await
    .expect("narrow the edge");
    re_scope(&pool, node, Some(k), true).await.expect("move");
    assert_eq!(tuple(&pool, e).await, t(g, Some(NOBODY)), "held");
    assert_eq!(
        tuple(&pool, plain).await,
        t(k, Some(g)),
        "derived: the meet"
    );
    re_scope(&pool, node, Some(g), true)
        .await
        .expect("move back");
    assert_eq!(tuple(&pool, e).await, t(g, Some(h)), "restored");
    assert_eq!(tuple(&pool, plain).await, t(g, None));
    // Made public, the node takes nothing off the paper's side.
    re_scope(&pool, node, None, false).await.expect("widen");
    assert_eq!(tuple(&pool, e).await, t(g, Some(h)));
    assert_eq!(tuple(&pool, plain).await, t(g, None));
}

/// Run `sql` (bound to `id`) as `agent` on the application role, stamped with
/// the groups it reads and writes.
async fn app_write(pool: &PgPool, agent: Uuid, sql: &str, id: Uuid) -> Result<u64, sqlx::Error> {
    let csv = |ids: &[Uuid]| {
        ids.iter()
            .map(Uuid::to_string)
            .collect::<Vec<_>>()
            .join(",")
    };
    let v = Viewer::resolve(pool, agent).await.expect("viewer");
    let groups = csv(v.group_bind().expect("scoped viewer"));
    let writable = csv(v.writable_groups());
    fixture::as_role(pool, "epigraph_app", |mut conn| async move {
        sqlx::query(
            "SELECT set_config('epigraph.group_ids', $1, false), \
                    set_config('epigraph.writable_group_ids', $2, false), \
                    set_config('epigraph.principal_id', $3, false)",
        )
        .bind(&groups)
        .bind(&writable)
        .bind(agent.to_string())
        .execute(&mut *conn)
        .await
        .expect("stamp");
        let r = sqlx::query(sql).bind(id).execute(&mut *conn).await;
        (conn, r.map(|d| d.rows_affected()))
    })
    .await
}

/// An edge a member of g declares private to g, on a node of g whose other end
/// is public, stays g's when the node is made public, and a member cannot make
/// it public with a plain UPDATE. The twin nobody declared is the control: the
/// same re-meet makes it public.
#[sqlx::test(migrations = "../../migrations")]
async fn a_declared_edge_on_a_group_node_stays_private_when_the_node_is_widened(pool: PgPool) {
    let (member, g) = fixture::seed_agent_with_group(&pool, "node-edge-g").await;
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "node-edge-h").await;
    let node = author(&pool, "Scoped Node").await;
    let other = author(&pool, "Unscoped Node").await;
    let open = fixture::seed_public_claim(&pool, member, "a public end").await;
    re_scope(&pool, node, Some(g), false).await.expect("scope");

    let mut edges = Vec::new();
    for (st, source, tt, target) in [
        ("agent", node, "agent", other),
        ("agent", other, "agent", node),
        ("agent", node, "claim", open),
    ] {
        let id = Uuid::new_v4();
        let sql = format!(
            "INSERT INTO edges (id, source_id, source_type, target_id, target_type, \
                                relationship, visibility, owner_group_id) \
             VALUES ($1, '{source}', '{st}', '{target}', '{tt}', 'relates_to', 'group', '{g}')"
        );
        app_write(&pool, member, &sql, id)
            .await
            .expect("a member declares the edge");
        assert_eq!(tuple(&pool, id).await, t(g, None), "{st} to {tt}: stored");
        edges.push(id);
    }
    let recorded: Vec<Option<Uuid>> =
        sqlx::query_scalar("SELECT declared_owner_group_id FROM edges WHERE id = ANY($1)")
            .bind(&edges)
            .fetch_all(&pool)
            .await
            .expect("declarations");
    assert_eq!(recorded, vec![Some(g); 3], "each declaration is recorded");
    let twin = edge(&pool, (node, "agent"), (open, "claim"), "relates_to").await;
    assert_eq!(tuple(&pool, twin).await, t(g, None), "the twin: the meet");

    re_scope(&pool, node, None, false).await.expect("widen");
    let mut tx = pool.begin().await.expect("begin");
    PrivatizationRepository::recompute_boundary_meet_conn(&mut tx, &[open])
        .await
        .expect("re-meet");
    tx.commit().await.expect("commit");
    assert_eq!(
        tuple(&pool, twin).await,
        (WORLD, "public".to_string(), None),
        "CONTROL: an undeclared edge follows its ends"
    );

    for e in edges {
        assert_eq!(tuple(&pool, e).await, t(g, None), "widened: still g's");
        let r = app_write(
            &pool,
            member,
            "UPDATE edges SET visibility = 'public' WHERE id = $1",
            e,
        )
        .await;
        let refused = r.expect_err("a plain UPDATE to public is refused");
        let message = refused.as_database_error().expect("a refusal").message();
        assert!(message.starts_with("TEN08: "), "{message}");
        assert_eq!(tuple(&pool, e).await, t(g, None), "refused: still g's");
        assert!(reads(&pool, member, "edges", e).await, "a member reads it");
        assert!(!reads(&pool, stranger, "edges", e).await, "a stranger");
    }
}

/// No follower makes an edge public. When the change leaves both ends public,
/// the edge keeps the group it has, whichever end the row is, and for each of
/// the three tables.
#[sqlx::test(migrations = "../../migrations")]
async fn a_change_that_leaves_both_ends_public_leaves_the_edge(pool: PgPool) {
    let (_, g) = fixture::seed_agent_with_group(&pool, "both-public-g").await;
    let node = author(&pool, "Widened Author").await;
    let other = author(&pool, "Public Author").await;
    let mine = paper(&pool, "group", g).await;
    let open = paper(&pool, "public", WORLD).await;
    let plan = workflow(&pool, g).await;
    re_scope(&pool, node, Some(g), false).await.expect("narrow");
    let edges = [
        edge(&pool, (node, "agent"), (open, "paper"), "authored").await,
        edge(&pool, (open, "paper"), (node, "agent"), "mentions").await,
        edge(&pool, (other, "agent"), (mine, "paper"), "authored").await,
        edge(&pool, (mine, "paper"), (other, "agent"), "mentions").await,
        edge(&pool, (other, "agent"), (plan, "workflow"), "authored").await,
        edge(&pool, (plan, "workflow"), (other, "agent"), "mentions").await,
    ];
    for e in edges {
        assert_eq!(tuple(&pool, e).await, t(g, None), "before");
    }
    re_scope(&pool, node, None, false).await.expect("widen");
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query(
        "SELECT set_config('epigraph.paper_widening_act', \
                           pg_current_xact_id()::text || ':' || $1::text, true)",
    )
    .bind(mine.to_string())
    .execute(&mut *tx)
    .await
    .expect("406's act");
    for (table, id) in [("papers", mine), ("workflows", plan)] {
        sqlx::query(&format!(
            "UPDATE {table} SET visibility = 'public', owner_group_id = $2 WHERE id = $1"
        ))
        .bind(id)
        .bind(WORLD)
        .execute(&mut *tx)
        .await
        .expect("made public");
    }
    tx.commit().await.expect("commit");
    for (i, e) in edges.into_iter().enumerate() {
        assert_eq!(tuple(&pool, e).await, t(g, None), "edge {i}");
    }
}

/// An edge whose other end is gone keeps its tuple, and stops neither the move
/// nor the node's other edges. A public node with a public one is not narrowed.
#[sqlx::test(migrations = "../../migrations")]
async fn a_dangling_edge_does_not_stop_a_move(pool: PgPool) {
    let (_, g) = fixture::seed_agent_with_group(&pool, "dangle-g").await;
    let (_, h) = fixture::seed_agent_with_group(&pool, "dangle-h").await;
    let node = author(&pool, "Dangling Case").await;
    let public = author(&pool, "Dangling Public").await;
    re_scope(&pool, node, Some(g), false).await.expect("narrow");
    let doc = paper(&pool, "group", g).await;
    let mut gone = Vec::new();
    // On both sides of the live edge in id order, whatever the ids are.
    for n in [node, node, node, public] {
        let lost = paper(
            &pool,
            if n == node { "group" } else { "public" },
            if n == node { g } else { WORLD },
        )
        .await;
        gone.push((
            lost,
            edge(&pool, (n, "agent"), (lost, "paper"), "authored").await,
        ));
    }
    let live = edge(&pool, (node, "agent"), (doc, "paper"), "authored").await;
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SET LOCAL session_replication_role = 'replica'")
        .execute(&mut *tx)
        .await
        .expect("no triggers");
    for (lost, _) in &gone {
        sqlx::query("DELETE FROM papers WHERE id = $1")
            .bind(lost)
            .execute(&mut *tx)
            .await
            .expect("lose the paper");
    }
    tx.commit().await.expect("commit");
    re_scope(&pool, node, Some(h), true)
        .await
        .expect("the move passes");
    assert_eq!(tuple(&pool, live).await, t(h, Some(g)));
    for (_, e) in &gone[..3] {
        assert_eq!(tuple(&pool, *e).await, t(g, None), "kept");
    }
    assert_refused(re_scope(&pool, public, Some(g), false).await, "AGN02");
}

/// The three followers are one statement over one oracle: they differ in the
/// endpoint type, the words of the refusal and 368's opt-out only, and the
/// agents' runs it one edge at a time.
#[sqlx::test(migrations = "../../migrations")]
async fn the_followers_read_the_oracle_and_differ_in_the_type_only(pool: PgPool) {
    let statement = |src: String, ty: &str| {
        let from = src.find("UPDATE public.edges e").expect("the re-meet");
        let to = from + src[from..].find(';').expect("its end");
        let sql = src[from..to]
            .replace(&format!("'{ty}'"), "'<type>'")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        let (head, rest) = sql.split_once("FROM (SELECT x.id").expect("the edges");
        let (edges, tail) = rest.split_once(") e2 ").expect("their end");
        (format!("{head}{tail}"), edges.to_string())
    };
    let mut bodies = Vec::new();
    for (name, ty) in [
        ("epigraph_agent_edges_follow", "agent"),
        ("epigraph_paper_edges_follow", "paper"),
        ("epigraph_workflow_edges_follow", "workflow"),
    ] {
        let (src, owner, config): (String, String, Vec<String>) = sqlx::query_as(
            "SELECT prosrc, pg_get_userbyid(proowner)::text, proconfig FROM pg_proc \
              WHERE oid = ('public.' || $1 || '()')::regprocedure AND prosecdef",
        )
        .bind(name)
        .fetch_one(&pool)
        .await
        .expect(name);
        assert_eq!(owner, "epigraph_maintenance", "{name}");
        assert_eq!(config, ["search_path=pg_catalog, pg_temp"], "{name}");
        assert_eq!(src.matches("public.epigraph_node_tenancy(").count(), 2);
        assert!(!src.contains("LEFT JOIN"), "{name} reads no table itself");
        bodies.push(statement(src, ty));
    }
    assert_eq!(bodies[1], bodies[2]);
    assert_eq!(bodies[0].0, bodies[1].0);
    assert!(bodies[0]
        .1
        .ends_with("FROM public.edges x WHERE x.id = v_edge"));
}

// =====================================================================
// 5. docs/runbooks/475-undo.sql
// =====================================================================

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

async fn migrate_to(pool: &PgPool, max: i64) {
    let migrator = sqlx::migrate::Migrator {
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
    };
    let mut conn = pool.acquire().await.expect("acquire");
    migrator.run(&mut *conn).await.expect("migrate");
    // 001's pg_dump header leaves session-level SETs behind.
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
}

fn repo_file(rel: &str) -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(rel),
    )
    .unwrap_or_else(|e| panic!("{rel}: {e}"))
}

/// Every function (definition, owner, ACL), trigger and index of the schema.
async fn catalog(pool: &PgPool) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT 'f ' || p.oid::regprocedure::text || ' ' || md5(pg_get_functiondef(p.oid)) || ' ' \
                || p.proowner::regrole::text || ' ' || coalesce(p.proacl::text, '-') \
           FROM pg_proc p WHERE p.pronamespace = 'public'::regnamespace AND p.prokind = 'f' \
         UNION ALL SELECT 't ' || pg_get_triggerdef(oid) FROM pg_trigger WHERE NOT tgisinternal \
         UNION ALL SELECT 'i ' || indexdef FROM pg_indexes WHERE schemaname = 'public' \
         ORDER BY 1",
    )
    .fetch_all(pool)
    .await
    .expect("catalog")
}

#[sqlx::test(migrations = false)]
async fn the_475_undo_returns_the_catalog_and_475_re_applies(pool: PgPool) {
    migrate_to(&pool, 474).await;
    let before = catalog(&pool).await;
    migrate_to(&pool, 475).await;
    let at_475 = catalog(&pool).await;
    let added: Vec<&String> = at_475.iter().filter(|l| !before.contains(l)).collect();
    let kinds = |k: &str| added.iter().filter(|l| l.starts_with(k)).count();
    // Four new functions and the two re-stated ones.
    assert_eq!(
        (kinds("f "), kinds("t "), kinds("i ")),
        (6, 2, 6),
        "{added:#?}"
    );
    let undo = repo_file("docs/runbooks/475-undo.sql");
    for run in ["first", "second"] {
        sqlx::raw_sql(&undo)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("the {run} run: {e}"));
        assert_eq!(catalog(&pool).await, before, "after the {run} run");
    }
    // The second time its indexes stand, and it waits for no writer of their
    // tables.
    let mut writer = pool.begin().await.expect("begin");
    for prebuilt in [false, true] {
        if prebuilt {
            sqlx::query(
                "LOCK TABLE claims, edges, mass_functions, privatization_audit \
                 IN ROW EXCLUSIVE MODE",
            )
            .execute(&mut *writer)
            .await
            .expect("an open writer");
        }
        sqlx::raw_sql(&repo_file("migrations/475_author_node_narrowing.sql"))
            .execute(&pool)
            .await
            .expect("475 applies again");
        assert_eq!(catalog(&pool).await, at_475);
    }
    writer.rollback().await.expect("rollback");
    // Over a follower that is neither body, 475 and its undo change nothing.
    let body: String = sqlx::query_scalar(
        "SELECT pg_get_functiondef('public.epigraph_paper_edges_follow()'::regprocedure)",
    )
    .fetch_one(&pool)
    .await
    .expect("body");
    sqlx::raw_sql(&body.replacen("BEGIN", "BEGIN -- re-stated", 1))
        .execute(&pool)
        .await
        .expect("a later body");
    for file in [
        "migrations/475_author_node_narrowing.sql",
        "docs/runbooks/475-undo.sql",
    ] {
        let mut conn = pool.acquire().await.expect("acquire");
        let e = sqlx::raw_sql(&repo_file(file))
            .execute(&mut *conn)
            .await
            .expect_err("another body");
        let _ = sqlx::raw_sql("ROLLBACK").execute(&mut *conn).await;
        let db = e.as_database_error().expect("a database refusal");
        assert_eq!(db.code().as_deref(), Some("55000"), "{file}: {db}");
        assert!(db.message().contains("epigraph_paper_edges_follow"), "{db}");
    }
    sqlx::raw_sql(&body)
        .execute(&pool)
        .await
        .expect("475's body");
    // An INVALID index, or another one, under one of the six names is
    // refused, not kept.
    for sql in [
        "UPDATE pg_index SET indisvalid = false \
          WHERE indexrelid = 'public.idx_claims_retired_by'::regclass",
        "DROP INDEX idx_claims_retired_by; \
         CREATE INDEX idx_claims_retired_by ON claims (retired_by);",
    ] {
        sqlx::raw_sql(sql)
            .execute(&pool)
            .await
            .expect("another index");
        let e = sqlx::raw_sql(&repo_file("migrations/475_author_node_narrowing.sql"))
            .execute(&pool)
            .await
            .expect_err("not 475's index");
        let db = e.as_database_error().expect("a database refusal");
        assert_eq!(db.code().as_deref(), Some("55000"), "{sql}: {db}");
        assert!(db.message().contains("idx_claims_retired_by"), "{db}");
    }
}

/// Every undo that drops a table or a column the principal rule reads is named
/// in 475-undo's ORDER, or refuses while 475 stands.
#[test]
fn the_undo_names_every_older_one_that_breaks_the_rule() {
    let own = repo_file("docs/runbooks/475-undo.sql");
    let order = &own[own.find("-- ORDER:").expect("ORDER")..own.find("BEGIN;").expect("BEGIN")];
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks");
    let mut found = 0;
    for entry in std::fs::read_dir(dir).expect("runbooks") {
        let name = entry
            .expect("entry")
            .file_name()
            .into_string()
            .expect("name");
        let Some(number) = name
            .strip_suffix("-undo.sql")
            .filter(|n| n.parse::<u32>().is_ok_and(|n| n < 475))
        else {
            continue;
        };
        let sql = repo_file(&format!("docs/runbooks/{name}"))
            .lines()
            .filter(|l| !l.trim_start().starts_with("--"))
            .collect::<Vec<_>>()
            .join(" ");
        let breaks = sql.split(';').any(|statement| {
            let words: Vec<&str> = statement
                .split(|c: char| !(c.is_alphanumeric() || c == '_'))
                .filter(|w| !w.is_empty())
                .collect();
            // Every name after a `DROP TABLE`, the first after a `DROP COLUMN`.
            let dropped = |kind: &str, name: &str| {
                words.windows(2).enumerate().any(|(i, w)| {
                    w == ["DROP", kind]
                        && words[i + 2..]
                            .iter()
                            .take_while(|w| **w != "DROP")
                            .filter(|w| !["IF", "EXISTS", "public"].contains(*w))
                            .take(if kind == "TABLE" { usize::MAX } else { 1 })
                            .any(|w| *w == name)
                })
            };
            PRINCIPAL_ARMS
                .iter()
                .any(|(t, c)| dropped("TABLE", t) || words.contains(t) && dropped("COLUMN", c))
        });
        if breaks {
            found += 1;
            assert!(order.contains(number), "{name} is not in 475-undo's ORDER");
        }
    }
    assert!(found >= 20, "the scan found {found} only");
}

/// The undos 475's must run before refuse while it stands, and change nothing;
/// so does 475's own over a body it does not know.
#[sqlx::test(migrations = false)]
async fn the_older_undos_run_only_after_475s(pool: PgPool) {
    migrate_to(&pool, 476).await;
    let before = catalog(&pool).await;
    let refused = |sql: String, words: &'static str| {
        let pool = pool.clone();
        async move {
            let mut conn = pool.acquire().await.expect("acquire").detach();
            let e = sqlx::raw_sql(&sql)
                .execute(&mut conn)
                .await
                .expect_err("475 still stands");
            let db = e.as_database_error().expect("a database refusal");
            assert_eq!(db.code().as_deref(), Some("55000"), "{db}");
            assert!(db.message().contains(words), "{db}");
        }
    };
    for undo in ["470", "406", "368"] {
        refused(
            repo_file(&format!("docs/runbooks/{undo}-undo.sql")),
            "Run 475-undo.sql first; nothing was changed",
        )
        .await;
        assert_eq!(catalog(&pool).await, before, "{undo}");
    }
    // 405's asks for 470's first, then for 475's.
    let undo_405 = repo_file("docs/runbooks/405-undo.sql");
    refused(undo_405.clone(), "Run 470-undo.sql first").await;
    sqlx::query("ALTER FUNCTION public.epigraph_declared_edges_follow() RENAME TO away")
        .execute(&pool)
        .await
        .expect("as if 470 were undone");
    refused(undo_405, "Run 475-undo.sql first; nothing was changed").await;
    sqlx::query("ALTER FUNCTION public.away() RENAME TO epigraph_declared_edges_follow")
        .execute(&pool)
        .await
        .expect("back");
    // 476's acts ask 475's principal rule.
    refused(
        repo_file("docs/runbooks/475-undo.sql"),
        "Run 476-undo.sql first; nothing was changed",
    )
    .await;
    assert_eq!(catalog(&pool).await, before);
    sqlx::raw_sql(&repo_file("docs/runbooks/476-undo.sql"))
        .execute(&pool)
        .await
        .expect("476's undo");

    sqlx::raw_sql(
        "CREATE OR REPLACE FUNCTION public.epigraph_paper_edges_follow() RETURNS trigger \
         LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp \
         AS $$ BEGIN RETURN NULL; END $$",
    )
    .execute(&pool)
    .await
    .expect("a later body");
    refused(
        repo_file("docs/runbooks/475-undo.sql"),
        "undo the later migration first",
    )
    .await;
}
