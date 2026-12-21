//! Migration 364: workflow lifecycle in `workflows.retired_at` and on the
//! `executes` membership edge, not in `truth_value` (backlog 99f6dd92).
//!
//! A fresh database has no pre-364 rows, so these tests migrate to the last
//! migration below 364, seed the shapes the pre-364 writers left (a row
//! `deprecate_workflow` set to 0.05, a step `delete_step` set to 0.05, a step a
//! hierarchical deprecation retired and marked), apply 364, and read the
//! backfill. The undo test applies `docs/runbooks/364-undo.sql` twice.
//!
//! * `the_364_backfill_retires_the_sentinel_rows_and_the_heads_deleted_step`
//! * `the_364_undo_returns_the_catalog_below_364_and_the_sentinel`
//!
//! * `the_364_membership_definer_admits_the_plan_owner_group_and_no_one_else`
//!
//! The re-bodied admin definer is pinned by
//! `workflows_update_owner_scope.rs::the_admin_deprecation_rechecks_the_live_grant_and_audits`.

#[path = "viewer_fixture.rs"]
mod fixture;

use sqlx::PgPool;
use std::collections::BTreeSet;
use uuid::Uuid;

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

/// The last migration below 364 in this tree (computed, so a migration merged
/// below 364 later is part of "below" for the undo's catalog comparison).
fn below() -> i64 {
    MIGRATOR
        .migrations
        .iter()
        .map(|m| m.version)
        .filter(|v| *v < 364)
        .max()
        .expect("migrations below 364")
}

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

fn repo_file(rel: &str) -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(rel),
    )
    .unwrap_or_else(|e| panic!("{rel}: {e}"))
}

async fn agent(pool: &PgPool) -> Uuid {
    let id = Uuid::new_v4();
    let pk: Vec<u8> = id.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query("INSERT INTO agents (id, public_key, agent_type) VALUES ($1, $2, 'system')")
        .bind(id)
        .bind(pk)
        .execute(pool)
        .await
        .expect("seed an agent");
    id
}

async fn workflow(pool: &PgPool, canonical: &str, generation: i32, truth: f64) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO workflows (id, canonical_name, generation, goal, metadata, truth_value) \
         VALUES ($1, $2, $3, $4, '{}'::jsonb, $5)",
    )
    .bind(id)
    .bind(canonical)
    .bind(generation)
    .bind(format!("{canonical} goal {generation}"))
    .bind(truth)
    .execute(pool)
    .await
    .expect("seed a workflows row");
    id
}

/// A level-2 step claim with `truth`, current or not, with `properties`
/// merged over `{"level": 2}`.
async fn step(
    pool: &PgPool,
    agent: Uuid,
    text: &str,
    truth: f64,
    current: bool,
    extra: serde_json::Value,
) -> Uuid {
    let id = Uuid::new_v4();
    let mut props = serde_json::json!({"level": 2});
    if let (Some(p), Some(e)) = (props.as_object_mut(), extra.as_object()) {
        for (k, v) in e {
            p.insert(k.clone(), v.clone());
        }
    }
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, agent_id, truth_value, is_current, \
                             properties, step_lineage_id) \
         VALUES ($1, $2, sha256(convert_to($2, 'UTF8')), $3, $4, $5, $6, $7)",
    )
    .bind(id)
    .bind(text)
    .bind(agent)
    .bind(truth)
    .bind(current)
    .bind(props)
    .bind(Uuid::new_v4())
    .execute(pool)
    .await
    .expect("seed a step claim");
    id
}

async fn executes(pool: &PgPool, workflow: Uuid, claim: Uuid, plan_index: i64) {
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            properties) \
         VALUES ($1, 'workflow', $2, 'claim', 'executes', jsonb_build_object('plan_index', $3))",
    )
    .bind(workflow)
    .bind(claim)
    .bind(plan_index)
    .execute(pool)
    .await
    .expect("seed an executes edge");
}

async fn retired_at_set(pool: &PgPool, id: Uuid) -> bool {
    sqlx::query_scalar("SELECT retired_at IS NOT NULL FROM workflows WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("read retired_at")
}

async fn truth(pool: &PgPool, table: &str, id: Uuid) -> f64 {
    sqlx::query_scalar(&format!("SELECT truth_value FROM {table} WHERE id = $1"))
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("read truth")
}

async fn edge_open(pool: &PgPool, workflow: Uuid, claim: Uuid) -> bool {
    sqlx::query_scalar(
        "SELECT valid_to IS NULL FROM edges \
          WHERE source_id = $1 AND target_id = $2 AND relationship = 'executes'",
    )
    .bind(workflow)
    .bind(claim)
    .fetch_one(pool)
    .await
    .expect("read the executes edge")
}

/// (a) every row at the old deprecation value is retired, the live ones are
/// not, and no `truth_value` moves; (b) the lineage HEAD's membership edge into
/// a current step at 0.05 with no deprecation marker is retired, while the
/// same claim's edge from an OLDER generation, a marked (deprecation-retired)
/// step's edge, a live step's edge, and the edge of a head created after its
/// 0.05 claim last changed stay open. Re-applying the section-3
/// statements changes nothing more.
#[sqlx::test(migrations = false)]
async fn the_364_backfill_retires_the_sentinel_rows_and_the_heads_deleted_step(pool: PgPool) {
    migrate(&pool, &up_to(below())).await;
    let a = agent(&pool).await;
    let name = "m364-backfill";
    let gen0 = workflow(&pool, name, 0, 1.0).await;
    let head = workflow(&pool, name, 1, 1.0).await;
    let deprecated = workflow(&pool, "m364-deprecated", 0, 0.05).await;
    let f32_trip = workflow(&pool, "m364-f32", 0, f64::from(0.05_f32)).await;
    let low_but_live = workflow(&pool, "m364-low-belief", 0, 0.2).await;

    let deleted = step(
        &pool,
        a,
        "m364 deleted step",
        0.05,
        true,
        serde_json::json!({}),
    )
    .await;
    let live = step(
        &pool,
        a,
        "m364 live step",
        0.99,
        true,
        serde_json::json!({}),
    )
    .await;
    let marked = step(
        &pool,
        a,
        "m364 deprecation-retired step",
        0.05,
        true,
        serde_json::json!({"workflow_deprecation_retired": {"truth_value": 0.9}}),
    )
    .await;
    for wf in [gen0, head] {
        executes(&pool, wf, live, 0).await;
        executes(&pool, wf, deleted, 1).await;
        executes(&pool, wf, marked, 2).await;
    }
    // A head ingested AFTER its step claim last changed: the claim was
    // already at 0.05 (deleted on an older generation, or a belief that fell
    // there) when this head was created to execute it, so no `delete_step`
    // on this head wrote it.
    let kept = step(
        &pool,
        a,
        "m364 step re-ingested at a low belief",
        0.05,
        true,
        serde_json::json!({}),
    )
    .await;
    let reingested = workflow(&pool, "m364-reingested", 0, 1.0).await;
    sqlx::query("UPDATE workflows SET created_at = now() + interval '1 minute' WHERE id = $1")
        .bind(reingested)
        .execute(&pool)
        .await
        .expect("a head created after the claim's last change");
    executes(&pool, reingested, kept, 0).await;

    migrate(&pool, &up_to(364)).await;

    assert!(
        retired_at_set(&pool, deprecated).await,
        "a 0.05 row is retired"
    );
    assert!(
        retired_at_set(&pool, f32_trip).await,
        "0.05 through an f32 round trip is retired"
    );
    for live_row in [gen0, head, low_but_live] {
        assert!(
            !retired_at_set(&pool, live_row).await,
            "a row above 0.05 stays live ({live_row})"
        );
    }
    assert_eq!(
        truth(&pool, "workflows", deprecated).await,
        0.05,
        "no reset"
    );
    assert_eq!(truth(&pool, "workflows", low_but_live).await, 0.2);

    assert!(
        !edge_open(&pool, head, deleted).await,
        "the head's membership edge into the deleted step is retired"
    );
    assert!(
        edge_open(&pool, gen0, deleted).await,
        "an older generation's plan is left as it was"
    );
    assert!(edge_open(&pool, head, live).await, "a live step stays");
    assert!(
        edge_open(&pool, reingested, kept).await,
        "a head created after its step claim last changed executes it on purpose"
    );
    assert!(
        edge_open(&pool, head, marked).await,
        "a deprecation-retired (marked) step is not a delete_step"
    );
    assert_eq!(
        truth(&pool, "claims", deleted).await,
        0.05,
        "the step claim's truth is not restored"
    );

    // Section 3 re-run, as the runbook asks after the binary swap.
    let at: Option<chrono::DateTime<chrono::Utc>> =
        sqlx::query_scalar("SELECT retired_at FROM workflows WHERE id = $1")
            .bind(deprecated)
            .fetch_one(&pool)
            .await
            .expect("retired_at");
    let migration = repo_file("migrations/364_workflow_retired_at.sql");
    let section = migration
        .split("-- 3. THE BACKFILL\n-- ===")
        .nth(1)
        .and_then(|s| s.split("-- 4. THE ADMIN DEFINER").next())
        .and_then(|s| s.split_once('\n').map(|(_, rest)| rest))
        .expect("section 3 of the migration");
    let section = section.trim_end_matches(|c: char| c == '=' || c == '-' || c.is_whitespace());
    sqlx::raw_sql(section)
        .execute(&pool)
        .await
        .expect("section 3 re-runs");
    let again: Option<chrono::DateTime<chrono::Utc>> =
        sqlx::query_scalar("SELECT retired_at FROM workflows WHERE id = $1")
            .bind(deprecated)
            .fetch_one(&pool)
            .await
            .expect("retired_at");
    assert_eq!(again, at, "a re-run keeps the first retirement time");
    assert!(edge_open(&pool, gen0, deleted).await);
}

/// The catalog parts 364 touches: the `workflows` columns, and the two
/// definers it re-bodies (body md5, owner, ACL).
async fn catalog(pool: &PgPool) -> BTreeSet<String> {
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT 'col ' || a.attname || ' ' || format_type(a.atttypid, a.atttypmod) \
           FROM pg_attribute a \
          WHERE a.attrelid = 'public.workflows'::regclass AND a.attnum > 0 \
            AND NOT a.attisdropped \
         UNION ALL \
         SELECT 'fn ' || p.proname || '(' || pg_get_function_identity_arguments(p.oid) || ') ' \
                || md5(pg_get_functiondef(p.oid)) || ' ' || p.proowner::regrole::text || ' ' \
                || COALESCE(p.proacl::text, '-') \
           FROM pg_proc p \
          WHERE p.pronamespace = 'public'::regnamespace \
            AND p.proname IN ('epigraph_admin_deprecate_workflow_row', \
                              'epigraph_plan_step_skeleton', \
                              'epigraph_retire_plan_members')",
    )
    .fetch_all(pool)
    .await
    .expect("catalog");
    rows.into_iter().collect()
}

/// The undo writes 0.05 back on every row a 364 binary retired (so the
/// pre-364 readers hide it), restores both definer bodies byte for byte, and
/// drops the column; a second run changes nothing.
#[sqlx::test(migrations = false)]
async fn the_364_undo_returns_the_catalog_below_364_and_the_sentinel(pool: PgPool) {
    migrate(&pool, &up_to(below())).await;
    let before = catalog(&pool).await;
    migrate(&pool, &up_to(364)).await;
    let through = catalog(&pool).await;
    assert!(
        through
            .iter()
            .any(|e| e == "col retired_at timestamp with time zone"),
        "CALIBRATION: 364 adds the column"
    );
    assert_ne!(through, before, "CALIBRATION: 364 changes the catalog");

    let retired = workflow(&pool, "m364-undo-retired", 0, 1.0).await;
    let live = workflow(&pool, "m364-undo-live", 0, 1.0).await;
    sqlx::query("UPDATE workflows SET retired_at = now() WHERE id = $1")
        .bind(retired)
        .execute(&pool)
        .await
        .expect("retire as a 364 binary does");

    let undo = repo_file("docs/runbooks/364-undo.sql");
    for run in ["first", "second"] {
        sqlx::raw_sql(&undo)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("the {run} run of the undo applies: {e}"));
        let after = catalog(&pool).await;
        assert_eq!(
            after.symmetric_difference(&before).collect::<Vec<_>>(),
            Vec::<&String>::new(),
            "after the {run} run the catalog is exactly the one below 364"
        );
    }
    assert_eq!(truth(&pool, "workflows", retired).await, 0.05);
    assert_eq!(truth(&pool, "workflows", live).await, 1.0);
}

/// A public `workflows` row owned by `group` (the row's declared tenancy).
async fn owned_workflow(pool: &PgPool, canonical: &str, group: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO workflows (id, canonical_name, generation, goal, metadata, visibility, \
                                owner_group_id) \
         VALUES ($1, $2, 0, $3, '{}'::jsonb, 'public', $4)",
    )
    .bind(id)
    .bind(canonical)
    .bind(format!("{canonical} goal"))
    .bind(group)
    .execute(pool)
    .await
    .expect("seed a workflows row");
    id
}

/// An `executes` edge as the shared system agent's legacy plans left them:
/// owned by a group no application caller writes (the world group). Since
/// migration 413 a both-public edge with a workflow end takes its source
/// end's group at INSERT, so the legacy owner is put back with the triggers
/// off (`session_replication_role = replica`, the harness superuser only), the
/// state 413's deploy-time re-own has not yet moved. Returns `(edge,
/// owner_group_id)`.
async fn legacy_executes(pool: &PgPool, workflow: Uuid, claim: Uuid) -> (Uuid, Option<Uuid>) {
    let mut tx = pool.begin().await.expect("begin");
    let edge: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            properties) \
         VALUES ($1, 'workflow', $2, 'claim', 'executes', '{\"plan_index\": 0}'::jsonb) \
         RETURNING id",
    )
    .bind(workflow)
    .bind(claim)
    .fetch_one(&mut *tx)
    .await
    .expect("seed an executes edge");
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *tx)
        .await
        .expect("triggers off for the legacy owner");
    let owner: Option<Uuid> = sqlx::query_scalar(
        "UPDATE edges SET owner_group_id = '00000000-0000-0000-0000-000000000000'::uuid \
          WHERE id = $1 RETURNING owner_group_id",
    )
    .bind(edge)
    .fetch_one(&mut *tx)
    .await
    .expect("the legacy world owner");
    tx.commit().await.expect("commit");
    (edge, owner)
}

async fn edge_is_open(pool: &PgPool, edge: Uuid) -> bool {
    sqlx::query_scalar("SELECT valid_to IS NULL FROM edges WHERE id = $1")
        .bind(edge)
        .fetch_one(pool)
        .await
        .expect("read the edge")
}

/// `epigraph_retire_plan_members(workflow, edges)` as the APPLICATION role,
/// stamped as `principal`'s session that writes `writable` only: `Ok(rows)`
/// or `Err((SQLSTATE, message))`.
async fn retire_as_app(
    pool: &PgPool,
    principal: Uuid,
    writable: Uuid,
    workflow: Uuid,
    edges: Vec<Uuid>,
) -> Result<i64, (String, String)> {
    fixture::as_role(pool, "epigraph_app", move |mut conn| async move {
        sqlx::query(
            "SELECT set_config('epigraph.writable_group_ids', $1, false), \
                    set_config('epigraph.principal_id', $2, false)",
        )
        .bind(writable.to_string())
        .bind(principal.to_string())
        .execute(&mut *conn)
        .await
        .expect("stamp the writable group and the principal");
        let r = sqlx::query_scalar::<_, i64>("SELECT public.epigraph_retire_plan_members($1, $2)")
            .bind(workflow)
            .bind(edges)
            .fetch_one(&mut *conn)
            .await
            .map_err(|e| {
                let d = e.as_database_error().expect("a database error");
                (
                    d.code().map(|c| c.to_string()).unwrap_or_default(),
                    d.message().to_string(),
                )
            });
        sqlx::query("RESET epigraph.writable_group_ids")
            .execute(&mut *conn)
            .await
            .expect("reset the stamp");
        sqlx::query("RESET epigraph.principal_id")
            .execute(&mut *conn)
            .await
            .expect("reset the principal");
        (conn, r)
    })
    .await
}

/// Migration 364's membership definer (re-bodied by 435 to the owner
/// group's ADMIN), called directly by the application role (a caller that
/// skips `delete_step`'s authority gate):
///
/// * an admin of the plan's owner group retires a legacy edge another group
///   owns (PREMISE: the edge's owner is not the row's), which 117's
///   `edges_update_owner` would refuse it on the stamp;
/// * an admin of neither the plan's owner group nor the edge's is refused
///   (WFO05, 42501) and nothing moves, and it gets the same answer for an
///   id that names no edge or an edge of another plan (no membership
///   oracle);
/// * an edge of ANOTHER workflow named with a plan the caller owns is
///   refused (WFO06, 22023), all or nothing, even beside an edge it may
///   retire; so is an edge already retired.
#[sqlx::test(migrations = "../../migrations")]
async fn the_364_membership_definer_admits_the_plan_owner_group_and_no_one_else(pool: PgPool) {
    fixture::grant_app_privileges(&pool, "epigraph_app").await;
    let (agent, mine) = fixture::seed_agent_with_group(&pool, "m364-plan-owner").await;
    let (_other_agent, theirs) = fixture::seed_agent_with_group(&pool, "m364-other-owner").await;
    let own_plan = owned_workflow(&pool, "m364-own-plan", mine).await;
    let their_plan = owned_workflow(&pool, "m364-their-plan", theirs).await;
    let c1 = fixture::seed_public_claim(&pool, agent, "m364 own plan step").await;
    let c2 = fixture::seed_public_claim(&pool, agent, "m364 their plan step").await;
    let c3 = fixture::seed_public_claim(&pool, agent, "m364 own plan second step").await;
    let (mine_edge, mine_edge_owner) = legacy_executes(&pool, own_plan, c1).await;
    let (second_edge, _) = legacy_executes(&pool, own_plan, c3).await;
    let (their_edge, their_edge_owner) = legacy_executes(&pool, their_plan, c2).await;
    assert_ne!(
        mine_edge_owner,
        Some(mine),
        "PREMISE: the legacy edge is not owned by the plan's owner group"
    );
    assert_ne!(
        their_edge_owner,
        Some(mine),
        "PREMISE: nor is the other plan's"
    );

    // A writer of neither group: refused, nothing written.
    let refused = retire_as_app(&pool, agent, mine, their_plan, vec![their_edge]).await;
    let (code, message) = refused.expect_err("a non-writer of the plan's group is refused");
    assert_eq!(code, "42501", "{message}");
    assert!(message.starts_with("WFO05:"), "{message}");
    assert!(edge_is_open(&pool, their_edge).await, "nothing written");

    // No membership oracle: to that same non-writer, an id that names no
    // edge at all, and an edge of the plan it may not write, answer exactly
    // as a real member does (WFO05 before any membership check).
    for (label, ids) in [
        ("an unknown id", vec![Uuid::new_v4()]),
        ("an edge of another plan", vec![mine_edge]),
    ] {
        let refused = retire_as_app(&pool, agent, mine, their_plan, ids).await;
        let (code, message) = refused.expect_err(label);
        assert_eq!(code, "42501", "{label}: {message}");
        assert!(message.starts_with("WFO05:"), "{label}: {message}");
    }
    assert!(edge_is_open(&pool, mine_edge).await, "nothing written");

    // Another plan's edge, named with the caller's own plan: refused whole.
    let mixed = retire_as_app(&pool, agent, mine, own_plan, vec![mine_edge, their_edge]).await;
    let (code, message) = mixed.expect_err("an edge of another plan is refused");
    assert_eq!(code, "22023", "{message}");
    assert!(message.starts_with("WFO06:"), "{message}");
    assert!(edge_is_open(&pool, mine_edge).await, "all or nothing");
    assert!(edge_is_open(&pool, their_edge).await, "all or nothing");

    // The plan's owner-group admin retires its own plan's legacy edges (a
    // writer of the group is refused since 435:
    // `workflow_plan_member_owner_group_435.rs`).
    assert_eq!(
        retire_as_app(&pool, agent, mine, own_plan, vec![mine_edge, second_edge]).await,
        Ok(2)
    );
    assert!(!edge_is_open(&pool, mine_edge).await);
    assert!(!edge_is_open(&pool, second_edge).await);
    assert!(
        edge_is_open(&pool, their_edge).await,
        "the other plan untouched"
    );

    // An edge already retired is no in-force member.
    let again = retire_as_app(&pool, agent, mine, own_plan, vec![mine_edge]).await;
    assert_eq!(again.map_err(|(c, _)| c), Err("22023".to_string()));
    assert_eq!(
        retire_as_app(&pool, agent, mine, own_plan, vec![]).await,
        Ok(0)
    );
}
