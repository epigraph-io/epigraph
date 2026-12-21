//! Migration 435: the two plan membership definers follow the plan's OWNER
//! GROUP (ownership P1, "teams own"; backlog ee290133). An edit of a plan's
//! membership needs a live writer of the owner group; retiring one needs a
//! live ADMIN of it. The recorded submitter, its operator and their delegates
//! are no arm.
//!
//! * `the_435_bodies_start_from_414s_and_364s_and_the_undo_restores_them`
//! * `the_435_undo_refuses_a_foreign_body`
//! * `migration_435_refuses_over_an_add_plan_member_body_that_is_not_414s`
//! * `migration_435_refuses_over_a_retire_plan_members_body_that_is_not_364s`
//! * `a_submitter_its_operator_and_a_delegate_who_write_no_plan_group_are_refused_add_plan_member`
//! * `a_writer_of_the_plan_group_is_refused_retire_plan_members_and_its_admin_is_admitted`
//!
//! Each definer is called the way its tool calls it, on a transaction of an
//! APPLICATION-ROLE `ScopedPool` stamped from the principal (`begin_as`), so
//! the database's own check is what is measured, not the Rust gate in front
//! of it. `epigraph_add_plan_member` is also measured on the harness
//! SUPERUSER pool: its admission reads only the caller (never the login), so
//! the answer is the same there. `epigraph_retire_plan_members` keeps its
//! privileged-session arm (`epigraph_bypass()`, the maintenance runbooks), so
//! on the superuser pool only the Rust gate in front of it refuses; that gate
//! is measured by the MCP and API workflow tests.
//!
//! # Verified to fail
//!
//! Without 435 (the file moved out of `migrations/`), the add-member test
//! fails on the submitter (admitted, `submitter` arm) and the retire test on
//! the plan group's writer (admitted, 2 edges retired).

#[path = "viewer_fixture.rs"]
mod fixture;

#[path = "support/delegation_fixture.rs"]
mod delegation;

use epigraph_crypto::AgentSigner;
use epigraph_db::repos::{EdgeSigningKey, PlanMemberAdminAct};
use epigraph_db::{EdgeRepository, ScopedPool, SessionGucMode, Viewer, WorkflowRepository};
use sqlx::migrate::Migrator;
use sqlx::PgPool;
use std::borrow::Cow;
use uuid::Uuid;

static MIGRATOR: Migrator = sqlx::migrate!("../../migrations");

const MIGRATION_435: i64 = 435;

/// `md5(prosrc)` of 414's `epigraph_add_plan_member` and 364's
/// `epigraph_retire_plan_members(uuid, uuid[])`, the bodies 435 re-states
/// (and the bodies a deployed database carried when 435 was written).
const BODY_414_MD5: &str = "43124936e814e91cf90f6d9bef780ff5";
const BODY_364_MD5: &str = "603e410ab8257d0f4ec59b80ef3fece2";

/// `md5(prosrc)` of 435's two bodies (the undo's guard names them too).
const BODY_435_ADD_MD5: &str = "12ee078358f8f88b20f431f9d8108a10";
const BODY_435_RETIRE_MD5: &str = "b384b32f56dfba05fe2306c3e58d4fd5";

const ADD_SIG: &str = "public.epigraph_add_plan_member(uuid, uuid[], jsonb[], uuid[], \
     timestamptz[], bytea[], bytea[], uuid, uuid, uuid, boolean)";
const RETIRE_SIG: &str = "public.epigraph_retire_plan_members(uuid, uuid[])";

fn up_to(max: i64) -> Migrator {
    Migrator {
        migrations: Cow::Owned(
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
async fn migrate(pool: &PgPool, migrator: &Migrator) {
    let mut conn = pool.acquire().await.expect("acquire");
    migrator.run(&mut *conn).await.expect("migrate");
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
}

/// `(md5 of the add-member body, md5 of the retire body)`.
async fn bodies(pool: &PgPool) -> (String, String) {
    sqlx::query_as(&format!(
        "SELECT (SELECT md5(prosrc) FROM pg_proc WHERE oid = '{ADD_SIG}'::regprocedure), \
                (SELECT md5(prosrc) FROM pg_proc WHERE oid = '{RETIRE_SIG}'::regprocedure)"
    ))
    .fetch_one(pool)
    .await
    .expect("read the catalog")
}

fn undo_sql() -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/435-undo.sql"),
    )
    .expect("the 435 undo runbook")
}

fn sqlstate(e: &sqlx::Error) -> Option<String> {
    e.as_database_error()
        .and_then(sqlx::error::DatabaseError::code)
        .map(|c| c.into_owned())
}

/// The undo, run twice, puts 414's and 364's bodies back.
#[sqlx::test(migrations = false)]
async fn the_435_bodies_start_from_414s_and_364s_and_the_undo_restores_them(pool: PgPool) {
    migrate(&pool, &up_to(MIGRATION_435 - 1)).await;
    let before = bodies(&pool).await;
    assert_eq!(
        before,
        (BODY_414_MD5.to_string(), BODY_364_MD5.to_string()),
        "CALIBRATION: 414's and 364's bodies below 435"
    );
    migrate(&pool, &up_to(MIGRATION_435)).await;
    assert_eq!(
        bodies(&pool).await,
        (
            BODY_435_ADD_MD5.to_string(),
            BODY_435_RETIRE_MD5.to_string()
        ),
        "435 re-stated both bodies"
    );
    let undo = undo_sql();
    for run in 1..=2 {
        sqlx::raw_sql(&undo)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("the undo applies (run {run}): {e}"));
    }
    assert_eq!(bodies(&pool).await, before, "414's and 364's bodies again");
}

const FOREIGN_ADD: &str = "CREATE OR REPLACE FUNCTION public.epigraph_add_plan_member(\
     p_workflow uuid, p_steps uuid[], p_properties jsonb[], p_ids uuid[], \
     p_created_at timestamptz[], p_digests bytea[], p_signatures bytea[], p_signer uuid, \
     p_admin_client uuid, p_admin_jti uuid, p_any_state boolean) \
     RETURNS TABLE (out_step uuid, out_id uuid, out_properties jsonb, \
                    out_valid_from timestamptz, out_valid_to timestamptz, \
                    out_created_at timestamptz) \
     LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp \
     AS $$ BEGIN RETURN; END $$";

const FOREIGN_RETIRE: &str = "CREATE OR REPLACE FUNCTION public.epigraph_retire_plan_members(\
     p_workflow uuid, p_edges uuid[]) RETURNS bigint \
     LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp \
     AS $$ BEGIN RETURN 0; END $$";

/// The undo refuses over a body that is neither 435's nor 414's / 364's, and
/// changes nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn the_435_undo_refuses_a_foreign_body(pool: PgPool) {
    sqlx::raw_sql(FOREIGN_ADD)
        .execute(&pool)
        .await
        .expect("a re-statement made after 435");
    let at = bodies(&pool).await;
    let e = sqlx::raw_sql(&undo_sql())
        .execute(&pool)
        .await
        .expect_err("the undo refuses a foreign body");
    assert_eq!(sqlstate(&e).as_deref(), Some("55000"), "{e}");
    assert_eq!(bodies(&pool).await, at, "nothing changed");
}

/// 435 run over `foreign` (a body that is not the one it was written from)
/// refuses 55000: nothing is changed and 435 is not recorded as applied.
async fn migration_435_refuses_over(pool: &PgPool, foreign: &str) {
    migrate(pool, &up_to(MIGRATION_435 - 1)).await;
    sqlx::raw_sql(foreign)
        .execute(pool)
        .await
        .expect("a re-statement made outside 414 / 364");
    let at = bodies(pool).await;
    let mut conn = pool.acquire().await.expect("acquire");
    let e = up_to(MIGRATION_435)
        .run(&mut *conn)
        .await
        .expect_err("435 refuses over a foreign body");
    drop(conn.detach());
    let code = match &e {
        sqlx::migrate::MigrateError::Execute(err)
        | sqlx::migrate::MigrateError::ExecuteMigration(err, _) => sqlstate(err),
        _ => None,
    };
    assert_eq!(code.as_deref(), Some("55000"), "{e}");
    assert_eq!(bodies(pool).await, at, "nothing was changed");
    let applied: Option<i64> =
        sqlx::query_scalar("SELECT version FROM _sqlx_migrations WHERE version = $1")
            .bind(MIGRATION_435)
            .fetch_optional(pool)
            .await
            .expect("read _sqlx_migrations");
    assert_eq!(applied, None, "435 is not recorded as applied");
}

#[sqlx::test(migrations = false)]
async fn migration_435_refuses_over_an_add_plan_member_body_that_is_not_414s(pool: PgPool) {
    migration_435_refuses_over(&pool, FOREIGN_ADD).await;
}

#[sqlx::test(migrations = false)]
async fn migration_435_refuses_over_a_retire_plan_members_body_that_is_not_364s(pool: PgPool) {
    migration_435_refuses_over(&pool, FOREIGN_RETIRE).await;
}

// ===================================================================
// The definers' admission
// ===================================================================

/// A public `workflows` row `canonical` (generation 0) in `group`, recording
/// `submitter`.
async fn plan(pool: &PgPool, canonical: &str, group: Uuid, submitter: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO workflows (id, canonical_name, generation, goal, metadata, visibility, \
                                owner_group_id) \
         VALUES ($1, $2, 0, $3, $4, 'public', $5)",
    )
    .bind(id)
    .bind(canonical)
    .bind(format!("{canonical} goal"))
    .bind(serde_json::json!({ "epigraph_submitted_by": submitter.to_string() }))
    .bind(group)
    .execute(pool)
    .await
    .expect("seed a workflows row");
    id
}

/// The application-role `ScopedPool` the request DSN is.
async fn app_scoped(pool: &PgPool) -> ScopedPool {
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(pool)
            .await
            .expect("read epigraph_app");
    assert!(
        !bypassrls,
        "epigraph_app holds BYPASSRLS: the arms are vacuous"
    );
    ScopedPool::connect_downgraded_for_tests(
        &fixture::database_url_for(pool).await,
        SessionGucMode::Session,
        "epigraph_app",
    )
    .await
    .expect("app-role ScopedPool")
}

type Refusal = (String, String);

fn refusal(e: &sqlx::Error) -> Refusal {
    let d = e.as_database_error().expect("a database error");
    (
        d.code().map(|c| c.to_string()).unwrap_or_default(),
        d.message().to_string(),
    )
}

/// `add_step`'s membership write through the definer, on a transaction of
/// `scoped` stamped from `principal`, committed on success.
async fn add_member_as(
    pool: &PgPool,
    scoped: &ScopedPool,
    principal: Uuid,
    key: EdgeSigningKey<'_>,
    workflow: Uuid,
    step: Uuid,
    admin: Option<PlanMemberAdminAct>,
) -> Result<Uuid, Refusal> {
    let viewer = Viewer::resolve(pool, principal).await.expect("resolve");
    let mut tx = scoped.begin_as(&viewer).await.expect("begin_as");
    let r = EdgeRepository::create_plan_member_by_definer_signed_conn(
        &mut tx,
        Some(key),
        workflow,
        step,
        serde_json::json!({"level": 2}),
        admin,
    )
    .await;
    match r {
        Ok((row, _)) => {
            tx.commit().await.expect("commit");
            Ok(row.id)
        }
        Err(epigraph_db::DbError::QueryFailed { source }) => Err(refusal(&source)),
        Err(e) => panic!("an unexpected error: {e}"),
    }
}

/// delete_step's membership retirement through the definer, on a transaction
/// of `scoped` stamped from `principal`, committed on success.
async fn retire_as(
    pool: &PgPool,
    scoped: &ScopedPool,
    principal: Uuid,
    workflow: Uuid,
    edges: &[Uuid],
) -> Result<u64, Refusal> {
    let viewer = Viewer::resolve(pool, principal).await.expect("resolve");
    let mut tx = scoped.begin_as(&viewer).await.expect("begin_as");
    match WorkflowRepository::retire_plan_members(&mut tx, workflow, edges).await {
        Ok(n) => {
            tx.commit().await.expect("commit");
            Ok(n)
        }
        Err(e) => Err(refusal(&e)),
    }
}

/// A signer agent whose registered key verifies the edges it attests.
async fn signer_agent(pool: &PgPool, signer: &AgentSigner) -> Uuid {
    let (agent, _) = fixture::seed_agent_with_group(pool, "m435-signer").await;
    sqlx::query("UPDATE agents SET public_key = $2 WHERE id = $1")
        .bind(agent)
        .bind(signer.public_key().as_slice())
        .execute(pool)
        .await
        .expect("register the signer's key");
    agent
}

/// An active oauth client of `agent` granting `claims:admin`.
async fn admin_client(pool: &PgPool, agent: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    let scopes = vec!["claims:admin".to_string()];
    sqlx::query(
        "INSERT INTO oauth_clients (id, client_id, client_name, client_type, allowed_scopes, \
                                    granted_scopes, status, agent_id) \
         VALUES ($1, $2, 'm435 client', 'human', $3, $3, 'active', $4)",
    )
    .bind(id)
    .bind(format!("m435-{id}"))
    .bind(&scopes)
    .bind(agent)
    .execute(pool)
    .await
    .expect("the client record");
    id
}

async fn executes_count(pool: &PgPool, workflow: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM edges WHERE source_id = $1 AND relationship = 'executes'",
    )
    .bind(workflow)
    .fetch_one(pool)
    .await
    .expect("count members")
}

/// The plan's recorded submitter `s` (an agent linked to the human `o`), that
/// operator `o`, and `d` (another agent live-linked to `o`) write none of the
/// plan's owner group `g`: each is refused WFO07 (42501) by the DATABASE, with
/// nothing written, on the application role and on the superuser harness. A
/// writer of `g` and a live `claims:admin` act are still admitted (the
/// premise that each refusal is the caller's, not the plan's).
#[sqlx::test(migrations = "../../migrations")]
async fn a_submitter_its_operator_and_a_delegate_who_write_no_plan_group_are_refused_add_plan_member(
    pool: PgPool,
) {
    fixture::grant_app_privileges(&pool, "epigraph_app").await;
    let (m, _) = fixture::seed_human_operator(&pool, "m435-team-admin").await;
    let g = fixture::verb_team_group(&pool, "m435-team", m).await;
    let (w, _) = fixture::seed_human_operator(&pool, "m435-team-writer").await;
    fixture::verb_team_group_add(&pool, g, w, "writer").await;
    let (o, _) = delegation::human_operator(&pool, "m435-operator").await;
    let s = delegation::linked_principal(&pool, o, "m435-submitter").await;
    let d = delegation::linked_principal(&pool, o, "m435-delegate").await;
    let (z, _) = fixture::seed_human_operator(&pool, "m435-claims-admin").await;
    let z_client = admin_client(&pool, z).await;
    let (author, _) = fixture::seed_agent_with_group(&pool, "m435-step-author").await;
    let signer = AgentSigner::from_bytes(&[0x43; 32]).expect("signer");
    let signer_id = signer_agent(&pool, &signer).await;
    let key = EdgeSigningKey {
        signer: &signer,
        signer_id,
    };

    for (harness, scoped) in [
        ("app role", app_scoped(&pool).await),
        ("superuser", fixture::scoped_pool(&pool).await),
    ] {
        let wf = plan(&pool, &format!("m435-plan-{harness}"), g, s).await;
        let step =
            fixture::seed_public_claim(&pool, author, &format!("m435 step ({harness})")).await;
        for (label, principal) in [
            ("the recorded submitter", s),
            ("the submitter's operator", o),
            ("a delegate of the submitter's operator", d),
        ] {
            let (code, message) = add_member_as(&pool, &scoped, principal, key, wf, step, None)
                .await
                .expect_err(&format!("{harness}: {label} is refused"));
            assert_eq!(code, "42501", "{harness}: {label}: {message}");
            assert!(
                message.starts_with("WFO07:"),
                "{harness}: {label}: {message}"
            );
            assert_eq!(executes_count(&pool, wf).await, 0, "{harness}: {label}");
        }
        // PREMISE: the plan and the step are writable by its owner group's
        // writer, and by a live claims:admin act.
        add_member_as(&pool, &scoped, w, key, wf, step, None)
            .await
            .unwrap_or_else(|e| panic!("{harness}: the owner group's writer is admitted: {e:?}"));
        let step2 =
            fixture::seed_public_claim(&pool, author, &format!("m435 step 2 ({harness})")).await;
        add_member_as(
            &pool,
            &scoped,
            z,
            key,
            wf,
            step2,
            Some(PlanMemberAdminAct {
                client_id: z_client,
                token_jti: Uuid::new_v4(),
            }),
        )
        .await
        .unwrap_or_else(|e| panic!("{harness}: the audited admin act is admitted: {e:?}"));
        assert_eq!(executes_count(&pool, wf).await, 2, "{harness}");
    }
}

/// A plan in team `g` (admin `m`, writer `w`) with two in-force members: `e1`
/// owned by `g` (413's source-owned rule) and `e2` re-owned to `w`'s own group
/// (a legacy edge whose owner `w` writes). On the application role, `w` is
/// refused WFO05 (42501) for either, nothing moving: neither the plan group's
/// writer arm nor the per-edge owner arm admits a retirement. `m`, the
/// group's admin, retires both.
#[sqlx::test(migrations = "../../migrations")]
async fn a_writer_of_the_plan_group_is_refused_retire_plan_members_and_its_admin_is_admitted(
    pool: PgPool,
) {
    fixture::grant_app_privileges(&pool, "epigraph_app").await;
    let (m, _) = fixture::seed_human_operator(&pool, "m435r-team-admin").await;
    let g = fixture::verb_team_group(&pool, "m435r-team", m).await;
    let (w, w_own) = fixture::seed_human_operator(&pool, "m435r-team-writer").await;
    fixture::verb_team_group_add(&pool, g, w, "writer").await;
    let wf = plan(&pool, "m435r-plan", g, w).await;
    let mut edges = Vec::new();
    for i in 0..2 {
        let c = fixture::seed_public_claim(&pool, w, &format!("m435r step {i}")).await;
        let e: Uuid = sqlx::query_scalar(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                                properties) \
             VALUES ($1, 'workflow', $2, 'claim', 'executes', \
                     jsonb_build_object('plan_index', $3::int)) RETURNING id",
        )
        .bind(wf)
        .bind(c)
        .bind(i)
        .fetch_one(&pool)
        .await
        .expect("seed an executes edge");
        edges.push(e);
    }
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *tx)
        .await
        .expect("triggers off for the legacy owner");
    sqlx::query("UPDATE edges SET owner_group_id = $2 WHERE id = $1")
        .bind(edges[1])
        .bind(w_own)
        .execute(&mut *tx)
        .await
        .expect("re-own the legacy edge");
    tx.commit().await.expect("commit");
    let owners: Vec<Uuid> =
        sqlx::query_scalar("SELECT owner_group_id FROM edges WHERE id = ANY($1) ORDER BY id")
            .bind(&edges)
            .fetch_all(&pool)
            .await
            .expect("owners");
    assert!(
        owners.contains(&g) && owners.contains(&w_own),
        "PREMISE: one edge is the plan group's, one the writer's own group's"
    );

    let scoped = app_scoped(&pool).await;
    for (label, ids) in [
        ("the plan group's edge", vec![edges[0]]),
        ("an edge of a group the writer writes", vec![edges[1]]),
    ] {
        let (code, message) = retire_as(&pool, &scoped, w, wf, &ids)
            .await
            .expect_err(&format!("{label}: the plan group's writer is refused"));
        assert_eq!(code, "42501", "{label}: {message}");
        assert!(message.starts_with("WFO05:"), "{label}: {message}");
    }
    let open: i64 =
        sqlx::query_scalar("SELECT count(*) FROM edges WHERE id = ANY($1) AND valid_to IS NULL")
            .bind(&edges)
            .fetch_one(&pool)
            .await
            .expect("open edges");
    assert_eq!(open, 2, "nothing was retired");

    assert_eq!(
        retire_as(&pool, &scoped, m, wf, &edges).await,
        Ok(2),
        "the plan group's admin retires both"
    );
}
