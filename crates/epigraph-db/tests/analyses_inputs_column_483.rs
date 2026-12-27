//! Migration 483 drops `analyses.input_evidence_ids`, unless an array still
//! holds the only record of an input that exists (backlog 93184de6).
//!
//! * an array entry that exists as evidence or as a claim, with no
//!   `interpreted_by` edge onto its analysis, refuses the drop (55000) and
//!   nothing changes, also when an edge of another relationship ties the two;
//!   the same database passes once the `interpreted_by` edge is written;
//! * a current or a retired edge is the link, and an id that names no row is
//!   no reason to refuse;
//! * a role that cannot read every row is refused (42501) before the check;
//! * `docs/runbooks/483-undo.sql` restores the column as it was declared,
//!   empty, and can run twice.

#[path = "viewer_fixture.rs"]
mod fixture;

use sqlx::PgPool;
use uuid::Uuid;

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");
const UP: &str = include_str!("../../../migrations/483_drop_analyses_input_evidence_ids.sql");
const UNDO: &str = include_str!("../../../docs/runbooks/483-undo.sql");

/// The database just below 483.
async fn below_483(pool: &PgPool) {
    let migrator = sqlx::migrate::Migrator {
        migrations: std::borrow::Cow::Owned(
            MIGRATOR
                .migrations
                .iter()
                .filter(|m| m.version < 483)
                .cloned()
                .collect(),
        ),
        ignore_missing: false,
        locking: true,
        no_tx: false,
    };
    let mut conn = pool.acquire().await.expect("acquire");
    migrator.run(&mut *conn).await.expect("migrate");
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
}

/// 483 in one transaction, as the migrator runs it.
async fn apply(pool: &PgPool) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::raw_sql(UP).execute(&mut *tx).await?;
    tx.commit().await
}

/// `(type, default, nullable)` of the column; `None` when it is gone.
async fn column(pool: &PgPool) -> Option<(String, String, bool)> {
    sqlx::query_as(
        "SELECT format_type(a.atttypid, a.atttypmod), \
                COALESCE(pg_get_expr(d.adbin, d.adrelid), '-'), NOT a.attnotnull \
           FROM pg_attribute a \
           LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum \
          WHERE a.attrelid = 'public.analyses'::regclass \
            AND a.attname = 'input_evidence_ids' AND NOT a.attisdropped",
    )
    .fetch_optional(pool)
    .await
    .expect("read the column")
}

async fn arrays(pool: &PgPool) -> Vec<(Uuid, Vec<Uuid>)> {
    sqlx::query_as("SELECT id, input_evidence_ids FROM analyses ORDER BY id")
        .fetch_all(pool)
        .await
        .expect("read the arrays")
}

async fn analysis(pool: &PgPool, agent: Uuid, inputs: &[Uuid]) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO analyses (analysis_type, method_description, agent_id, input_evidence_ids) \
         VALUES ('t', '93184de6', $1, $2) RETURNING id",
    )
    .bind(agent)
    .bind(inputs)
    .fetch_one(pool)
    .await
    .expect("seed analysis")
}

async fn link(pool: &PgPool, source: Uuid, source_type: &str, analysis: Uuid) {
    edge(pool, source, source_type, "interpreted_by", analysis).await;
}

async fn edge(pool: &PgPool, source: Uuid, source_type: &str, relationship: &str, analysis: Uuid) {
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, $2, $3, 'analysis', $4)",
    )
    .bind(source)
    .bind(source_type)
    .bind(analysis)
    .bind(relationship)
    .execute(pool)
    .await
    .expect("write an edge onto the analysis");
}

fn refusal(err: &sqlx::Error) -> (String, String) {
    let db = err.as_database_error().expect("a database error");
    (
        db.code().unwrap_or_default().to_string(),
        db.message().to_string(),
    )
}

#[sqlx::test(migrations = false)]
async fn an_unlinked_input_that_exists_refuses_the_drop(pool: PgPool) {
    below_483(&pool).await;
    let (agent, group) = fixture::seed_agent_with_group(&pool, "483-guard").await;
    // Group-private, so a check that read only public rows would miss them.
    let claim = fixture::seed_group_claim(&pool, agent, group, "483 private source").await;
    let evidence = fixture::seed_evidence(&pool, claim, "document").await;
    let gone = Uuid::new_v4();

    // The same evidence is linked to ANOTHER analysis: that is not its link.
    let elsewhere = analysis(&pool, agent, &[]).await;
    link(&pool, evidence, "evidence", elsewhere).await;

    for (input, kind) in [(evidence, "evidence"), (claim, "claim")] {
        let id = analysis(&pool, agent, &[gone, input]).await;
        // An edge of another relationship onto the same analysis is no link.
        edge(&pool, input, kind, "relates_to", id).await;
        let before = arrays(&pool).await;
        let (code, message) = refusal(&apply(&pool).await.expect_err("an unlinked input"));
        assert_eq!(code, "55000", "{kind}: {message}");
        assert!(
            message.starts_with("483: 1 input(s)")
                && message.contains(&format!("{input} of analysis {id}")),
            "{kind}: the refusal names the input: {message}"
        );
        assert_eq!(arrays(&pool).await, before, "{kind}: nothing changed");
        link(&pool, input, kind, id).await;
    }

    apply(&pool).await.expect("every existing input is linked");
    assert_eq!(column(&pool).await, None, "the column is gone");
}

#[sqlx::test(migrations = false)]
async fn a_retired_link_and_a_missing_row_do_not_refuse_it(pool: PgPool) {
    below_483(&pool).await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "483-passes").await;
    let claim = fixture::seed_public_claim(&pool, agent, "483 source").await;
    let evidence = fixture::seed_evidence(&pool, claim, "document").await;
    let retired = analysis(&pool, agent, &[evidence]).await;
    link(&pool, evidence, "evidence", retired).await;
    sqlx::query("UPDATE edges SET valid_to = now() WHERE target_id = $1")
        .bind(retired)
        .execute(&pool)
        .await
        .expect("retire the link");
    analysis(&pool, agent, &[Uuid::new_v4()]).await;
    sqlx::query(
        "INSERT INTO analyses (analysis_type, method_description, agent_id, input_evidence_ids) \
         VALUES ('t', '93184de6 no array', $1, NULL)",
    )
    .bind(agent)
    .execute(&pool)
    .await
    .expect("an analysis with a NULL array");

    apply(&pool).await.expect("nothing to refuse");
    assert_eq!(column(&pool).await, None, "the column is gone");
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM analyses")
        .fetch_one(&pool)
        .await
        .expect("count analyses");
    assert_eq!(rows, 3, "every analysis is kept");
}

#[sqlx::test(migrations = false)]
async fn a_role_that_cannot_read_every_row_is_refused(pool: PgPool) {
    below_483(&pool).await;
    let app = fixture::downgraded_pool(&pool, "epigraph_app").await;
    let (code, message) = refusal(&apply(&app).await.expect_err("the application role"));
    assert_eq!(code, "42501", "{message}");
    assert!(
        message.starts_with("483: role epigraph_app cannot read every row"),
        "483's own refusal, not a missing privilege: {message}"
    );
    assert!(column(&pool).await.is_some(), "nothing changed");
}

#[sqlx::test(migrations = false)]
async fn the_undo_restores_the_column_empty(pool: PgPool) {
    below_483(&pool).await;
    let declared = column(&pool).await;
    assert!(declared.is_some(), "CALIBRATION: the column stands");
    let (agent, _) = fixture::seed_agent_with_group(&pool, "483-undo").await;
    let id = analysis(&pool, agent, &[Uuid::new_v4()]).await;
    apply(&pool).await.expect("483");
    for run in ["first", "second"] {
        sqlx::raw_sql(UNDO)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("the {run} run of the undo: {e}"));
        assert_eq!(column(&pool).await, declared, "after the {run} run");
        assert_eq!(
            arrays(&pool).await,
            vec![(id, Vec::new())],
            "after the {run} run"
        );
    }
}
