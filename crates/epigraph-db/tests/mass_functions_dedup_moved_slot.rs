//! Migration 372 (backlog f592b351): `mass_functions_slot_shape` admits a
//! fourth slot kind, `dedup_moved`, on a row with no perspective;
//! `mass_functions_one_live_unslotted_per_source` keeps a claim to one live
//! unslotted view (none or `dedup_moved`) of a source per frame; and the undo
//! puts 267's check back and drops the index, refusing while a `dedup_moved`
//! row exists.

use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

const UNDO: &str = include_str!("../../../docs/runbooks/372-undo.sql");

async fn seed(pool: &PgPool) -> (Uuid, Uuid, Uuid, Uuid) {
    let agent = Uuid::new_v4();
    let pk: Vec<u8> = agent.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query("INSERT INTO agents (id, public_key, agent_type) VALUES ($1, $2, 'system')")
        .bind(agent)
        .bind(&pk)
        .execute(pool)
        .await
        .expect("seed agent");
    let claim = Uuid::new_v4();
    let hash: Vec<u8> = claim.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current) \
         VALUES ($1, '372 fixture', $2, 0.5, $3, true)",
    )
    .bind(claim)
    .bind(&hash)
    .bind(agent)
    .execute(pool)
    .await
    .expect("seed claim");
    let frame: Uuid = sqlx::query_scalar(
        "INSERT INTO frames (name, hypotheses) VALUES ($1, ARRAY['h0','h1']::text[]) RETURNING id",
    )
    .bind(format!("372-{}", Uuid::new_v4()))
    .fetch_one(pool)
    .await
    .expect("seed frame");
    let perspective: Uuid =
        sqlx::query_scalar("INSERT INTO perspectives (name) VALUES ('372 viewpoint') RETURNING id")
            .fetch_one(pool)
            .await
            .expect("seed perspective");
    (agent, claim, frame, perspective)
}

async fn insert(
    conn: &mut PgConnection,
    (agent, claim, frame): (Uuid, Uuid, Uuid),
    perspective: Option<Uuid>,
    kind: &str,
) -> Result<Uuid, sqlx::Error> {
    sqlx::query_scalar(
        "INSERT INTO mass_functions (claim_id, frame_id, source_agent_id, perspective_id, \
                                     slot_kind, slot_id, masses) \
         VALUES ($1, $2, $3, $4, $5, $6, '{\"0,1\": 1.0}'::jsonb) RETURNING id",
    )
    .bind(claim)
    .bind(frame)
    .bind(agent)
    .bind(perspective)
    .bind(kind)
    .bind(Uuid::new_v4())
    .fetch_one(&mut *conn)
    .await
}

fn refused_by_the_check(r: Result<Uuid, sqlx::Error>, what: &str) {
    let err = r.expect_err(what);
    assert!(
        err.to_string().contains("mass_functions_slot_shape"),
        "{what}: refused by mass_functions_slot_shape ({err})"
    );
}

/// The wider check: `dedup_moved` with no perspective is stored; with a
/// perspective it is refused (267's one-of rule); an unknown kind is still
/// refused.
#[sqlx::test(migrations = "../../migrations")]
async fn the_372_check_admits_dedup_moved_only_without_a_perspective(pool: PgPool) {
    let (agent, claim, frame, perspective) = seed(&pool).await;
    let mut conn = pool.acquire().await.expect("acquire");
    let key = (agent, claim, frame);
    insert(&mut conn, key, None, "dedup_moved")
        .await
        .expect("a dedup_moved row with no perspective is admitted");
    refused_by_the_check(
        insert(&mut conn, key, Some(perspective), "dedup_moved").await,
        "a dedup_moved row with a perspective",
    );
    refused_by_the_check(
        insert(&mut conn, key, None, "lens").await,
        "an unknown kind",
    );
}

/// The undo refuses (55000, nothing changed) while a `dedup_moved` row
/// exists; once none does it restores 267's check, which refuses the kind
/// again, and a second run is a no-op.
#[sqlx::test(migrations = "../../migrations")]
async fn the_372_undo_refuses_over_a_moved_row_then_restores_267s_check(pool: PgPool) {
    let (agent, claim, frame, _) = seed(&pool).await;
    let key = (agent, claim, frame);
    let mut conn = pool.acquire().await.expect("acquire");
    insert(&mut conn, key, None, "dedup_moved")
        .await
        .expect("a dedup_moved row");

    let err = sqlx::raw_sql(UNDO)
        .execute(&mut *conn)
        .await
        .expect_err("the undo refuses while a dedup_moved row exists");
    let code = err
        .as_database_error()
        .and_then(|d| d.code().map(|c| c.to_string()));
    assert_eq!(code.as_deref(), Some("55000"), "{err}");
    sqlx::query("ROLLBACK")
        .execute(&mut *conn)
        .await
        .expect("end the refused undo's transaction");
    sqlx::query("DELETE FROM mass_functions WHERE slot_kind = 'dedup_moved'")
        .execute(&mut *conn)
        .await
        .expect("clear the moved row");
    insert(&mut conn, key, None, "dedup_moved")
        .await
        .expect("nothing changed: the wider check still admits the kind");
    assert!(
        index_exists(&mut conn).await,
        "nothing changed: the index is still there"
    );

    sqlx::query("DELETE FROM mass_functions WHERE slot_kind = 'dedup_moved'")
        .execute(&mut *conn)
        .await
        .expect("clear the moved rows");
    sqlx::raw_sql(UNDO)
        .execute(&mut *conn)
        .await
        .expect("the undo applies once no dedup_moved row exists");
    refused_by_the_check(
        insert(&mut conn, key, None, "dedup_moved").await,
        "267's check is back",
    );
    insert(&mut conn, key, None, "edge")
        .await
        .expect("267's kinds are still admitted");
    assert!(
        !index_exists(&mut conn).await,
        "the undo dropped 372's index"
    );
    sqlx::raw_sql(UNDO)
        .execute(&mut *conn)
        .await
        .expect("the undo is idempotent");
}

async fn index_exists(conn: &mut PgConnection) -> bool {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_indexes WHERE schemaname = 'public' \
                          AND indexname = $1)",
    )
    .bind(epigraph_db::repos::mass_function::ONE_LIVE_UNSLOTTED_INDEX)
    .fetch_one(&mut *conn)
    .await
    .expect("read pg_indexes")
}

async fn insert_unslotted(
    conn: &mut PgConnection,
    (agent, claim, frame): (Uuid, Uuid, Uuid),
) -> Result<Uuid, sqlx::Error> {
    sqlx::query_scalar(
        "INSERT INTO mass_functions (claim_id, frame_id, source_agent_id, masses) \
         VALUES ($1, $2, $3, '{\"0,1\": 1.0}'::jsonb) RETURNING id",
    )
    .bind(claim)
    .bind(frame)
    .bind(agent)
    .fetch_one(&mut *conn)
    .await
}

fn refused_by_the_index(r: Result<Uuid, sqlx::Error>, what: &str) {
    let err = r.expect_err(what);
    let constraint = err
        .as_database_error()
        .and_then(|d| d.constraint().map(str::to_string));
    assert_eq!(
        constraint.as_deref(),
        Some(epigraph_db::repos::mass_function::ONE_LIVE_UNSLOTTED_INDEX),
        "{what}: refused by the one-live-unslotted-view index ({err})"
    );
}

/// 372's index: per (claim, frame, source agent) ONE live row with no
/// perspective whose slot is none or `dedup_moved`. A live `dedup_moved` row
/// beside the source's live unslotted row, or a second live `dedup_moved`
/// row, is refused; beside a RETRACTED unslotted row (the state a dedup
/// re-key leaves) it is stored; a perspective row or an `edge` slot of the
/// same source is outside the rule. (Un-retracting the unslotted row beside
/// it goes through 184's definer, and is pinned in `bba_retract.rs`.)
#[sqlx::test(migrations = "../../migrations")]
async fn the_372_index_keeps_one_live_unslotted_view_per_source(pool: PgPool) {
    let (agent, claim, frame, perspective) = seed(&pool).await;
    let key = (agent, claim, frame);
    let mut conn = pool.acquire().await.expect("acquire");
    let unslotted = insert_unslotted(&mut conn, key)
        .await
        .expect("the source's unslotted row");
    refused_by_the_index(
        insert(&mut conn, key, None, "dedup_moved").await,
        "a live dedup_moved row beside a live unslotted row",
    );
    insert(&mut conn, key, Some(perspective), "edge")
        .await
        .expect_err("CALIBRATION: a perspective and a slot is 267's refusal");
    sqlx::query(
        "INSERT INTO mass_functions (claim_id, frame_id, source_agent_id, perspective_id, masses) \
         VALUES ($1, $2, $3, $4, '{\"0,1\": 1.0}'::jsonb)",
    )
    .bind(claim)
    .bind(frame)
    .bind(agent)
    .bind(perspective)
    .execute(&mut *conn)
    .await
    .expect("a perspective row of the same source is outside the rule");
    insert(&mut conn, key, None, "edge")
        .await
        .expect("an edge slot of the same source is outside the rule");

    // The superuser harness session may mark a row retracted directly.
    sqlx::query(
        "UPDATE mass_functions SET retracted_at = now(), retracted_by = source_agent_id, \
                retract_reason = 'fixture' WHERE id = $1",
    )
    .bind(unslotted)
    .execute(&mut *conn)
    .await
    .expect("retract the unslotted row");
    insert(&mut conn, key, None, "dedup_moved")
        .await
        .expect("a live dedup_moved row beside a RETRACTED unslotted row");
    refused_by_the_index(
        insert(&mut conn, key, None, "dedup_moved").await,
        "a second live dedup_moved row",
    );
}
