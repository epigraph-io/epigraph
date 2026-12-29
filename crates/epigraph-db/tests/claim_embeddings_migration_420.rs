//! Migration 420: the per-space vector store (backlog 19eebcc5; design note
//! `docs/architecture/embedding-spaces.md`, backlog a5589fe9, option (a)).
//!
//! `embedding_spaces` registers a provider's model at one dimension, and
//! `claim_embeddings` holds one vector per (claim, space). These tests pin the
//! rules the vector columns keep today, carried over per space:
//!
//! * the two spaces the vector columns hold are registered, with their
//!   dimensions (449 registers an image space beside them);
//! * a space is immutable except a one-time retirement;
//! * a vector has its space's dimension, and a retired space takes none;
//! * a sealed or non-current claim takes no row (the guard), and a claim
//!   retired or sealed with rows still present is refused at COMMIT;
//! * the guard's claim lock makes a concurrent retirement wait for an
//!   in-flight INSERT, so neither side commits blind, and two re-embeds of one
//!   (claim, space) beside an UPDATE of the claim queue instead of deadlocking;
//! * a row carries its claim's tenancy, follows a re-own, and is hidden from a
//!   session outside the owning group;
//! * a writer outside the claim's owning group places no row, whatever owner
//!   it declares, and gets one refusal whatever the claim's state.
//!
//! Most writes run on the harness superuser, which bypasses row security, so
//! the triggers are the only thing that can refuse them; the two owner tests
//! write as the application role. Each refusal is calibrated by an admitted
//! sibling statement.
//!
//! Uses the non-macro `sqlx::query` forms so the offline `.sqlx/` cache is not
//! extended.

mod viewer_fixture;

use sqlx::PgPool;
use uuid::Uuid;

const SMALL: Uuid = uuid::uuid!("0d01ec9b-2228-46e1-a944-7325d8df81e0");
const LARGE: Uuid = uuid::uuid!("3735b46e-f842-40d4-812a-5d3608054344");

/// A pgvector literal of `dim` components, each `x`.
fn vector(dim: usize, x: f32) -> String {
    format!("[{}]", vec![x.to_string(); dim].join(","))
}

fn sqlstate<T: std::fmt::Debug>(r: &Result<T, sqlx::Error>) -> Option<String> {
    match r {
        Err(sqlx::Error::Database(e)) => e.code().map(|c| c.to_string()),
        _ => None,
    }
}

const INSERT: &str = "INSERT INTO claim_embeddings (claim_id, space_id, vector) \
                      VALUES ($1, $2, $3::vector)";

async fn embed<'e, E: sqlx::PgExecutor<'e>>(
    ex: E,
    claim: Uuid,
    space: Uuid,
    dim: usize,
) -> Result<u64, sqlx::Error> {
    sqlx::query(INSERT)
        .bind(claim)
        .bind(space)
        .bind(vector(dim, 0.5))
        .execute(ex)
        .await
        .map(|r| r.rows_affected())
}

async fn rows_for(pool: &PgPool, claim: Uuid) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM claim_embeddings WHERE claim_id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("count rows")
}

async fn seal(ex: &mut sqlx::PgConnection, claim: Uuid, group: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO group_key_epochs (group_id, epoch, status) VALUES ($1, 0, 'active') \
         ON CONFLICT DO NOTHING",
    )
    .bind(group)
    .execute(&mut *ex)
    .await?;
    sqlx::query(
        "INSERT INTO claim_encryption (claim_id, group_id, epoch, privacy_tier, \
                                       encrypted_content) \
         VALUES ($1, $2, 0, 'fully_private', decode('0badc0de', 'hex'))",
    )
    .bind(claim)
    .bind(group)
    .execute(&mut *ex)
    .await
    .map(|_| ())
}

async fn register_space(pool: &PgPool, name: &str, dim: i32) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO embedding_spaces (id, name, provider, model, dimension, weights_hash) \
         VALUES (gen_random_uuid(), $1, 'local', 'test-model', $2, 'sha256:00') RETURNING id",
    )
    .bind(name)
    .bind(dim)
    .fetch_one(pool)
    .await
    .expect("register a space")
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_existing_columns_are_registered_as_two_spaces(pool: PgPool) {
    let spaces: Vec<(Uuid, String, String, String, i32, Option<String>)> = sqlx::query_as(
        "SELECT id, name, provider, model, dimension, weights_hash \
           FROM embedding_spaces WHERE retired_at IS NULL AND provider = 'openai' \
          ORDER BY dimension",
    )
    .fetch_all(&pool)
    .await
    .expect("read the registry");
    assert_eq!(
        spaces,
        vec![
            (
                SMALL,
                "openai-3-small-1536".into(),
                "openai".into(),
                "text-embedding-3-small".into(),
                1536,
                None
            ),
            (
                LARGE,
                "openai-3-large-3072".into(),
                "openai".into(),
                "text-embedding-3-large".into(),
                3072,
                None
            ),
        ]
    );

    // A local space without a weights hash, and an API space with one, are
    // both refused: the hash is what makes a local space reproducible.
    for (provider, hash) in [("local", None), ("openai", Some("sha256:00"))] {
        let r = sqlx::query(
            "INSERT INTO embedding_spaces (id, name, provider, model, dimension, weights_hash) \
             VALUES (gen_random_uuid(), $1, $2, 'm', 8, $3)",
        )
        .bind(format!("bad-{provider}"))
        .bind(provider)
        .bind(hash)
        .execute(&pool)
        .await;
        assert_eq!(sqlstate(&r).as_deref(), Some("23514"), "{provider}: {r:?}");
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_space_is_immutable_except_a_one_time_retirement(pool: PgPool) {
    let space = register_space(&pool, "local-immutable", 8).await;
    for set in [
        "dimension = 16",
        "model = 'other-model'",
        "weights_hash = 'sha256:ff'",
        "name = 'renamed'",
    ] {
        let r = sqlx::query(&format!("UPDATE embedding_spaces SET {set} WHERE id = $1"))
            .bind(space)
            .execute(&pool)
            .await;
        assert_eq!(sqlstate(&r).as_deref(), Some("55000"), "{set}: {r:?}");
    }
    // CALIBRATION: retiring is the one admitted change.
    sqlx::query("UPDATE embedding_spaces SET retired_at = now() WHERE id = $1")
        .bind(space)
        .execute(&pool)
        .await
        .expect("retire the space");
    let r = sqlx::query("UPDATE embedding_spaces SET retired_at = NULL WHERE id = $1")
        .bind(space)
        .execute(&pool)
        .await;
    assert_eq!(sqlstate(&r).as_deref(), Some("55000"), "un-retire: {r:?}");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_vector_has_its_spaces_dimension(pool: PgPool) {
    let (agent, _) = viewer_fixture::seed_agent_with_group(&pool, "emb-dim").await;
    let claim = viewer_fixture::seed_public_claim(&pool, agent, "emb dim claim").await;

    // The 3072 space first: it has no index, so only the guard can refuse a
    // wrong dimension there. (In the 1536 space the partial index's cast would
    // also refuse one, with pgvector's 22000; the guard answers first.)
    let r = embed(&pool, claim, LARGE, 1536).await;
    assert_eq!(
        sqlstate(&r).as_deref(),
        Some("23514"),
        "1536 into 3072: {r:?}"
    );
    let r = embed(&pool, claim, SMALL, 3072).await;
    assert_eq!(
        sqlstate(&r).as_deref(),
        Some("23514"),
        "3072 into 1536: {r:?}"
    );
    // CALIBRATION: each space takes its own dimension.
    assert_eq!(embed(&pool, claim, SMALL, 1536).await.expect("1536"), 1);
    assert_eq!(embed(&pool, claim, LARGE, 3072).await.expect("3072"), 1);

    // An UPDATE that swaps in a wrong-dimension vector is refused too.
    let r = sqlx::query(
        "UPDATE claim_embeddings SET vector = $3::vector WHERE claim_id = $1 AND space_id = $2",
    )
    .bind(claim)
    .bind(SMALL)
    .bind(vector(8, 0.5))
    .execute(&pool)
    .await;
    assert_eq!(
        sqlstate(&r).as_deref(),
        Some("23514"),
        "update to 8-d: {r:?}"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_retired_space_takes_no_new_vector(pool: PgPool) {
    let (agent, _) = viewer_fixture::seed_agent_with_group(&pool, "emb-ret-space").await;
    let a = viewer_fixture::seed_public_claim(&pool, agent, "emb retired space a").await;
    let b = viewer_fixture::seed_public_claim(&pool, agent, "emb retired space b").await;
    let space = register_space(&pool, "local-retiring", 8).await;
    assert_eq!(embed(&pool, a, space, 8).await.expect("live space"), 1);
    sqlx::query("UPDATE embedding_spaces SET retired_at = now() WHERE id = $1")
        .bind(space)
        .execute(&pool)
        .await
        .expect("retire the space");
    let r = embed(&pool, b, space, 8).await;
    assert_eq!(sqlstate(&r).as_deref(), Some("23514"), "{r:?}");
    assert_eq!(rows_for(&pool, b).await, 0);
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_sealed_or_non_current_claim_takes_no_row(pool: PgPool) {
    let (agent, group) = viewer_fixture::seed_agent_with_group(&pool, "emb-guard").await;
    let open = viewer_fixture::seed_group_claim(&pool, agent, group, "emb open").await;
    let sealed = viewer_fixture::seed_group_claim(&pool, agent, group, "emb sealed").await;
    let retired = viewer_fixture::seed_group_claim(&pool, agent, group, "emb retired").await;
    let mut conn = pool.acquire().await.expect("acquire");
    seal(&mut conn, sealed, group).await.expect("seal");
    drop(conn);
    sqlx::query("UPDATE claims SET is_current = false WHERE id = $1")
        .bind(retired)
        .execute(&pool)
        .await
        .expect("retire");

    // CALIBRATION: the same statement lands on the open sibling.
    assert_eq!(embed(&pool, open, SMALL, 1536).await.expect("open"), 1);
    let r = embed(&pool, sealed, SMALL, 1536).await;
    assert_eq!(sqlstate(&r).as_deref(), Some("42501"), "sealed: {r:?}");
    let r = embed(&pool, retired, SMALL, 1536).await;
    assert_eq!(sqlstate(&r).as_deref(), Some("23514"), "non-current: {r:?}");

    // Moving an existing row onto a sealed claim is refused the same way.
    let r = sqlx::query("UPDATE claim_embeddings SET claim_id = $2 WHERE claim_id = $1")
        .bind(open)
        .bind(sealed)
        .execute(&pool)
        .await;
    assert_eq!(
        sqlstate(&r).as_deref(),
        Some("42501"),
        "move to sealed: {r:?}"
    );
    assert_eq!(
        rows_for(&pool, sealed).await + rows_for(&pool, retired).await,
        0
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn retiring_a_claim_is_refused_at_commit_until_its_rows_are_deleted(pool: PgPool) {
    let (agent, _) = viewer_fixture::seed_agent_with_group(&pool, "emb-retire").await;
    let claim = viewer_fixture::seed_public_claim(&pool, agent, "emb retire claim").await;
    embed(&pool, claim, SMALL, 1536).await.expect("embed");

    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("UPDATE claims SET is_current = false WHERE id = $1")
        .bind(claim)
        .execute(&mut *tx)
        .await
        .expect("the statement itself is admitted; the check is deferred");
    let r = tx.commit().await;
    assert_eq!(sqlstate(&r).as_deref(), Some("23514"), "{r:?}");
    let current: bool = sqlx::query_scalar("SELECT is_current FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(&pool)
        .await
        .expect("read claim");
    assert!(current, "the refused retirement rolled back");

    // CALIBRATION: deleting the rows in the retiring transaction commits.
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("DELETE FROM claim_embeddings WHERE claim_id = $1")
        .bind(claim)
        .execute(&mut *tx)
        .await
        .expect("delete rows");
    sqlx::query("UPDATE claims SET is_current = false WHERE id = $1")
        .bind(claim)
        .execute(&mut *tx)
        .await
        .expect("retire");
    tx.commit()
        .await
        .expect("a retirement with no rows left commits");
}

#[sqlx::test(migrations = "../../migrations")]
async fn sealing_a_claim_is_refused_at_commit_until_its_rows_are_deleted(pool: PgPool) {
    let (agent, group) = viewer_fixture::seed_agent_with_group(&pool, "emb-seal").await;
    let claim = viewer_fixture::seed_group_claim(&pool, agent, group, "emb seal claim").await;
    embed(&pool, claim, SMALL, 1536).await.expect("embed");

    let mut tx = pool.begin().await.expect("begin");
    seal(&mut tx, claim, group)
        .await
        .expect("the INSERT is admitted; the check is deferred");
    let r = tx.commit().await;
    assert_eq!(sqlstate(&r).as_deref(), Some("42501"), "{r:?}");

    // CALIBRATION: deleting the rows in the sealing transaction commits.
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("DELETE FROM claim_embeddings WHERE claim_id = $1")
        .bind(claim)
        .execute(&mut *tx)
        .await
        .expect("delete rows");
    seal(&mut tx, claim, group).await.expect("seal");
    tx.commit().await.expect("a seal with no rows left commits");
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_in_flight_insert_makes_a_retirement_wait(pool: PgPool) {
    let (agent, _) = viewer_fixture::seed_agent_with_group(&pool, "emb-race").await;
    let claim = viewer_fixture::seed_public_claim(&pool, agent, "emb race claim").await;

    let mut writer = pool.begin().await.expect("begin writer");
    embed(&mut *writer, claim, SMALL, 1536)
        .await
        .expect("insert, uncommitted");

    let mut retire = pool.begin().await.expect("begin retirement");
    sqlx::query("SET LOCAL lock_timeout = '300ms'")
        .execute(&mut *retire)
        .await
        .expect("lock_timeout");
    let r = sqlx::query("UPDATE claims SET is_current = false WHERE id = $1")
        .bind(claim)
        .execute(&mut *retire)
        .await;
    // Without the guard's claim lock the retirement would proceed (the foreign
    // key's KEY SHARE does not block it), and both transactions would commit
    // a retired claim with a vector.
    assert_eq!(sqlstate(&r).as_deref(), Some("55P03"), "{r:?}");
    retire.rollback().await.expect("rollback");
    writer.commit().await.expect("writer commits");
}

const UPSERT: &str = "INSERT INTO claim_embeddings (claim_id, space_id, vector) \
                      VALUES ($1, $2, $3::vector) \
                      ON CONFLICT (claim_id, space_id) DO UPDATE SET vector = EXCLUDED.vector";

/// Two re-embeds of one (claim, space), the first of which then UPDATEs the
/// claim row (a dual-write of `claims.embedding`). With a claim lock both
/// writers can hold (FOR SHARE), B holds it while it waits on A's uncommitted
/// primary-key entry, and A's UPDATE then waits on B: a deadlock (40P01).
/// FOR NO KEY UPDATE (227's choice for the same shape) makes B wait in the
/// guard until A commits, and B's upsert then replaces A's vector.
/// Mutation: the claim lock back to FOR SHARE -> 40P01.
#[sqlx::test(migrations = "../../migrations")]
async fn two_re_embeds_beside_a_claim_update_queue_and_do_not_deadlock(pool: PgPool) {
    use sqlx::Executor;
    let (agent, _) = viewer_fixture::seed_agent_with_group(&pool, "emb-dl").await;
    let claim = viewer_fixture::seed_public_claim(&pool, agent, "emb deadlock claim").await;

    let mut a = pool.acquire().await.expect("acquire A");
    a.execute("BEGIN").await.expect("begin A");
    a.execute("SET LOCAL lock_timeout = '30s'")
        .await
        .expect("A lock_timeout");
    sqlx::query(UPSERT)
        .bind(claim)
        .bind(SMALL)
        .bind(vector(1536, 0.25))
        .execute(&mut *a)
        .await
        .expect("A: the first re-embed");

    let mut b = pool.acquire().await.expect("acquire B");
    let b_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *b)
        .await
        .expect("B's pid");
    let task = tokio::spawn(async move {
        let run = async {
            b.execute("BEGIN").await?;
            b.execute("SET LOCAL lock_timeout = '30s'").await?;
            sqlx::query(UPSERT)
                .bind(claim)
                .bind(SMALL)
                .bind(vector(1536, 0.75))
                .execute(&mut *b)
                .await?;
            b.execute("COMMIT").await?;
            Ok::<(), sqlx::Error>(())
        };
        let out = run.await.map_err(|e| e.to_string());
        if out.is_err() {
            let _ = b.execute("ROLLBACK").await;
        }
        out
    });

    let mut waited = false;
    for _ in 0..500 {
        if task.is_finished() {
            break;
        }
        let blocked: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
                             WHERE pid = $1 AND wait_event_type = 'Lock')",
        )
        .bind(b_pid)
        .fetch_one(&pool)
        .await
        .expect("read pg_stat_activity");
        if blocked {
            waited = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(
        waited,
        "CALIBRATION: the second re-embed waited on the first"
    );

    let first = async {
        sqlx::query("UPDATE claims SET is_current = is_current WHERE id = $1")
            .bind(claim)
            .execute(&mut *a)
            .await?;
        a.execute("COMMIT").await?;
        Ok::<(), sqlx::Error>(())
    }
    .await
    .map_err(|e| e.to_string());
    if first.is_err() {
        let _ = a.execute("ROLLBACK").await;
    }
    let second = task.await.expect("B's task");
    assert!(first.is_ok(), "A's claim UPDATE commits: {first:?}");
    assert!(second.is_ok(), "B's re-embed commits: {second:?}");

    assert_eq!(
        rows_for(&pool, claim).await,
        1,
        "one row per (claim, space)"
    );
    let latest: bool = sqlx::query_scalar(
        "SELECT vector = $2::vector FROM claim_embeddings WHERE claim_id = $1 AND space_id = $3",
    )
    .bind(claim)
    .bind(vector(1536, 0.75))
    .bind(SMALL)
    .fetch_one(&pool)
    .await
    .expect("read the vector");
    assert!(latest, "B's upsert, which committed second, holds the row");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_row_carries_its_claims_tenancy_and_follows_a_reown(pool: PgPool) {
    let (agent, group) = viewer_fixture::seed_agent_with_group(&pool, "emb-ten").await;
    let (_, other) = viewer_fixture::seed_agent_with_group(&pool, "emb-ten-other").await;
    let private = viewer_fixture::seed_group_claim(&pool, agent, group, "emb ten group").await;
    let public = viewer_fixture::seed_public_claim(&pool, agent, "emb ten public").await;
    let world = viewer_fixture::world_group(&pool).await;

    // Declared as public/world; the claim's pair wins.
    sqlx::query(
        "INSERT INTO claim_embeddings (claim_id, space_id, vector, owner_group_id, visibility) \
         VALUES ($1, $2, $3::vector, $4, 'public')",
    )
    .bind(private)
    .bind(SMALL)
    .bind(vector(1536, 0.5))
    .bind(world)
    .execute(&pool)
    .await
    .expect("insert a declared row");
    embed(&pool, public, SMALL, 1536).await.expect("public row");

    let tenancy = |claim: Uuid| {
        let pool = pool.clone();
        async move {
            sqlx::query_as::<_, (Uuid, String)>(
                "SELECT owner_group_id, visibility::text FROM claim_embeddings \
                  WHERE claim_id = $1",
            )
            .bind(claim)
            .fetch_one(&pool)
            .await
            .expect("read tenancy")
        }
    };
    assert_eq!(tenancy(private).await, (group, "group".to_string()));

    // A session in no group sees the public row and not the group one.
    let app = viewer_fixture::downgraded_pool(&pool, "epigraph_app").await;
    let seen: Vec<Uuid> = sqlx::query_scalar(
        "SELECT claim_id FROM claim_embeddings WHERE claim_id = ANY($1) ORDER BY claim_id",
    )
    .bind(vec![private, public])
    .fetch_all(&app)
    .await
    .expect("read as the app role");
    assert_eq!(seen, vec![public], "an outsider sees only the public row");

    sqlx::query("UPDATE claims SET owner_group_id = $1 WHERE id = $2")
        .bind(other)
        .bind(private)
        .execute(&pool)
        .await
        .expect("re-own the claim");
    assert_eq!(tenancy(private).await, (other, "group".to_string()));
}

/// One INSERT as the application role, inside a transaction whose session
/// variables say `principal` reads and writes `writes`. `declared` names the
/// tenancy pair the writer puts on the row, if any. Returns the statement's
/// result; the transaction commits when it succeeds.
async fn app_embed(
    pool: &PgPool,
    principal: Uuid,
    writes: Uuid,
    claim: Uuid,
    declared: Option<Uuid>,
) -> Result<u64, sqlx::Error> {
    use sqlx::Executor;
    viewer_fixture::as_role(pool, "epigraph_app", |mut conn| async move {
        let run = async {
            conn.execute("BEGIN").await?;
            sqlx::query(
                "SELECT set_config('epigraph.principal_id', $1, true), \
                        set_config('epigraph.group_ids', $2, true), \
                        set_config('epigraph.writable_group_ids', $2, true)",
            )
            .bind(principal.to_string())
            .bind(writes.to_string())
            .execute(&mut *conn)
            .await?;
            let n = match declared {
                Some(owner) => sqlx::query(
                    "INSERT INTO claim_embeddings \
                         (claim_id, space_id, vector, owner_group_id, visibility) \
                     VALUES ($1, $2, $3::vector, $4, 'public')",
                )
                .bind(claim)
                .bind(SMALL)
                .bind(vector(1536, 0.5))
                .bind(owner)
                .execute(&mut *conn)
                .await?
                .rows_affected(),
                None => embed(&mut *conn, claim, SMALL, 1536).await?,
            };
            conn.execute("COMMIT").await?;
            Ok::<u64, sqlx::Error>(n)
        };
        let out = run.await;
        if out.is_err() {
            let _ = conn.execute("ROLLBACK").await;
        }
        (conn, out)
    })
    .await
}

/// The row-security check judges the DECLARED owner, and 070's statement
/// trigger then re-stamps the row to the claim's group. The guard closes that
/// gap: a writer outside the claim's owning group places no vector on it,
/// whatever pair it declares.
#[sqlx::test(migrations = "../../migrations")]
async fn a_writer_outside_the_claims_group_cannot_place_a_vector_on_it(pool: PgPool) {
    viewer_fixture::grant_app_privileges(&pool, "epigraph_app").await;
    let (outsider, g) = viewer_fixture::seed_agent_with_group(&pool, "emb-out-g").await;
    let (member, h) = viewer_fixture::seed_agent_with_group(&pool, "emb-out-h").await;
    let claim = viewer_fixture::seed_group_claim(&pool, member, h, "emb out h").await;

    // A G writer declaring its own group (and 'public') on H's claim.
    let r = app_embed(&pool, outsider, g, claim, Some(g)).await;
    assert_eq!(sqlstate(&r).as_deref(), Some("42501"), "outsider: {r:?}");
    assert_eq!(
        rows_for(&pool, claim).await,
        0,
        "the outsider wrote nothing"
    );

    // CALIBRATION: the same statement from an H writer lands, owned by H.
    assert_eq!(
        app_embed(&pool, member, h, claim, None)
            .await
            .expect("member"),
        1
    );
    let owner: Uuid =
        sqlx::query_scalar("SELECT owner_group_id FROM claim_embeddings WHERE claim_id = $1")
            .bind(claim)
            .fetch_one(&pool)
            .await
            .expect("read owner");
    assert_eq!(owner, h);

    // With H's row present the outsider is still refused by the owner check,
    // not by the primary key (which would tell it a row exists).
    let r = app_embed(&pool, outsider, g, claim, Some(g)).await;
    assert_eq!(
        sqlstate(&r).as_deref(),
        Some("42501"),
        "outsider retry: {r:?}"
    );
    assert_eq!(rows_for(&pool, claim).await, 1);
}

/// A writer outside a claim's group gets one refusal whatever the claim's
/// state, so the guard's sealed and non-current refusals are not an oracle on
/// another group's claims.
#[sqlx::test(migrations = "../../migrations")]
async fn the_guard_tells_an_outsider_nothing_about_a_claims_state(pool: PgPool) {
    viewer_fixture::grant_app_privileges(&pool, "epigraph_app").await;
    let (outsider, g) = viewer_fixture::seed_agent_with_group(&pool, "emb-orc-g").await;
    let (member, h) = viewer_fixture::seed_agent_with_group(&pool, "emb-orc-h").await;
    let plain = viewer_fixture::seed_group_claim(&pool, member, h, "emb orc plain").await;
    let sealed = viewer_fixture::seed_group_claim(&pool, member, h, "emb orc sealed").await;
    let retired = viewer_fixture::seed_group_claim(&pool, member, h, "emb orc retired").await;
    let mut conn = pool.acquire().await.expect("acquire");
    seal(&mut conn, sealed, h).await.expect("seal");
    drop(conn);
    sqlx::query("UPDATE claims SET is_current = false WHERE id = $1")
        .bind(retired)
        .execute(&pool)
        .await
        .expect("retire");

    // CALIBRATION: the states are real; a maintenance session is told them.
    let r = embed(&pool, sealed, SMALL, 1536).await;
    assert_eq!(sqlstate(&r).as_deref(), Some("42501"), "sealed: {r:?}");
    assert!(format!("{r:?}").contains("SEALED"), "sealed: {r:?}");
    let r = embed(&pool, retired, SMALL, 1536).await;
    assert_eq!(sqlstate(&r).as_deref(), Some("23514"), "non-current: {r:?}");

    let mut seen = Vec::new();
    for claim in [plain, sealed, retired] {
        let r = app_embed(&pool, outsider, g, claim, None).await;
        let message = match &r {
            Err(sqlx::Error::Database(e)) => e.message().replace(&claim.to_string(), "<claim>"),
            other => panic!("the outsider was admitted on {claim}: {other:?}"),
        };
        seen.push((sqlstate(&r), message));
    }
    assert_eq!(seen[0].0.as_deref(), Some("42501"), "{seen:?}");
    assert!(
        seen.iter().all(|s| *s == seen[0]),
        "one refusal for every state: {seen:?}"
    );
    for claim in [plain, sealed, retired] {
        assert_eq!(rows_for(&pool, claim).await, 0);
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_app_role_reads_the_registry_and_cannot_change_it(pool: PgPool) {
    let app = viewer_fixture::downgraded_pool(&pool, "epigraph_app").await;
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM embedding_spaces")
        .fetch_one(&app)
        .await
        .expect("the app role reads the registry");
    // 420's two column spaces and 449's image space.
    assert_eq!(n, 3);
    for sql in [
        "INSERT INTO embedding_spaces (id, name, provider, model, dimension) \
         VALUES (gen_random_uuid(), 'app-space', 'openai', 'm', 8)",
        "UPDATE embedding_spaces SET retired_at = now()",
        "DELETE FROM embedding_spaces",
    ] {
        let r = sqlx::query(sql).execute(&app).await;
        assert_eq!(sqlstate(&r).as_deref(), Some("42501"), "{sql}: {r:?}");
    }
}

/// `docs/runbooks/420-undo.sql` takes everything 420 added back out, puts
/// 405's propagation body back byte for byte, and a second run changes
/// nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn the_undo_runbook_takes_420_back_out(pool: PgPool) {
    let undo = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/420-undo.sql"),
    )
    .expect("420-undo.sql");
    let (agent, _) = viewer_fixture::seed_agent_with_group(&pool, "emb-undo").await;
    let claim = viewer_fixture::seed_public_claim(&pool, agent, "emb undo claim").await;
    embed(&pool, claim, SMALL, 1536)
        .await
        .expect("a row to lose");

    // 449's `evidence_embeddings` references 420's `embedding_spaces`, which
    // 420's undo drops, so 449's undo runs first.
    let undo_449 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/449-undo.sql"),
    )
    .expect("449-undo.sql");
    sqlx::raw_sql(&undo_449)
        .execute(&pool)
        .await
        .expect("the 449 undo applies at head");

    // 546 re-states 491's propagation and reads columns of 472 and 426, so its
    // undo runs before theirs.
    let undo_546 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/546-undo.sql"),
    )
    .expect("546-undo.sql");
    sqlx::raw_sql(&undo_546)
        .execute(&pool)
        .await
        .expect("the 546 undo applies at head");
    // 491 re-states 420's propagation, whose body 420's undo checks, so its
    // undo runs first.
    let undo_491 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/491-undo.sql"),
    )
    .expect("491-undo.sql");
    sqlx::raw_sql(&undo_491)
        .execute(&pool)
        .await
        .expect("the 491 undo applies at head");

    for run in 1..=2 {
        sqlx::raw_sql(&undo)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("undo run {run}: {e}"));
        let left: i64 = sqlx::query_scalar(
            "SELECT (SELECT count(*) FROM pg_class \
                      WHERE relname IN ('claim_embeddings', 'embedding_spaces') \
                        AND relnamespace = 'public'::regnamespace) \
                  + (SELECT count(*) FROM pg_proc \
                      WHERE proname IN ('epigraph_claim_embedding_guard', \
                                        'epigraph_retired_claim_has_no_embeddings', \
                                        'epigraph_sealed_claim_has_no_embeddings', \
                                        'epigraph_embedding_space_immutable')) \
                  + (SELECT count(*) FROM pg_trigger \
                      WHERE tgname IN ('claims_retire_needs_no_embeddings', \
                                       'claim_encryption_seal_needs_no_embeddings')) \
                  + (SELECT count(*) FROM tenancy_backfill_progress \
                      WHERE entity = 'claim_embeddings')",
        )
        .fetch_one(&pool)
        .await
        .expect("count what 420 added");
        assert_eq!(left, 0, "run {run}: 420's objects remain");
        let prop: String = sqlx::query_scalar(
            "SELECT md5(prosrc) FROM pg_proc \
              WHERE oid = 'public.epigraph_propagate_tenancy()'::regprocedure",
        )
        .fetch_one(&pool)
        .await
        .expect("propagation body");
        assert_eq!(
            prop, "b9fb73c524f1b5f8a0618b6ed70a96e3",
            "run {run}: 405's body"
        );
    }
    // The claim still retires: the propagation and its callers work below 420.
    sqlx::query("UPDATE claims SET is_current = false WHERE id = $1")
        .bind(claim)
        .execute(&pool)
        .await
        .expect("retire below 420");
}
