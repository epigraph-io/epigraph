//! Migration 449: the per-space evidence vector store and the first image
//! space (backlog 770e32e0, c5f3bf83), and the two repository functions over
//! it.
//!
//! What is pinned:
//!
//! * the image space is registered, and `EmbeddingSpace::JINA_V4_1024` is it;
//! * the row guard: dimension, retired space, sealed evidence, a fixed key;
//! * a seal that leaves rows behind is refused at COMMIT, and a seal, or a
//!   space's retirement, waits for an in-flight vector writer;
//! * a row carries its EVIDENCE row's tenancy, which can differ from the
//!   claim's, and follows every change of it;
//! * a writer outside the evidence's owning group gets one refusal whatever
//!   the evidence's state;
//! * `store_embedding_in_space_as` and `search_figure_claims_in_space`;
//! * the undo runbook.
//!
//! Most writes run on the harness superuser, which bypasses row security, so
//! there the triggers are the only thing that can refuse them; the owner tests
//! write as the application role. Each refusal is calibrated by an admitted
//! sibling statement.
//!
//! Uses the non-macro `sqlx::query` forms so the offline `.sqlx/` cache is not
//! extended.

mod viewer_fixture;

use epigraph_core::EvidenceId;
use epigraph_db::{EmbeddingSpace, EvidenceEncryptionRepository, EvidenceRepository, Viewer};
use sqlx::{Connection, PgPool};
use std::time::Duration;
use uuid::Uuid;

const SPACE: EmbeddingSpace = EmbeddingSpace::JINA_V4_1024;
/// 420's `openai-3-small-1536`, which holds claims.
const CLAIM_SPACE: Uuid = uuid::uuid!("0d01ec9b-2228-46e1-a944-7325d8df81e0");

/// Register a second evidence space of [`SPACE`]'s dimension.
async fn twin_space(pool: &PgPool) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO embedding_spaces (id, name, provider, model, dimension, weights_hash, holds) \
         VALUES (gen_random_uuid(), 'local-twin', 'local', 'test-model', $1, 'sha256:01', \
                 'evidence') \
         RETURNING id",
    )
    .bind(i32::try_from(SPACE.dimension).expect("dimension"))
    .fetch_one(pool)
    .await
    .expect("register a second evidence space")
}

/// A pgvector literal of `dim` components, each `x`.
fn vector(dim: usize, x: f32) -> String {
    format!("[{}]", vec![x.to_string(); dim].join(","))
}

/// A unit vector at `deg` degrees in the dim-0/dim-1 plane.
fn vec_angle(deg: f64) -> String {
    let (s, c) = deg.to_radians().sin_cos();
    let mut v: Vec<String> = vec!["0.0".to_string(); SPACE.dimension as usize];
    v[0] = format!("{c:.6}");
    v[1] = format!("{s:.6}");
    format!("[{}]", v.join(","))
}

fn sqlstate<T: std::fmt::Debug>(r: &Result<T, sqlx::Error>) -> Option<String> {
    match r {
        Err(sqlx::Error::Database(e)) => e.code().map(|c| c.to_string()),
        _ => None,
    }
}

/// An evidence row of `kind` on `claim`; it inherits the claim's tenancy. No
/// caption and no image bytes: migration 349 refuses either on a figure
/// without a paper whose licence permits retention.
async fn evidence(pool: &PgPool, claim: Uuid, kind: &str) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO evidence (id, claim_id, evidence_type, content_hash, properties) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(id)
    .bind(claim)
    .bind(kind)
    .bind(id.as_bytes().repeat(2))
    .bind(serde_json::json!({ "type": kind, "figure_id": "Fig. 1" }))
    .execute(pool)
    .await
    .expect("seed evidence");
    id
}

async fn embed<'e, E: sqlx::PgExecutor<'e>>(
    ex: E,
    evidence: Uuid,
    space: Uuid,
    vector: &str,
) -> Result<u64, sqlx::Error> {
    sqlx::query(
        "INSERT INTO evidence_embeddings (evidence_id, space_id, vector) \
         VALUES ($1, $2, $3::vector)",
    )
    .bind(evidence)
    .bind(space)
    .bind(vector)
    .execute(ex)
    .await
    .map(|r| r.rows_affected())
}

async fn rows_for(pool: &PgPool, evidence: Uuid) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM evidence_embeddings WHERE evidence_id = $1")
        .bind(evidence)
        .fetch_one(pool)
        .await
        .expect("count rows")
}

async fn pair(pool: &PgPool, table: &str, key: &str, id: Uuid) -> (Uuid, String) {
    sqlx::query_as(&format!(
        "SELECT owner_group_id, visibility::text FROM {table} WHERE {key} = $1"
    ))
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap_or_else(|e| panic!("{table} {id}: {e}"))
}

async fn active_epoch(pool: &PgPool, group: Uuid) {
    sqlx::query(
        "INSERT INTO group_key_epochs (group_id, epoch, status) VALUES ($1, 0, 'active') \
         ON CONFLICT DO NOTHING",
    )
    .bind(group)
    .execute(pool)
    .await
    .expect("seed key epoch");
}

/// The seal's ciphertext row for one evidence row.
async fn seal(
    conn: &mut sqlx::PgConnection,
    evidence: Uuid,
    group: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO evidence_encryption (evidence_id, group_id, epoch, privacy_tier, \
                                          encrypted_content) \
         VALUES ($1, $2, 0, 'fully_private', '\\x00'::bytea)",
    )
    .bind(evidence)
    .bind(group)
    .execute(conn)
    .await
    .map(|_| ())
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_image_space_is_registered_and_the_constant_names_it(pool: PgPool) {
    let row: (String, String, String, i32, Option<String>, bool, String) = sqlx::query_as(
        "SELECT name, provider, model, dimension, weights_hash, retired_at IS NULL, holds \
           FROM embedding_spaces WHERE id = $1",
    )
    .bind(SPACE.id)
    .fetch_one(&pool)
    .await
    .expect("the constant's id is registered");
    assert_eq!(
        row,
        (
            "jina-v4-1024".into(),
            "jina".into(),
            "jina-embeddings-v4".into(),
            i32::try_from(SPACE.dimension).expect("dimension"),
            None,
            true,
            "evidence".into()
        )
    );
}

/// `embedding_spaces.holds` says what a space's vectors are computed from. A
/// registry walk depends on it, so it covers every row, takes two values, and
/// cannot change; a vector goes only where the kind says it belongs.
#[sqlx::test(migrations = "../../migrations")]
async fn a_space_records_what_it_holds(pool: PgPool) {
    let kinds: Vec<(String, String)> =
        sqlx::query_as("SELECT name, holds FROM embedding_spaces WHERE id <> $1 ORDER BY name")
            .bind(SPACE.id)
            .fetch_all(&pool)
            .await
            .expect("420's spaces");
    assert_eq!(
        kinds,
        [
            ("openai-3-large-3072".to_string(), "claims".to_string()),
            ("openai-3-small-1536".to_string(), "claims".to_string()),
        ]
    );
    let r = sqlx::query(
        "INSERT INTO embedding_spaces (id, name, provider, model, dimension, holds) \
         VALUES (gen_random_uuid(), 'odd', 'jina', 'test-model', 8, 'workflows')",
    )
    .execute(&pool)
    .await;
    assert_eq!(sqlstate(&r).as_deref(), Some("23514"), "third kind: {r:?}");
    let r = sqlx::query("UPDATE embedding_spaces SET holds = 'claims' WHERE id = $1")
        .bind(SPACE.id)
        .execute(&pool)
        .await;
    assert_eq!(sqlstate(&r).as_deref(), Some("55000"), "changed: {r:?}");

    let (agent, _) = viewer_fixture::seed_agent_with_group(&pool, "evemb-holds").await;
    let claim = viewer_fixture::seed_public_claim(&pool, agent, "evemb holds").await;
    let ev = evidence(&pool, claim, "figure").await;
    let r = embed(&pool, ev, CLAIM_SPACE, &vector(1536, 0.5)).await;
    assert_eq!(sqlstate(&r).as_deref(), Some("23514"), "{r:?}");
    assert!(format!("{r:?}").contains("holds claims"), "{r:?}");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_vector_has_its_spaces_dimension_and_a_live_space(pool: PgPool) {
    let (agent, _) = viewer_fixture::seed_agent_with_group(&pool, "evemb-dim").await;
    let claim = viewer_fixture::seed_public_claim(&pool, agent, "evemb dim").await;
    let a = evidence(&pool, claim, "figure").await;
    let b = evidence(&pool, claim, "figure").await;
    // A space with no index, so only the guard can refuse a wrong dimension.
    let space: Uuid = sqlx::query_scalar(
        "INSERT INTO embedding_spaces (id, name, provider, model, dimension, weights_hash, holds) \
         VALUES (gen_random_uuid(), 'local-8', 'local', 'test-model', 8, 'sha256:00', \
                 'evidence') \
         RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .expect("register a space");

    let r = embed(&pool, a, space, &vector(9, 0.5)).await;
    assert_eq!(sqlstate(&r).as_deref(), Some("23514"), "9 into 8: {r:?}");
    // CALIBRATION: the space takes its own dimension.
    assert_eq!(embed(&pool, a, space, &vector(8, 0.5)).await.expect("8"), 1);
    let r =
        sqlx::query("UPDATE evidence_embeddings SET vector = $2::vector WHERE evidence_id = $1")
            .bind(a)
            .bind(vector(9, 0.5))
            .execute(&pool)
            .await;
    assert_eq!(sqlstate(&r).as_deref(), Some("23514"), "update: {r:?}");

    sqlx::query("UPDATE embedding_spaces SET retired_at = now() WHERE id = $1")
        .bind(space)
        .execute(&pool)
        .await
        .expect("retire the space");
    let r = embed(&pool, b, space, &vector(8, 0.5)).await;
    assert_eq!(sqlstate(&r).as_deref(), Some("23514"), "retired: {r:?}");
    assert_eq!(rows_for(&pool, b).await, 0);
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_rows_key_is_fixed_and_must_exist(pool: PgPool) {
    let (agent, _) = viewer_fixture::seed_agent_with_group(&pool, "evemb-key").await;
    let claim = viewer_fixture::seed_public_claim(&pool, agent, "evemb key").await;
    let a = evidence(&pool, claim, "figure").await;
    let b = evidence(&pool, claim, "figure").await;
    embed(&pool, a, SPACE.id, &vec_angle(0.0))
        .await
        .expect("embed");
    let twin = twin_space(&pool).await;
    for (set, to) in [("evidence_id", b), ("space_id", twin)] {
        let r = sqlx::query(&format!(
            "UPDATE evidence_embeddings SET {set} = $2 WHERE evidence_id = $1"
        ))
        .bind(a)
        .bind(to)
        .execute(&pool)
        .await;
        assert_eq!(sqlstate(&r).as_deref(), Some("55000"), "{set}: {r:?}");
    }
    // CALIBRATION: the vector itself is replaceable.
    sqlx::query("UPDATE evidence_embeddings SET vector = $2::vector WHERE evidence_id = $1")
        .bind(a)
        .bind(vec_angle(10.0))
        .execute(&pool)
        .await
        .expect("replace the vector");

    let r = embed(&pool, Uuid::new_v4(), SPACE.id, &vec_angle(0.0)).await;
    assert_eq!(sqlstate(&r).as_deref(), Some("23503"), "no evidence: {r:?}");
}

/// The evidence row's own ciphertext decides, not its claim's: plaintext
/// evidence beside a sealed row keeps its vectors.
#[sqlx::test(migrations = "../../migrations")]
async fn sealed_evidence_takes_no_vector_and_a_seal_leaves_none(pool: PgPool) {
    let (agent, group) = viewer_fixture::seed_agent_with_group(&pool, "evemb-seal").await;
    active_epoch(&pool, group).await;
    let claim = viewer_fixture::seed_group_claim(&pool, agent, group, "evemb seal").await;
    let open = evidence(&pool, claim, "figure").await;
    let sealed = evidence(&pool, claim, "figure").await;
    let mut conn = pool.acquire().await.expect("acquire");
    seal(&mut conn, sealed, group)
        .await
        .expect("a seal with no rows commits");
    let r = embed(&pool, sealed, SPACE.id, &vec_angle(0.0)).await;
    assert_eq!(sqlstate(&r).as_deref(), Some("42501"), "sealed: {r:?}");
    assert!(format!("{r:?}").contains("SEALED"), "{r:?}");
    assert_eq!(
        embed(&pool, open, SPACE.id, &vec_angle(0.0))
            .await
            .expect("CALIBRATION: the open sibling takes a vector"),
        1
    );

    // Sealing the open row while its vector is still there fails at COMMIT.
    let mut tx = conn.begin().await.expect("begin");
    seal(&mut tx, open, group)
        .await
        .expect("the INSERT is admitted; the check is deferred");
    let r = tx.commit().await;
    assert_eq!(sqlstate(&r).as_deref(), Some("42501"), "{r:?}");
    assert_eq!(rows_for(&pool, open).await, 1);

    // CALIBRATION: deleting the vector in the sealing transaction commits,
    // whichever of the two statements is first.
    let mut tx = conn.begin().await.expect("begin");
    seal(&mut tx, open, group).await.expect("seal");
    sqlx::query("DELETE FROM evidence_embeddings WHERE evidence_id = $1")
        .bind(open)
        .execute(&mut *tx)
        .await
        .expect("delete rows");
    tx.commit().await.expect("a seal with no rows left commits");
}

/// The seal blanks the evidence row, then deletes its vectors. That UPDATE has
/// to wait for a vector writer that has not committed yet, or the DELETE would
/// miss its row.
#[sqlx::test(migrations = "../../migrations")]
async fn an_in_flight_vector_makes_the_seals_update_wait(pool: PgPool) {
    let (agent, _) = viewer_fixture::seed_agent_with_group(&pool, "evemb-wait").await;
    let claim = viewer_fixture::seed_public_claim(&pool, agent, "evemb wait").await;
    let ev = evidence(&pool, claim, "document").await;

    let mut writer = pool.begin().await.expect("begin writer");
    embed(&mut *writer, ev, SPACE.id, &vec_angle(0.0))
        .await
        .expect("insert, uncommitted");
    let mut sealer = pool.begin().await.expect("begin seal");
    sqlx::query("SET LOCAL lock_timeout = '300ms'")
        .execute(&mut *sealer)
        .await
        .expect("lock_timeout");
    let r = sqlx::query("UPDATE evidence SET raw_content = '[sealed]' WHERE id = $1")
        .bind(ev)
        .execute(&mut *sealer)
        .await;
    assert_eq!(sqlstate(&r).as_deref(), Some("55P03"), "{r:?}");
    sealer.rollback().await.expect("rollback");
    writer.commit().await.expect("writer commits");
}

/// Poll `pg_stat_activity` until `n` sessions of this database wait on a lock.
async fn lock_waiters_reach(pool: &PgPool, n: i64) -> bool {
    for _ in 0..500 {
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity \
              WHERE datname = current_database() AND wait_event_type = 'Lock'",
        )
        .fetch_one(pool)
        .await
        .expect("read pg_stat_activity");
        if waiting >= n {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    false
}

/// A sealing path that only INSERTs the ciphertext row takes no lock a vector
/// writer holds until the commit-time check does. Without that lock both
/// commit, and the sealed row keeps a vector neither side saw.
#[sqlx::test(migrations = "../../migrations")]
async fn a_ciphertext_row_alone_still_waits_for_an_in_flight_vector(pool: PgPool) {
    let (agent, group) = viewer_fixture::seed_agent_with_group(&pool, "evemb-ct").await;
    active_epoch(&pool, group).await;
    let claim = viewer_fixture::seed_group_claim(&pool, agent, group, "evemb ct").await;
    let ev = evidence(&pool, claim, "figure").await;

    let mut writer = pool.begin().await.expect("begin writer");
    embed(&mut *writer, ev, SPACE.id, &vec_angle(0.0))
        .await
        .expect("insert, uncommitted");
    let sealer = tokio::spawn({
        let pool = pool.clone();
        async move {
            EvidenceEncryptionRepository::insert(&pool, ev, group, 0, "fully_private", b"x", None)
                .await
        }
    });
    let waited = lock_waiters_reach(&pool, 1).await;
    writer.commit().await.expect("the vector commits first");
    let sealed = sealer.await.expect("the sealing task");
    assert!(
        waited,
        "the seal committed beside the open writer: {sealed:?}"
    );
    assert!(
        format!("{sealed:?}").contains("was sealed with rows still in"),
        "the check sees the vector it waited for: {sealed:?}"
    );
    let both: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM evidence_embeddings JOIN evidence_encryption USING (evidence_id)",
    )
    .fetch_one(&pool)
    .await
    .expect("count sealed rows with a vector");
    assert_eq!(both, 0);
}

/// A space cannot retire under a vector that is about to land in it: the guard
/// holds the space row until the writer commits.
#[sqlx::test(migrations = "../../migrations")]
async fn a_space_waits_for_an_in_flight_vector_before_it_retires(pool: PgPool) {
    let (agent, _) = viewer_fixture::seed_agent_with_group(&pool, "evemb-ret").await;
    let claim = viewer_fixture::seed_public_claim(&pool, agent, "evemb ret").await;
    let ev = evidence(&pool, claim, "figure").await;
    let retire = "UPDATE embedding_spaces SET retired_at = now() WHERE id = $1";

    let mut writer = pool.begin().await.expect("begin writer");
    embed(&mut *writer, ev, SPACE.id, &vec_angle(0.0))
        .await
        .expect("insert, uncommitted");
    let mut keeper = pool.begin().await.expect("begin retirement");
    sqlx::query("SET LOCAL lock_timeout = '300ms'")
        .execute(&mut *keeper)
        .await
        .expect("lock_timeout");
    let r = sqlx::query(retire)
        .bind(SPACE.id)
        .execute(&mut *keeper)
        .await;
    assert_eq!(sqlstate(&r).as_deref(), Some("55P03"), "{r:?}");
    keeper.rollback().await.expect("rollback");
    writer.commit().await.expect("writer commits");
    // CALIBRATION: with no writer open the same statement lands.
    sqlx::query(retire)
        .bind(SPACE.id)
        .execute(&pool)
        .await
        .expect("retire");
}

/// The follow trigger has no column list, so it also fires when a BEFORE
/// trigger, not the statement, changes the evidence row's pair. A column list
/// would miss that change silently.
#[sqlx::test(migrations = "../../migrations")]
async fn a_pair_rewritten_by_a_before_trigger_is_followed(pool: PgPool) {
    let (agent, group) = viewer_fixture::seed_agent_with_group(&pool, "evemb-bef").await;
    let claim = viewer_fixture::seed_public_claim(&pool, agent, "evemb bef").await;
    let ev = evidence(&pool, claim, "figure").await;
    embed(&pool, ev, SPACE.id, &vec_angle(0.0))
        .await
        .expect("embed");
    sqlx::raw_sql(&format!(
        "CREATE FUNCTION public.probe_narrow() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN \
             NEW.owner_group_id := '{group}'; NEW.visibility := 'group'; RETURN NEW; END $$; \
         CREATE TRIGGER probe_narrow BEFORE UPDATE OF source_url ON public.evidence \
             FOR EACH ROW EXECUTE FUNCTION public.probe_narrow();"
    ))
    .execute(&pool)
    .await
    .expect("a trigger that rewrites the pair");
    sqlx::query("UPDATE evidence SET source_url = 'https://example.org/x' WHERE id = $1")
        .bind(ev)
        .execute(&pool)
        .await
        .expect("an update that names neither column");
    let private = (group, "group".to_string());
    assert_eq!(pair(&pool, "evidence", "id", ev).await, private, "PREMISE");
    assert_eq!(
        pair(&pool, "evidence_embeddings", "evidence_id", ev).await,
        private
    );
}

/// Private evidence on a public claim, then the reverse: the row is stamped
/// from the evidence row, over whatever the writer declares, and follows it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_row_carries_its_evidence_rows_tenancy_not_its_claims(pool: PgPool) {
    let (agent, group) = viewer_fixture::seed_agent_with_group(&pool, "evemb-ten").await;
    let world = viewer_fixture::world_group(&pool).await;
    let claim = viewer_fixture::seed_public_claim(&pool, agent, "evemb ten").await;
    let ev = evidence(&pool, claim, "figure").await;
    let sibling = evidence(&pool, claim, "figure").await;
    // Narrow the claim (its evidence follows), then re-publish one evidence
    // row alone: evidence public, claim private.
    let narrowed =
        sqlx::query("UPDATE claims SET visibility = 'group', owner_group_id = $2 WHERE id = $1")
            .bind(claim)
            .bind(group)
            .execute(&pool)
            .await
            .expect("narrow the claim");
    assert_eq!(narrowed.rows_affected(), 1);
    let republish = "UPDATE evidence SET visibility = 'public', owner_group_id = $2 WHERE id = $1";
    sqlx::query(republish)
        .bind(ev)
        .bind(world)
        .execute(&pool)
        .await
        .expect("re-publish the evidence row");
    let private = (group, "group".to_string());
    let public = (world, "public".to_string());
    assert_eq!(pair(&pool, "claims", "id", claim).await, private, "PREMISE");
    assert_eq!(pair(&pool, "evidence", "id", ev).await, public, "PREMISE");

    // Declared as the claim's pair on `ev`, and as public on the private
    // sibling: the evidence row's pair wins both times.
    for (id, owner, visibility) in [(ev, group, "group"), (sibling, world, "public")] {
        sqlx::query(
            "INSERT INTO evidence_embeddings \
                 (evidence_id, space_id, vector, owner_group_id, visibility) \
             VALUES ($1, $2, $3::vector, $4, $5)",
        )
        .bind(id)
        .bind(SPACE.id)
        .bind(vec_angle(0.0))
        .bind(owner)
        .bind(visibility)
        .execute(&pool)
        .await
        .expect("insert a declared row");
    }
    let vector_pair = |id| pair(&pool, "evidence_embeddings", "evidence_id", id);
    assert_eq!(vector_pair(ev).await, public);
    assert_eq!(vector_pair(sibling).await, private);

    // An outsider reads the public row and not the group one.
    let app = viewer_fixture::downgraded_pool(&pool, "epigraph_app").await;
    let seen: Vec<Uuid> = sqlx::query_scalar("SELECT evidence_id FROM evidence_embeddings")
        .fetch_all(&app)
        .await
        .expect("read as the app role");
    assert_eq!(seen, vec![ev], "an outsider sees only the public row");

    // The rows follow: a change of the evidence row alone, and one that
    // reaches the evidence through its claim.
    sqlx::query(republish)
        .bind(sibling)
        .bind(world)
        .execute(&pool)
        .await
        .expect("publish the sibling");
    assert_eq!(vector_pair(sibling).await, public);
    let (_, other) = viewer_fixture::seed_agent_with_group(&pool, "evemb-ten-other").await;
    sqlx::query("UPDATE claims SET owner_group_id = $2 WHERE id = $1")
        .bind(claim)
        .bind(other)
        .execute(&pool)
        .await
        .expect("re-own the claim");
    let after = pair(&pool, "evidence", "id", sibling).await;
    assert_eq!(after, (other, "group".into()), "PREMISE: evidence follows");
    assert_eq!(vector_pair(sibling).await, after);

    // A writer of both groups cannot move the row's owner directly (the
    // policies admit it; the owner guard refuses).
    let r = viewer_fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
        let both = format!("{group},{other}");
        sqlx::query(
            "SELECT set_config('epigraph.principal_id', $1, false), \
                    set_config('epigraph.group_ids', $2, false), \
                    set_config('epigraph.writable_group_ids', $2, false)",
        )
        .bind(agent.to_string())
        .bind(both)
        .execute(&mut *conn)
        .await
        .expect("stamp the session");
        let same = sqlx::query(
            "UPDATE evidence_embeddings SET owner_group_id = owner_group_id \
              WHERE evidence_id = $1",
        )
        .bind(sibling)
        .execute(&mut *conn)
        .await
        .expect("CALIBRATION: the session may update the row");
        assert_eq!(same.rows_affected(), 1, "CALIBRATION");
        let r = sqlx::query(
            "UPDATE evidence_embeddings SET owner_group_id = $2 WHERE evidence_id = $1",
        )
        .bind(sibling)
        .bind(group)
        .execute(&mut *conn)
        .await;
        sqlx::query("RESET ALL")
            .execute(&mut *conn)
            .await
            .expect("clear the stamp");
        (conn, r)
    })
    .await;
    assert_eq!(sqlstate(&r).as_deref(), Some("42501"), "re-own: {r:?}");
}

/// One INSERT as the application role in a transaction whose session variables
/// say `principal` reads and writes `group`, declaring `group` as the owner.
async fn app_embed(
    pool: &PgPool,
    principal: Uuid,
    group: Uuid,
    evidence: Uuid,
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
            .bind(group.to_string())
            .execute(&mut *conn)
            .await?;
            let n = sqlx::query(
                "INSERT INTO evidence_embeddings \
                     (evidence_id, space_id, vector, owner_group_id, visibility) \
                 VALUES ($1, $2, $3::vector, $4, 'group')",
            )
            .bind(evidence)
            .bind(SPACE.id)
            .bind(vec_angle(0.0))
            .bind(group)
            .execute(&mut *conn)
            .await?
            .rows_affected();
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

/// An outsider gets one refusal, whether the evidence is open, sealed or
/// already embedded. The grants are 449's own: `grant_app_privileges` is not
/// called.
#[sqlx::test(migrations = "../../migrations")]
async fn an_outsider_places_no_vector_and_learns_no_state(pool: PgPool) {
    let (outsider, g) = viewer_fixture::seed_agent_with_group(&pool, "evemb-out-g").await;
    let (member, h) = viewer_fixture::seed_agent_with_group(&pool, "evemb-out-h").await;
    active_epoch(&pool, h).await;
    let claim = viewer_fixture::seed_group_claim(&pool, member, h, "evemb out").await;
    let plain = evidence(&pool, claim, "figure").await;
    let sealed = evidence(&pool, claim, "figure").await;
    let embedded = evidence(&pool, claim, "figure").await;
    let mut conn = pool.acquire().await.expect("acquire");
    seal(&mut conn, sealed, h).await.expect("seal");
    drop(conn);
    // CALIBRATION: the same statement from a member lands, owned by H.
    assert_eq!(
        app_embed(&pool, member, h, embedded).await.expect("member"),
        1
    );
    assert_eq!(
        pair(&pool, "evidence_embeddings", "evidence_id", embedded).await,
        (h, "group".into())
    );
    // CALIBRATION: a member is told that the sealed row is sealed.
    let r = app_embed(&pool, member, h, sealed).await;
    assert!(format!("{r:?}").contains("SEALED"), "{r:?}");

    let mut seen = Vec::new();
    for ev in [plain, sealed, embedded] {
        let r = app_embed(&pool, outsider, g, ev).await;
        let message = match &r {
            Err(sqlx::Error::Database(e)) => e.message().replace(&ev.to_string(), "<evidence>"),
            other => panic!("the outsider was admitted on {ev}: {other:?}"),
        };
        seen.push((sqlstate(&r), message));
    }
    assert_eq!(seen[0].0.as_deref(), Some("42501"), "{seen:?}");
    assert!(
        seen.iter().all(|s| *s == seen[0]),
        "one refusal for every state: {seen:?}"
    );
    assert_eq!(rows_for(&pool, plain).await, 0);
}

/// The owner is judged twice. A re-own that commits while a member's INSERT
/// waits for the evidence row is seen by the second look, under the lock, and
/// refused in the guard's own words (the table's policy would refuse it later,
/// after every other check had answered).
#[sqlx::test(migrations = "../../migrations")]
async fn a_reown_committed_during_the_wait_is_seen_under_the_lock(pool: PgPool) {
    let (member, h) = viewer_fixture::seed_agent_with_group(&pool, "evemb-recheck-h").await;
    let (_, g) = viewer_fixture::seed_agent_with_group(&pool, "evemb-recheck-g").await;
    let claim = viewer_fixture::seed_group_claim(&pool, member, h, "evemb recheck").await;
    let ev = evidence(&pool, claim, "figure").await;

    let mut reown = pool.begin().await.expect("begin re-own");
    sqlx::query("UPDATE evidence SET owner_group_id = $2 WHERE id = $1")
        .bind(ev)
        .bind(g)
        .execute(&mut *reown)
        .await
        .expect("re-own, uncommitted");
    let writer = tokio::spawn({
        let pool = pool.clone();
        async move { app_embed(&pool, member, h, ev).await }
    });
    let waited = lock_waiters_reach(&pool, 1).await;
    reown.commit().await.expect("the re-own commits first");
    let r = writer.await.expect("the writer task");
    assert!(
        waited,
        "the writer never waited for the evidence row: {r:?}"
    );
    assert_eq!(sqlstate(&r).as_deref(), Some("42501"), "{r:?}");
    assert!(
        format!("{r:?}").contains("is not owned by a group this session writes"),
        "refused by the guard, not by the policy behind it: {r:?}"
    );
    assert_eq!(rows_for(&pool, ev).await, 0);
}

/// A session that may not write the evidence is refused before the guard takes
/// a lock, so it can neither block that evidence's writers nor time how long
/// they hold the row.
#[sqlx::test(migrations = "../../migrations")]
async fn an_outsider_is_refused_without_waiting_for_the_row(pool: PgPool) {
    let (outsider, g) = viewer_fixture::seed_agent_with_group(&pool, "evemb-nolock-g").await;
    let (member, h) = viewer_fixture::seed_agent_with_group(&pool, "evemb-nolock-h").await;
    let claim = viewer_fixture::seed_group_claim(&pool, member, h, "evemb nolock").await;
    let ev = evidence(&pool, claim, "figure").await;
    let mut holder = pool.begin().await.expect("begin holder");
    sqlx::query("SELECT 1 FROM evidence WHERE id = $1 FOR NO KEY UPDATE")
        .bind(ev)
        .execute(&mut *holder)
        .await
        .expect("hold the evidence row");
    let r = tokio::time::timeout(Duration::from_secs(10), app_embed(&pool, outsider, g, ev))
        .await
        .expect("the outsider waited for a row it may not write");
    assert_eq!(sqlstate(&r).as_deref(), Some("42501"), "{r:?}");
    holder.rollback().await.expect("rollback");
}

async fn store(pool: &PgPool, viewer: &Viewer, ev: Uuid, vector: &str) -> bool {
    let mut conn = pool.acquire().await.expect("acquire");
    EvidenceRepository::store_embedding_in_space_as(
        &mut conn,
        viewer,
        EvidenceId::from_uuid(ev),
        SPACE,
        vector,
    )
    .await
    .expect("the store runs")
}

/// On the superuser pool, so the `false` answers are the statement's own.
#[sqlx::test(migrations = "../../migrations")]
async fn the_store_writes_replaces_and_declines(pool: PgPool) {
    let (member, h) = viewer_fixture::seed_agent_with_group(&pool, "evemb-store-h").await;
    let (outsider, _) = viewer_fixture::seed_agent_with_group(&pool, "evemb-store-g").await;
    active_epoch(&pool, h).await;
    let claim = viewer_fixture::seed_group_claim(&pool, member, h, "evemb store").await;
    let ev = evidence(&pool, claim, "figure").await;
    let sealed = evidence(&pool, claim, "figure").await;
    let mut conn = pool.acquire().await.expect("acquire");
    seal(&mut conn, sealed, h).await.expect("seal");
    drop(conn);
    let member = Viewer::resolve(&pool, member).await.expect("resolve");
    let outsider = Viewer::resolve(&pool, outsider).await.expect("resolve");
    let (_scoped, system) = viewer_fixture::bypass(&pool).await;

    assert!(!store(&pool, &outsider, ev, &vec_angle(0.0)).await);
    assert_eq!(rows_for(&pool, ev).await, 0, "the outsider wrote nothing");

    assert!(store(&pool, &member, ev, &vec_angle(0.0)).await);
    assert!(store(&pool, &member, ev, &vec_angle(20.0)).await);
    let (replaced, caption_vector): (bool, bool) = sqlx::query_as(
        "SELECT v.vector = $2::vector, e.embedding IS NOT NULL \
           FROM evidence_embeddings v JOIN evidence e ON e.id = v.evidence_id \
          WHERE v.evidence_id = $1",
    )
    .bind(ev)
    .bind(vec_angle(20.0))
    .fetch_one(&pool)
    .await
    .expect("exactly one row");
    assert!(replaced, "the second store replaces the first vector");
    assert!(!caption_vector, "evidence.embedding is not touched");
    assert!(!store(&pool, &outsider, ev, &vec_angle(40.0)).await);

    for viewer in [&member, &system] {
        assert!(!store(&pool, viewer, sealed, &vec_angle(0.0)).await);
    }
    assert!(!store(&pool, &system, Uuid::new_v4(), &vec_angle(0.0)).await);
    assert!(
        store(&pool, &system, ev, &vec_angle(0.0)).await,
        "CALIBRATION: the system viewer writes"
    );
}

/// A seal that commits while the store waits for the evidence row: the store
/// answers `false`, not an error, and writes nothing. (`evidence_embedding_
/// seal_race.rs` explains the interleaving.)
#[sqlx::test(migrations = "../../migrations")]
async fn a_seal_committing_while_the_store_waits_is_a_decline(pool: PgPool) {
    let (agent, group) = viewer_fixture::seed_agent_with_group(&pool, "evemb-race").await;
    active_epoch(&pool, group).await;
    let claim = viewer_fixture::seed_group_claim(&pool, agent, group, "evemb race").await;
    let ev = evidence(&pool, claim, "document").await;
    let (_scoped, viewer) = viewer_fixture::bypass(&pool).await;

    let mut a = pool.begin().await.expect("begin A");
    seal(&mut a, ev, group).await.expect("A: ciphertext row");
    sqlx::query("UPDATE evidence SET raw_content = '[sealed]' WHERE id = $1")
        .bind(ev)
        .execute(&mut *a)
        .await
        .expect("A: blank the evidence row (takes its lock)");

    let mut b = pool.acquire().await.expect("acquire B");
    let b_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *b)
        .await
        .expect("B's pid");
    let watcher = pool.clone();
    let committer = tokio::spawn(async move {
        let mut waited = false;
        for _ in 0..500 {
            waited = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
                                 WHERE pid = $1 AND wait_event_type = 'Lock')",
            )
            .bind(b_pid)
            .fetch_one(&watcher)
            .await
            .expect("read pg_stat_activity");
            if waited {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        a.commit().await.expect("commit A (the seal)");
        waited
    });
    let wrote = EvidenceRepository::store_embedding_in_space_as(
        &mut b,
        &viewer,
        EvidenceId::from_uuid(ev),
        SPACE,
        &vec_angle(0.0),
    )
    .await;
    assert!(
        committer.await.expect("the committer task"),
        "B never waited on the evidence row's lock, so the race was not exercised"
    );
    assert!(
        matches!(wrote, Ok(false)),
        "a declined store, got {wrote:?}"
    );
    assert_eq!(rows_for(&pool, ev).await, 0);
}

async fn search(pool: &PgPool, viewer: &Viewer, limit: i64) -> Vec<(Uuid, Uuid)> {
    let mut conn = pool.acquire().await.expect("acquire");
    EvidenceRepository::search_figure_claims_in_space(
        &mut conn,
        viewer,
        SPACE,
        &vec_angle(0.0),
        limit,
    )
    .await
    .expect("figure search")
    .iter()
    .map(|h| (h.claim_id, h.evidence_id))
    .collect()
}

/// Only figures with a vector in THIS space answer, best figure per claim, and
/// only for current claims.
#[sqlx::test(migrations = "../../migrations")]
async fn the_search_reads_one_space_and_ranks_claims(pool: PgPool) {
    let (agent, _) = viewer_fixture::seed_agent_with_group(&pool, "evemb-search").await;
    let claims: Vec<Uuid> = {
        let mut out = Vec::new();
        for name in ["two figures", "one figure", "retired", "text only"] {
            out.push(viewer_fixture::seed_public_claim(&pool, agent, name).await);
        }
        out
    };
    let mut figures = Vec::new();
    for (claim, deg) in [
        (claims[0], 50.0),
        (claims[0], 10.0),
        (claims[1], 30.0),
        (claims[2], 0.0),
    ] {
        let ev = evidence(&pool, claim, "figure").await;
        embed(&pool, ev, SPACE.id, &vec_angle(deg))
            .await
            .expect("embed");
        figures.push(ev);
    }
    // At distance zero, but not figures in this space: a caption vector in
    // the column, a vector in another space, and a non-figure row.
    let caption = evidence(&pool, claims[3], "figure").await;
    sqlx::query("UPDATE evidence SET embedding = $2::vector WHERE id = $1")
        .bind(caption)
        .bind(vector(1536, 0.5))
        .execute(&pool)
        .await
        .expect("a caption vector");
    embed(&pool, caption, twin_space(&pool).await, &vec_angle(0.0))
        .await
        .expect("a vector in the other space");
    let note = evidence(&pool, claims[3], "observation").await;
    embed(&pool, note, SPACE.id, &vec_angle(0.0))
        .await
        .expect("a non-figure vector");
    sqlx::query("UPDATE claims SET is_current = false WHERE id = $1")
        .bind(claims[2])
        .execute(&pool)
        .await
        .expect("retire a claim");

    let viewer = viewer_fixture::public_viewer(&pool).await;
    assert_eq!(
        search(&pool, &viewer, 10).await,
        vec![(claims[0], figures[1]), (claims[1], figures[2])]
    );
    assert_eq!(
        search(&pool, &viewer, 1).await,
        vec![(claims[0], figures[1])]
    );
}

/// On the superuser pool, so only the in-query predicates withhold rows: a
/// public figure of a private claim, and a private figure of a public claim.
#[sqlx::test(migrations = "../../migrations")]
async fn the_search_withholds_a_hidden_claim_or_figure(pool: PgPool) {
    let (owner, group) = viewer_fixture::seed_agent_with_group(&pool, "evemb-hid-o").await;
    let (stranger, _) = viewer_fixture::seed_agent_with_group(&pool, "evemb-hid-s").await;
    let world = viewer_fixture::world_group(&pool).await;
    let hidden_claim = viewer_fixture::seed_public_claim(&pool, owner, "hidden claim").await;
    let hidden_figure = viewer_fixture::seed_public_claim(&pool, owner, "hidden figure").await;
    let on_hidden = evidence(&pool, hidden_claim, "figure").await;
    let on_public = evidence(&pool, hidden_figure, "figure").await;
    for ev in [on_hidden, on_public] {
        embed(&pool, ev, SPACE.id, &vec_angle(0.0))
            .await
            .expect("embed");
    }
    for (table, id, visibility, g) in [
        ("claims", hidden_claim, "group", group),
        ("evidence", on_hidden, "public", world),
        ("evidence", on_public, "group", group),
    ] {
        sqlx::query(&format!(
            "UPDATE {table} SET visibility = $2, owner_group_id = $3 WHERE id = $1"
        ))
        .bind(id)
        .bind(visibility)
        .bind(g)
        .execute(&pool)
        .await
        .expect("set tenancy");
    }
    for (table, id, visibility) in [
        ("claims", hidden_claim, "group"),
        ("evidence", on_hidden, "public"),
        ("claims", hidden_figure, "public"),
        ("evidence", on_public, "group"),
    ] {
        assert_eq!(pair(&pool, table, "id", id).await.1, visibility, "PREMISE");
    }

    let owner = Viewer::resolve(&pool, owner).await.expect("resolve");
    let stranger = Viewer::resolve(&pool, stranger).await.expect("resolve");
    assert_eq!(
        search(&pool, &owner, 10).await.len(),
        2,
        "CALIBRATION: the owner finds both"
    );
    assert_eq!(search(&pool, &stranger, 10).await, vec![]);
}

/// The vector row's own tenancy withholds it too. The follow trigger keeps it
/// equal to the evidence row's, so only a row narrowed by itself can show it.
#[sqlx::test(migrations = "../../migrations")]
async fn the_search_withholds_a_vector_narrowed_by_itself(pool: PgPool) {
    let (owner, group) = viewer_fixture::seed_agent_with_group(&pool, "evemb-own-o").await;
    let (stranger, _) = viewer_fixture::seed_agent_with_group(&pool, "evemb-own-s").await;
    let claim = viewer_fixture::seed_public_claim(&pool, owner, "evemb own").await;
    let ev = evidence(&pool, claim, "figure").await;
    sqlx::query("UPDATE evidence SET owner_group_id = $2, visibility = 'public' WHERE id = $1")
        .bind(ev)
        .bind(group)
        .execute(&pool)
        .await
        .expect("a public figure the owner's group owns");
    embed(&pool, ev, SPACE.id, &vec_angle(0.0))
        .await
        .expect("embed");
    let owner = Viewer::resolve(&pool, owner).await.expect("resolve");
    let stranger = Viewer::resolve(&pool, stranger).await.expect("resolve");
    assert_eq!(
        search(&pool, &stranger, 5).await,
        vec![(claim, ev)],
        "CALIBRATION: public to begin with"
    );
    sqlx::query("UPDATE evidence_embeddings SET visibility = 'group' WHERE evidence_id = $1")
        .bind(ev)
        .execute(&pool)
        .await
        .expect("narrow the vector row");
    assert_eq!(search(&pool, &owner, 5).await, vec![(claim, ev)]);
    assert_eq!(search(&pool, &stranger, 5).await, vec![]);
}

/// The statement is served by the space's partial index (the cast and the
/// literal `space_id` match its definition), and a figure behind more than one
/// `ef_search` window of non-figure rows is still found.
#[sqlx::test(migrations = "../../migrations")]
async fn the_search_uses_the_spaces_index_past_the_ef_search_window(pool: PgPool) {
    let (agent, _) = viewer_fixture::seed_agent_with_group(&pool, "evemb-hnsw").await;
    let crowd = viewer_fixture::seed_public_claim(&pool, agent, "a crowd").await;
    for i in 0..80 {
        let ev = evidence(&pool, crowd, "observation").await;
        embed(&pool, ev, SPACE.id, &vec_angle(0.25 * f64::from(i)))
            .await
            .expect("embed");
    }
    let figured = viewer_fixture::seed_public_claim(&pool, agent, "a figure claim").await;
    let figure = evidence(&pool, figured, "figure").await;
    embed(&pool, figure, SPACE.id, &vec_angle(45.0))
        .await
        .expect("embed");
    let viewer = viewer_fixture::public_viewer(&pool).await;

    let mut conn = pool.acquire().await.expect("acquire");
    for s in [
        "SET enable_seqscan = off",
        "SET enable_bitmapscan = off",
        "SET enable_sort = off",
    ] {
        sqlx::query(s).execute(&mut *conn).await.expect(s);
    }
    let mut outer = conn.begin().await.expect("BEGIN");
    let scans = "SELECT COALESCE(pg_stat_get_xact_numscans( \
                 'evidence_embeddings_jina_v4_1024_hnsw'::regclass), 0)::bigint";
    let before: i64 = sqlx::query_scalar(scans)
        .fetch_one(&mut *outer)
        .await
        .expect("scans before");
    let hits = EvidenceRepository::search_figure_claims_in_space(
        &mut outer,
        &viewer,
        SPACE,
        &vec_angle(0.0),
        1,
    )
    .await
    .expect("figure search");
    let after: i64 = sqlx::query_scalar(scans)
        .fetch_one(&mut *outer)
        .await
        .expect("scans after");
    outer.rollback().await.expect("ROLLBACK");
    assert_eq!(
        hits.iter().map(|h| h.evidence_id).collect::<Vec<_>>(),
        vec![figure]
    );
    assert!(after > before, "the space's HNSW index was not used");
}

/// A figure behind more rows than the iterative scan may visit is still found:
/// the short page is retried as an exact scan.
#[sqlx::test(migrations = "../../migrations")]
async fn the_search_retries_a_short_page_exactly(pool: PgPool) {
    let (agent, _) = viewer_fixture::seed_agent_with_group(&pool, "evemb-exact").await;
    let crowd = viewer_fixture::seed_public_claim(&pool, agent, "a nearer crowd").await;
    for i in 0..200 {
        let ev = evidence(&pool, crowd, "observation").await;
        embed(&pool, ev, SPACE.id, &vec_angle(0.1 * f64::from(i)))
            .await
            .expect("embed");
    }
    let figured = viewer_fixture::seed_public_claim(&pool, agent, "a figure claim").await;
    let figure = evidence(&pool, figured, "figure").await;
    embed(&pool, figure, SPACE.id, &vec_angle(45.0))
        .await
        .expect("embed");
    let viewer = viewer_fixture::public_viewer(&pool).await;

    let mut conn = pool.acquire().await.expect("acquire");
    for s in [
        "SET enable_seqscan = off",
        "SET enable_bitmapscan = off",
        "SET enable_sort = off",
        "SET hnsw.max_scan_tuples = 50",
    ] {
        sqlx::query(s).execute(&mut *conn).await.expect(s);
    }
    // CALIBRATION: one iterative scan under this bound stops inside the crowd.
    let mut tx = conn.begin().await.expect("BEGIN");
    sqlx::query("SET LOCAL hnsw.iterative_scan = strict_order")
        .execute(&mut *tx)
        .await
        .expect("iterative scan");
    let dim = SPACE.dimension;
    let first_pass: Vec<Uuid> = sqlx::query_scalar(&format!(
        "SELECT v.evidence_id FROM evidence_embeddings v \
           JOIN evidence e ON e.id = v.evidence_id \
          WHERE v.space_id = '{}'::uuid AND e.evidence_type = 'figure' \
          ORDER BY v.vector::vector({dim}) <=> $1::vector({dim}) LIMIT 4",
        SPACE.id
    ))
    .bind(vec_angle(0.0))
    .fetch_all(&mut *tx)
    .await
    .expect("one iterative scan");
    tx.rollback().await.expect("ROLLBACK");
    assert_eq!(
        first_pass,
        Vec::<Uuid>::new(),
        "CALIBRATION: the bound cuts the scan"
    );

    let hits = EvidenceRepository::search_figure_claims_in_space(
        &mut conn,
        &viewer,
        SPACE,
        &vec_angle(0.0),
        1,
    )
    .await
    .expect("figure search");
    assert_eq!(
        hits.iter().map(|h| h.evidence_id).collect::<Vec<_>>(),
        vec![figure]
    );
}

/// A retired space answers nothing, though its vectors are still stored.
#[sqlx::test(migrations = "../../migrations")]
async fn a_retired_space_answers_no_search(pool: PgPool) {
    let (agent, _) = viewer_fixture::seed_agent_with_group(&pool, "evemb-retq").await;
    let claim = viewer_fixture::seed_public_claim(&pool, agent, "evemb retq").await;
    let ev = evidence(&pool, claim, "figure").await;
    embed(&pool, ev, SPACE.id, &vec_angle(0.0))
        .await
        .expect("embed");
    let viewer = viewer_fixture::public_viewer(&pool).await;
    assert_eq!(
        search(&pool, &viewer, 5).await,
        vec![(claim, ev)],
        "CALIBRATION: the live space answers"
    );
    sqlx::query("UPDATE embedding_spaces SET retired_at = now() WHERE id = $1")
        .bind(SPACE.id)
        .execute(&pool)
        .await
        .expect("retire the space");
    assert!(search(&pool, &viewer, 5).await.is_empty());
    assert_eq!(rows_for(&pool, ev).await, 1, "the vector is still there");
}

/// `docs/runbooks/449-undo.sql` takes everything 449 added back out, a second
/// run changes nothing, and evidence stays writable.
#[sqlx::test(migrations = "../../migrations")]
async fn the_undo_runbook_takes_449_back_out(pool: PgPool) {
    let undo = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/449-undo.sql"),
    )
    .expect("449-undo.sql");
    let (agent, group) = viewer_fixture::seed_agent_with_group(&pool, "evemb-undo").await;
    active_epoch(&pool, group).await;
    let claim = viewer_fixture::seed_public_claim(&pool, agent, "evemb undo").await;
    let ev = evidence(&pool, claim, "figure").await;
    embed(&pool, ev, SPACE.id, &vec_angle(0.0))
        .await
        .expect("a row to lose");
    let left = "SELECT (SELECT count(*) FROM pg_class \
                         WHERE relname = 'evidence_embeddings' \
                           AND relnamespace = 'public'::regnamespace) \
                     + (SELECT count(*) FROM pg_proc \
                         WHERE proname IN ('epigraph_evidence_embedding_guard', \
                                           'epigraph_sealed_evidence_has_no_embeddings', \
                                           'epigraph_evidence_embedding_inherit_tenancy', \
                                           'epigraph_evidence_embeddings_follow')) \
                     + (SELECT count(*) FROM pg_trigger \
                         WHERE tgname IN ('evidence_encryption_seal_needs_no_embeddings', \
                                          'evidence_evidence_embeddings_inherit_tenancy')) \
                     + (SELECT count(*) FROM embedding_spaces WHERE name = 'jina-v4-1024') \
                     + (SELECT count(*) FROM pg_attribute \
                         WHERE attrelid = 'embedding_spaces'::regclass AND attname = 'holds') \
                     + (SELECT count(*) FROM pg_proc \
                         WHERE proname = 'epigraph_embedding_space_immutable' \
                           AND prosrc LIKE '%holds%')";
    let n: i64 = sqlx::query_scalar(left)
        .fetch_one(&pool)
        .await
        .expect("count what 449 added");
    assert_eq!(n, 10, "CALIBRATION: the count sees 449's objects");
    for run in 1..=2 {
        sqlx::raw_sql(&undo)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("undo run {run}: {e}"));
        let n: i64 = sqlx::query_scalar(left)
            .fetch_one(&pool)
            .await
            .expect("count what is left");
        assert_eq!(n, 0, "run {run}: 449's objects remain");
    }
    // 420's registry still guards its rows, without the column.
    let r = sqlx::query("UPDATE embedding_spaces SET dimension = 7 WHERE id = $1")
        .bind(CLAIM_SPACE)
        .execute(&pool)
        .await;
    assert_eq!(sqlstate(&r).as_deref(), Some("55000"), "{r:?}");
    // Evidence still re-owns and seals: no trigger points at a dropped body.
    sqlx::query("UPDATE claims SET visibility = 'group', owner_group_id = $2 WHERE id = $1")
        .bind(claim)
        .bind(group)
        .execute(&pool)
        .await
        .expect("narrow below 449");
    let mut conn = pool.acquire().await.expect("acquire");
    seal(&mut conn, ev, group).await.expect("seal below 449");
}
