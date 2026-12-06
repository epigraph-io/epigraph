//! Migration 404: a change of a frame's belief tier queues the frame's cached
//! beliefs for a recompute, in the writer's transaction (ruling a2162099 on
//! backlog 4d14e902: an override write must schedule the affected frame's
//! recompute), and the database refuses an invalid override on the
//! application role too (backlog 8773a687).
//!
//! The tier is the three keys `epigraph_engine::belief_profile::FrameTier`
//! reads: `belief_profile`, `intra_evidence_locality_factor`,
//! `evidence_type_weights`. Queued: every claim with a BBA on the frame and
//! every claim whose cache records the frame (`claims.belief_frame_id`),
//! reason `frame_profile`. Not queued: claims of other frames, a write of
//! another key, a write that leaves the tier as it was.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::visibility::Viewer;
use sqlx::{Connection, Executor, PgConnection, PgPool};
use uuid::Uuid;

async fn frame(pool: &PgPool) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO frames (name, hypotheses) VALUES ($1, ARRAY['h0','h1']::text[]) RETURNING id",
    )
    .bind(format!("q401-{}", Uuid::new_v4()))
    .fetch_one(pool)
    .await
    .expect("seed frame")
}

async fn bba(pool: &PgPool, claim: Uuid, frame: Uuid, source: Uuid) {
    sqlx::query(
        "INSERT INTO mass_functions \
           (claim_id, frame_id, source_agent_id, masses, conflict_k, combination_method, \
            source_strength, evidence_type, locality_tag) \
         VALUES ($1, $2, $3, '{\"0\": 0.6, \"0,1\": 0.4}'::jsonb, 0.0, 'auto_wire', 0.9, \
                 'empirical', 'unknown')",
    )
    .bind(claim)
    .bind(frame)
    .bind(source)
    .execute(pool)
    .await
    .expect("insert a BBA");
}

async fn clear_queue(pool: &PgPool) {
    sqlx::query("DELETE FROM belief_recompute_queue")
        .execute(pool)
        .await
        .expect("clear the queue");
}

/// `(claim_id, reason)` of every queued row, ordered by claim.
async fn queued(pool: &PgPool) -> Vec<(Uuid, String)> {
    sqlx::query_as("SELECT claim_id, reason FROM belief_recompute_queue ORDER BY claim_id, reason")
        .fetch_all(pool)
        .await
        .expect("read the queue")
}

async fn set_key(pool: &PgPool, f: Uuid, patch: serde_json::Value) {
    sqlx::query("UPDATE frames SET properties = properties || $2 WHERE id = $1")
        .bind(f)
        .bind(patch)
        .execute(pool)
        .await
        .expect("update frame properties");
}

fn sorted(mut v: Vec<(Uuid, String)>) -> Vec<(Uuid, String)> {
    v.sort();
    v
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_frame_tier_change_queues_every_cache_folded_on_the_frame(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "q401").await;
    let f = frame(&pool).await;
    let other = frame(&pool).await;
    let with_bba = fixture::seed_group_claim(&pool, agent, group, "q401 bba").await;
    let two_bbas = fixture::seed_group_claim(&pool, agent, group, "q401 two").await;
    let recorded = fixture::seed_group_claim(&pool, agent, group, "q401 recorded").await;
    let elsewhere = fixture::seed_group_claim(&pool, agent, group, "q401 elsewhere").await;
    bba(&pool, with_bba, f, agent).await;
    bba(&pool, two_bbas, f, agent).await;
    bba(&pool, two_bbas, other, agent).await;
    bba(&pool, elsewhere, other, agent).await;
    sqlx::query("UPDATE claims SET belief_frame_id = $2 WHERE id = $1")
        .bind(recorded)
        .bind(f)
        .execute(&pool)
        .await
        .expect("record the frame on a cache");
    let expected = sorted(
        [with_bba, two_bbas, recorded]
            .into_iter()
            .map(|c| (c, "frame_profile".to_string()))
            .collect(),
    );

    // Each tier key queues the frame's claims, once each.
    for patch in [
        serde_json::json!({ "belief_profile": { "testimonial_ceiling": 0.2 } }),
        serde_json::json!({ "belief_profile": { "testimonial_ceiling": 0.3 } }),
        serde_json::json!({ "intra_evidence_locality_factor": 0.5 }),
        serde_json::json!({ "evidence_type_weights": { "empirical": 0.7 } }),
    ] {
        clear_queue(&pool).await;
        set_key(&pool, f, patch.clone()).await;
        assert_eq!(queued(&pool).await, expected, "{patch}");
    }

    // The same value again, or another key: nothing queued.
    clear_queue(&pool).await;
    set_key(
        &pool,
        f,
        serde_json::json!({ "belief_profile": { "testimonial_ceiling": 0.3 } }),
    )
    .await;
    set_key(&pool, f, serde_json::json!({ "note": "not a tier key" })).await;
    assert_eq!(queued(&pool).await, vec![], "no tier change, no enqueue");

    // Removing the object is a tier change too.
    sqlx::query("UPDATE frames SET properties = properties - 'belief_profile' WHERE id = $1")
        .bind(f)
        .execute(&pool)
        .await
        .expect("remove the object");
    assert_eq!(queued(&pool).await, expected, "removal queues");

    // A frame with no claim queues nothing.
    clear_queue(&pool).await;
    let empty = frame(&pool).await;
    set_key(
        &pool,
        empty,
        serde_json::json!({ "belief_profile": { "testimonial_ceiling": 0.2 } }),
    )
    .await;
    assert_eq!(queued(&pool).await, vec![]);
}

fn csv(ids: &[Uuid]) -> String {
    ids.iter()
        .map(Uuid::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

/// A connection acting as the application role, stamped as `agent`.
async fn app_conn(pool: &PgPool, agent: Uuid) -> PgConnection {
    let viewer = Viewer::resolve(pool, agent)
        .await
        .expect("resolve the writer");
    let url = fixture::database_url_for(pool).await;
    let mut conn = PgConnection::connect(&url).await.expect("app connection");
    conn.execute("SET SESSION AUTHORIZATION epigraph_app")
        .await
        .expect("SET SESSION AUTHORIZATION epigraph_app");
    sqlx::query(
        "SELECT set_config('epigraph.group_ids', $1, false), \
                set_config('epigraph.writable_group_ids', $2, false), \
                set_config('epigraph.principal_id', $3, false)",
    )
    .bind(csv(viewer.group_bind().expect("a scoped viewer")))
    .bind(csv(viewer.writable_groups()))
    .bind(agent.to_string())
    .execute(&mut conn)
    .await
    .expect("stamp the writer");
    conn
}

/// The application role: a frame owner's own session is refused an invalid
/// object (`23514`), and its valid write queues the frame's claims through
/// the definer although the session holds no privilege on the queue.
///
/// Including a claim the writer CANNOT see: another group's private claim
/// with a BBA on the writer's frame. Its cache folds the frame's tier too,
/// so it must be queued; the definer reaches it only because its owner
/// (`epigraph_maintenance`) passes `mass_functions`' and `claims`'
/// `epigraph_definer_bypass()` arm. An owner change that lost the bypass
/// would queue only the writer's visible subset.
#[sqlx::test(migrations = "../../migrations")]
async fn the_application_role_is_refused_an_invalid_override_and_its_valid_write_queues(
    pool: PgPool,
) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "q401-app").await;
    let claim = fixture::seed_group_claim(&pool, agent, group, "q401 app claim").await;
    let mut app = app_conn(&pool, agent).await;
    let f: Uuid = sqlx::query_scalar(
        "INSERT INTO frames (name, hypotheses, visibility, owner_group_id) \
         VALUES ($1, ARRAY['h0','h1']::text[], 'group', $2) RETURNING id",
    )
    .bind(format!("q401-app-{}", Uuid::new_v4()))
    .bind(group)
    .fetch_one(&mut app)
    .await
    .expect("the application session creates its own frame");
    bba(&pool, claim, f, agent).await;
    let (stranger, stranger_group) = fixture::seed_agent_with_group(&pool, "q401-stranger").await;
    let hidden =
        fixture::seed_group_claim(&pool, stranger, stranger_group, "q401 hidden claim").await;
    bba(&pool, hidden, f, stranger).await;
    let seen: i64 = sqlx::query_scalar("SELECT count(*) FROM claims WHERE id = $1")
        .bind(hidden)
        .fetch_one(&mut app)
        .await
        .expect("the writer's session reads claims");
    assert_eq!(seen, 0, "the stranger's claim is hidden from the writer");
    let seen_bba: i64 =
        sqlx::query_scalar("SELECT count(*) FROM mass_functions WHERE claim_id = $1")
            .bind(hidden)
            .fetch_one(&mut app)
            .await
            .expect("the writer's session reads mass_functions");
    assert_eq!(seen_bba, 0, "and so is its BBA on the writer's frame");
    clear_queue(&pool).await;

    let bad = sqlx::query(
        "UPDATE frames SET properties = properties || \
         '{\"belief_profile\": {\"forecast\": {\"model_weight\": 7}}}'::jsonb WHERE id = $1",
    )
    .bind(f)
    .execute(&mut app)
    .await
    .expect_err("an invalid object is refused on the application role");
    assert_eq!(
        bad.as_database_error()
            .and_then(|e| e.code())
            .map(|c| c.to_string())
            .as_deref(),
        Some("23514"),
        "{bad:?}"
    );
    assert_eq!(
        queued(&pool).await,
        vec![],
        "nothing written, nothing queued"
    );

    let n = sqlx::query(
        "UPDATE frames SET properties = properties || \
         '{\"belief_profile\": {\"forecast\": {\"model_weight\": 0.4}}}'::jsonb WHERE id = $1",
    )
    .bind(f)
    .execute(&mut app)
    .await
    .expect("a valid object writes on the application role")
    .rows_affected();
    assert_eq!(n, 1, "the owner's session updates its own frame");
    assert_eq!(
        queued(&pool).await,
        sorted(vec![
            (claim, "frame_profile".to_string()),
            (hidden, "frame_profile".to_string()),
        ]),
        "the write queues every claim folded on the frame through the definer, the one \
         hidden from the writer included"
    );
}
