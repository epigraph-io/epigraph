//! Retiring a claim that review rejected (migration 417) moves no live belief:
//! nothing about it was accepted, so a duplicate mark hands none of it to the
//! canonical, and undoing the mark or retracting the claim has nothing to take
//! back.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_core::ClaimId;
use epigraph_db::visibility::Viewer;
use epigraph_db::{BbaSlot, ClaimRepository, FrameRepository, MassFunctionRepository, PgPool};
use epigraph_engine::admin_cascade::{
    apply_after_dedup, apply_after_retraction, apply_unmark, CascadeCause, CascadeState,
    CascadeTrigger,
};
use epigraph_engine::edge_factor::{ensure_binary_frame, preview_claim_belief_on_frame};
use sqlx::PgConnection;
use uuid::Uuid;

async fn agent(pool: &PgPool) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO agents (public_key) VALUES (sha256(gen_random_uuid()::text::bytea)) \
         RETURNING id",
    )
    .fetch_one(pool)
    .await
    .expect("agent")
}

async fn claim(pool: &PgPool, agent: Uuid, tag: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO claims (content, content_hash, truth_value, agent_id, belief, plausibility) \
         VALUES ($1, sha256($1::bytea), 0.6, $2, 0.7, 0.9) RETURNING id",
    )
    .bind(format!("rejected retirement {tag} {}", Uuid::new_v4()))
    .bind(agent)
    .fetch_one(pool)
    .await
    .expect("claim")
}

async fn link(pool: &PgPool, source: Uuid, target: Uuid) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', 'supports') RETURNING id",
    )
    .bind(source)
    .bind(target)
    .fetch_one(pool)
    .await
    .expect("link")
}

struct World {
    pool: PgPool,
    author: Uuid,
    frame: Uuid,
    /// Live, with a belief of 0.74.
    canonical: Uuid,
    /// Rejected, with a live supporter wired into it and a live link out.
    rejected: Uuid,
    far: Uuid,
}

impl World {
    async fn new(pool: PgPool, viewer: &Viewer) -> Self {
        let author = agent(&pool).await;
        let frame = ensure_binary_frame(&mut pool.acquire().await.expect("acquire"), viewer)
            .await
            .expect("binary frame");
        let canonical = claim(&pool, author, "canonical").await;
        let rejected = claim(&pool, author, "rejected").await;
        let far = claim(&pool, author, "far end").await;
        let supporter = claim(&pool, author, "supporter").await;
        let incoming = link(&pool, supporter, rejected).await;
        link(&pool, rejected, far).await;
        for (on, slot, mass) in [
            (canonical, None, 0.48),
            (rejected, Some(BbaSlot::Edge(incoming)), 0.6),
            (far, None, 0.3),
        ] {
            FrameRepository::assign_claim(&pool, on, frame, Some(0))
                .await
                .expect("bind");
            let m = serde_json::json!({"0": mass, "0,1": 1.0 - mass});
            let (by, kind) = (Some(author), Some("empirical"));
            match slot {
                Some(slot) => {
                    MassFunctionRepository::store_in_slot(
                        &pool, on, frame, by, slot, &m, None, None, None, kind, "unknown", None,
                    )
                    .await
                }
                None => {
                    MassFunctionRepository::store_with_perspective(
                        &pool, on, frame, by, None, &m, None, None, None, kind, "unknown", None,
                    )
                    .await
                }
            }
            .expect("evidence");
        }
        // Planted: a committed row is not rejected.
        sqlx::raw_sql(&format!(
            "SET session_replication_role = replica; \
             UPDATE claims SET candidate_state = 'rejected', candidate_decided_by = agent_id, \
                    candidate_decided_at = now(), candidate_reason = 'no' WHERE id = '{rejected}'; \
             RESET session_replication_role;"
        ))
        .execute(&pool)
        .await
        .expect("plant the state");
        Self {
            pool,
            author,
            frame,
            canonical,
            rejected,
            far,
        }
    }

    /// The belief of the live claims, and where every link and every BBA in
    /// force sits (the retirement's own records aside).
    async fn live(&self, viewer: &Viewer) -> (Vec<f64>, Vec<String>) {
        let mut conn = self.pool.acquire().await.expect("acquire");
        let mut beliefs = Vec::new();
        for id in [self.canonical, self.far] {
            let on = preview_claim_belief_on_frame(&mut conn, viewer, id, self.frame)
                .await
                .expect("preview")
                .expect("it has evidence");
            beliefs.push(on.pignistic_prob);
        }
        let rows = sqlx::query_scalar(
            "SELECT 'edge ' || id || ' ' || source_id || ' ' || target_id FROM edges \
              WHERE relationship = 'supports' AND valid_to IS NULL \
             UNION ALL \
             SELECT 'bba ' || id || ' ' || claim_id FROM mass_functions \
              WHERE retracted_at IS NULL ORDER BY 1",
        )
        .fetch_all(&mut *conn)
        .await
        .expect("rows");
        (beliefs, rows)
    }

    fn trigger(&self, cause: CascadeCause, into: Option<Uuid>) -> CascadeTrigger {
        CascadeTrigger::new(cause, Some(self.author), None, self.rejected, into)
    }

    /// The served beliefs that a cascade re-derived.
    async fn cached(&self) -> Vec<Option<f64>> {
        sqlx::query_scalar(
            "SELECT pignistic_prob FROM claims WHERE id = ANY($1) \
              ORDER BY array_position($1, id)",
        )
        .bind(vec![self.canonical, self.far])
        .fetch_all(&self.pool)
        .await
        .expect("cached")
    }

    async fn mark(&self, conn: &mut PgConnection, viewer: &Viewer) {
        ClaimRepository::mark_duplicate_act_conn(
            conn,
            ClaimId::from_uuid(self.rejected),
            ClaimId::from_uuid(self.canonical),
        )
        .await
        .expect("a rejected claim may be marked");
        let (status, report) = apply_after_dedup(
            conn,
            viewer,
            viewer,
            &self.trigger(CascadeCause::Dedup, Some(self.canonical)),
            self.rejected,
            self.canonical,
        )
        .await;
        assert!(matches!(status.status, CascadeState::Applied), "{status:?}");
        assert!(report.errors.is_empty(), "{:?}", report.errors);
    }
}

/// Every belief the retirement re-derived is the one it found.
async fn unmoved(w: &World, viewer: &Viewer, before: &(Vec<f64>, Vec<String>), after: &str) {
    assert_eq!(&w.live(viewer).await, before, "{after}");
    for (cached, was) in w.cached().await.into_iter().zip(&before.0) {
        if let Some(cached) = cached {
            assert!((cached - was).abs() < 1e-9, "{after}: {was} -> {cached}");
        }
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn marking_a_rejected_claim_and_undoing_it_moves_no_live_belief(pool: PgPool) {
    let (_scoped, viewer) = fixture::bypass(&pool).await;
    let w = World::new(pool, &viewer).await;
    let before = w.live(&viewer).await;
    assert!((before.0[0] - 0.74).abs() < 1e-9, "PREMISE: {before:?}");
    let mut conn = w.pool.acquire().await.expect("acquire");

    w.mark(&mut conn, &viewer).await;
    unmoved(&w, &viewer, &before, "the mark").await;

    let (outcome, report) = apply_unmark(
        &mut conn,
        &viewer,
        &viewer,
        &w.trigger(CascadeCause::Undedup, None),
        w.rejected,
        w.canonical,
    )
    .await
    .expect("the mark is undone");
    assert_eq!(outcome.canonical_id, w.canonical);
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    unmoved(&w, &viewer, &before, "the undo").await;
    let row: (bool, String) =
        sqlx::query_as("SELECT is_current, candidate_state::text FROM claims WHERE id = $1")
            .bind(w.rejected)
            .fetch_one(&w.pool)
            .await
            .expect("the claim");
    assert_eq!(row, (true, "rejected".into()), "back, and still rejected");
}

#[sqlx::test(migrations = "../../migrations")]
async fn retracting_a_rejected_claim_moves_no_live_belief(pool: PgPool) {
    let (_scoped, viewer) = fixture::bypass(&pool).await;
    let w = World::new(pool, &viewer).await;
    let before = w.live(&viewer).await;
    let mut conn = w.pool.acquire().await.expect("acquire");
    // A retraction names its actor.
    sqlx::query("SELECT set_config('epigraph.principal_id', $1::text, false)")
        .bind(w.author)
        .execute(&mut *conn)
        .await
        .expect("principal");

    ClaimRepository::retract_act_conn(
        &mut conn,
        None,
        ClaimId::from_uuid(w.rejected),
        ClaimId::from_uuid(w.canonical),
        "retract_claim",
        "never accepted",
    )
    .await
    .expect("a rejected claim may be retracted");
    let (status, report) = apply_after_retraction(
        &mut conn,
        &viewer,
        &viewer,
        &w.trigger(CascadeCause::Retraction, Some(w.canonical)),
        w.rejected,
        w.canonical,
    )
    .await;
    assert!(matches!(status.status, CascadeState::Applied), "{status:?}");
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    unmoved(&w, &viewer, &before, "the retraction").await;
}
