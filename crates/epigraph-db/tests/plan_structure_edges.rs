//! Which edges `WorkflowRepository::plan_structure_edges` reads for a plan
//! stored without `plan_index`, and on which member it puts them. The order
//! derived from them is `epigraph-ingest`'s `reconstructed_plan`.

use epigraph_db::{EdgeRepository, WorkflowRepository};
use sqlx::PgPool;
use uuid::Uuid;

#[path = "viewer_fixture.rs"]
mod fixture;

struct Db {
    pool: PgPool,
    agent: Uuid,
}

impl Db {
    async fn new(pool: PgPool) -> Self {
        let (agent, _) = fixture::seed_agent_with_group(&pool, "plan-structure").await;
        Self { pool, agent }
    }

    async fn claim(&self, text: &str) -> Uuid {
        fixture::seed_public_claim(&self.pool, self.agent, text).await
    }

    /// A claim that supersedes `of`, in step lineage `lineage`.
    async fn version(&self, text: &str, of: Uuid, lineage: Uuid) -> Uuid {
        let id = self.claim(text).await;
        self.set_lineage(id, lineage).await;
        sqlx::query("UPDATE claims SET supersedes = $2 WHERE id = $1")
            .bind(id)
            .bind(of)
            .execute(&self.pool)
            .await
            .expect("harness: supersedes");
        id
    }

    async fn set_lineage(&self, id: Uuid, lineage: Uuid) {
        sqlx::query("UPDATE claims SET step_lineage_id = $2 WHERE id = $1")
            .bind(id)
            .bind(lineage)
            .execute(&self.pool)
            .await
            .expect("harness: step_lineage_id");
    }

    async fn edge(&self, source: Uuid, target: Uuid, rel: &str, state: &str) -> Uuid {
        sqlx::query_scalar(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                                candidate_state) \
             VALUES ($1, 'claim', $2, 'claim', $3, $4::epigraph_candidate_state) RETURNING id",
        )
        .bind(source)
        .bind(target)
        .bind(rel)
        .bind(state)
        .fetch_one(&self.pool)
        .await
        .expect("harness: edge")
    }

    async fn retract(&self, edge: Uuid) {
        let mut conn = self.pool.acquire().await.expect("acquire");
        assert!(EdgeRepository::retract_by_id(&mut conn, edge)
            .await
            .expect("retract"));
    }

    /// `(source, target, relationship, retracted)`, sorted.
    async fn read(&self, members: &[Uuid], retired: &[Uuid]) -> Vec<(Uuid, Uuid, String, bool)> {
        let viewer = fixture::public_viewer(&self.pool).await;
        let mut conn = self.pool.acquire().await.expect("acquire");
        let mut rows: Vec<_> =
            WorkflowRepository::plan_structure_edges(&mut conn, &viewer, members, retired)
                .await
                .expect("plan_structure_edges")
                .into_iter()
                .map(|e| (e.source_id, e.target_id, e.relationship, e.retracted))
                .collect();
        rows.sort();
        rows
    }
}

fn sorted(
    rows: impl IntoIterator<Item = (Uuid, Uuid, &'static str, bool)>,
) -> Vec<(Uuid, Uuid, String, bool)> {
    let mut rows: Vec<_> = rows
        .into_iter()
        .map(|(s, t, rel, r)| (s, t, rel.to_string(), r))
        .collect();
    rows.sort();
    rows
}

/// A chain edge out of force is returned and marked; a `decomposes_to` edge
/// out of force is not returned; an edge that is not committed is never
/// returned, whichever way it points.
#[sqlx::test(migrations = "../../migrations")]
async fn only_committed_edges_are_read_and_a_retracted_chain_edge_is_marked(pool: PgPool) {
    let db = Db::new(pool).await;
    let (p1, p2) = (db.claim("phase 1").await, db.claim("phase 2").await);
    let (a, b) = (db.claim("step a").await, db.claim("step b").await);
    let members = [p1, p2, a, b];
    for step in [a, b] {
        db.edge(p1, step, "decomposes_to", "committed").await;
    }
    db.edge(a, b, "step_follows", "committed").await;
    for (s, t, rel) in [
        (b, a, "step_follows"),
        (p1, p2, "phase_follows"),
        (p2, a, "decomposes_to"),
    ] {
        db.edge(s, t, rel, "candidate").await;
    }
    let committed = [
        (p1, a, "decomposes_to", false),
        (p1, b, "decomposes_to", false),
        (a, b, "step_follows", false),
    ];
    assert_eq!(db.read(&members, &[]).await, sorted(committed));

    for (s, t, rel) in [(p2, p1, "phase_follows"), (p2, b, "decomposes_to")] {
        let edge = db.edge(s, t, rel, "committed").await;
        db.retract(edge).await;
    }
    let want = sorted(
        committed
            .into_iter()
            .chain([(p2, p1, "phase_follows", true)]),
    );
    assert_eq!(db.read(&members, &[]).await, want);
}

/// `x1 <- x2 <- x3` by `supersedes`; the edges sit on `x3`, where an evolve
/// leaves them. They are read as the member's when one member is followed,
/// and dropped when two are; a live member is preferred to a retired one.
#[sqlx::test(migrations = "../../migrations")]
async fn a_moved_edge_is_put_on_the_one_member_its_claim_follows(pool: PgPool) {
    let db = Db::new(pool).await;
    let lineage = Uuid::new_v4();
    let x1 = db.claim("step x").await;
    db.set_lineage(x1, lineage).await;
    let x2 = db.version("step x, second", x1, lineage).await;
    let x3 = db.version("step x, third", x2, lineage).await;
    let (phase, op) = (db.claim("phase").await, db.claim("operation").await);
    db.edge(phase, x3, "decomposes_to", "committed").await;
    db.edge(x3, op, "decomposes_to", "committed").await;
    let on = |member: Uuid| {
        sorted([
            (phase, member, "decomposes_to", false),
            (member, op, "decomposes_to", false),
        ])
    };

    assert_eq!(db.read(&[phase, op, x1], &[]).await, on(x1));
    assert_eq!(db.read(&[phase, op], &[x1]).await, on(x1), "retired");
    assert_eq!(db.read(&[phase, op, x1, x2], &[]).await, [], "two members");
    assert_eq!(db.read(&[phase, op, x1], &[x2]).await, on(x1), "x1 is live");
    assert_eq!(db.read(&[phase, op, x2], &[x1]).await, on(x2), "x2 is live");
    assert_eq!(db.read(&[phase, op, x3, x1], &[]).await, on(x3), "itself");
}

/// `supersedes` alone is a correction of the claim; the step's own versions
/// also share its `step_lineage_id`.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_of_another_lineage_is_not_a_version_of_the_member(pool: PgPool) {
    let db = Db::new(pool).await;
    let lineage = Uuid::new_v4();
    let x = db.claim("step x").await;
    db.set_lineage(x, lineage).await;
    let other = db.version("another step", x, Uuid::new_v4()).await;
    let phase = db.claim("phase").await;
    db.edge(phase, other, "decomposes_to", "committed").await;
    assert_eq!(db.read(&[phase, x], &[]).await, []);

    db.set_lineage(other, lineage).await;
    let want = sorted([(phase, x, "decomposes_to", false)]);
    assert_eq!(db.read(&[phase, x], &[]).await, want, "calibration");
}
