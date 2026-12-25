//! The review queue read, page by page (backlog d24e7189; migrations 490, 492).
//!
//! `CandidateStateRepository::list_queue` pages candidate claims and edges
//! together, oldest first. Pinned here: a walk returns every candidate once
//! whatever the page size, rows created in the same instant included; `kind`
//! narrows a page to one table; and each arm of the shipped statement reads
//! its partial index (490's on `claims`, 492's on `edges`) under that table's
//! row security, in order, without a sort.
//! The plan is read under `SET ROLE epigraph_app`: on the superuser pool row
//! security never applies.

#[path = "viewer_fixture.rs"]
mod fixture;
#[path = "support/statement_log.rs"]
mod statement_log;

use epigraph_db::repos::claim::KeysetPosition;
use epigraph_db::visibility::Viewer;
use epigraph_db::{CandidateKind, CandidateQueueRow, CandidateStateRepository};
use sqlx::PgPool;
use uuid::Uuid;

const EARLY: &str = "2026-01-01T00:00:00.000001Z";
const LATE: &str = "2026-01-02T00:00:00Z";

async fn claim(pool: &PgPool, author: Uuid, group: Uuid, state: &str, at: &str) -> Uuid {
    let content = format!("d24e7189 queue page {}", Uuid::new_v4());
    sqlx::query_scalar(
        "INSERT INTO claims (content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id, candidate_state, created_at) \
         VALUES ($1, sha256($1::bytea), 0.6, $2, true, 'public', $3, \
                 $4::epigraph_candidate_state, $5::timestamptz) RETURNING id",
    )
    .bind(&content)
    .bind(author)
    .bind(group)
    .bind(state)
    .bind(at)
    .fetch_one(pool)
    .await
    .expect("seed claim")
}

async fn edge(pool: &PgPool, from: Uuid, to: Uuid, rel: &str, state: &str, at: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            candidate_state, created_at) \
         VALUES ($1, 'claim', $2, 'claim', $3, $4::epigraph_candidate_state, \
                 $5::timestamptz) RETURNING id",
    )
    .bind(from)
    .bind(to)
    .bind(rel)
    .bind(state)
    .bind(at)
    .fetch_one(pool)
    .await
    .expect("seed edge")
}

async fn walk(
    pool: &PgPool,
    viewer: &Viewer,
    kind: Option<CandidateKind>,
    size: i64,
) -> Vec<CandidateQueueRow> {
    let mut conn = pool.acquire().await.expect("acquire");
    let mut after: Option<KeysetPosition> = None;
    let mut all = Vec::new();
    for _ in 0..20 {
        let page = CandidateStateRepository::list_queue(&mut conn, viewer, kind, after, size)
            .await
            .expect("queue page");
        assert!(page.len() as i64 <= size, "a page holds at most its limit");
        // Through the token, as a caller of the API pages.
        after = page
            .last()
            .map(|r| KeysetPosition::decode(&r.cursor().encode()).expect("its own token"));
        let done = page.is_empty();
        all.extend(page);
        if done {
            return all;
        }
    }
    panic!("the walk did not end");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_walk_returns_every_candidate_once_in_order(pool: PgPool) {
    let (author, group) = fixture::seed_agent_with_group(&pool, "queue-author").await;
    let viewer = Viewer::resolve(&pool, author).await.expect("viewer");
    let live = claim(&pool, author, group, "committed", EARLY).await;
    let mut early = Vec::new();
    for _ in 0..2 {
        early.push(claim(&pool, author, group, "candidate", EARLY).await);
    }
    let (first, second) = (early[0], early[1]);
    early.push(edge(&pool, live, first, "corroborates", "candidate", EARLY).await);
    early.push(edge(&pool, live, second, "supports", "candidate", EARLY).await);
    early.sort();
    let late_edge = edge(&pool, live, first, "refines", "candidate", LATE).await;
    let late_claim = claim(&pool, author, group, "candidate", LATE).await;
    edge(&pool, live, late_claim, "supports", "committed", EARLY).await;
    let mut want = early;
    let mut late = vec![late_edge, late_claim];
    late.sort();
    want.extend(late);

    for size in [1, 2, 3, 100] {
        let ids: Vec<Uuid> = walk(&pool, &viewer, None, size)
            .await
            .iter()
            .map(|r| r.id)
            .collect();
        assert_eq!(ids, want, "page size {size}");
    }

    let claims = walk(&pool, &viewer, Some(CandidateKind::Claim), 2).await;
    assert_eq!(claims.len(), 3);
    assert!(claims
        .iter()
        .all(|r| r.kind == "claim" && r.agent_id == Some(author) && r.content.is_some()));
    let edges = walk(&pool, &viewer, Some(CandidateKind::Edge), 2).await;
    assert_eq!(edges.len(), 3);
    assert!(edges
        .iter()
        .all(|r| r.kind == "edge" && r.source_id == Some(live) && r.target_id.is_some()));
}

/// Fails with 492's file dropped, with its predicate or key changed, and with
/// the statement's keyset, order or literal state moved out of the arm.
#[sqlx::test(migrations = "../../migrations")]
async fn the_edge_arm_reads_492s_index_in_order_under_row_security(pool: PgPool) {
    arm_reads_its_index(&pool, CandidateKind::Edge, "idx_edges_candidate_queue").await;
}

/// The claims twin, on 490's index.
#[sqlx::test(migrations = "../../migrations")]
async fn the_claim_arm_reads_490s_index_in_order_under_row_security(pool: PgPool) {
    arm_reads_its_index(&pool, CandidateKind::Claim, "idx_claims_candidate_queue").await;
}

async fn arm_reads_its_index(pool: &PgPool, kind: CandidateKind, index: &str) {
    let (author, _) = fixture::seed_agent_with_group(pool, "queue-plan").await;
    let viewer = Viewer::resolve(pool, author).await.expect("viewer");
    let mut conn = pool.acquire().await.expect("acquire");
    for stmt in ["SET ROLE epigraph_app", "SET enable_seqscan = off"] {
        sqlx::query(stmt)
            .execute(&mut *conn)
            .await
            .unwrap_or_else(|e| panic!("{stmt}: {e}"));
    }
    let after = KeysetPosition {
        created_at: chrono::Utc::now(),
        id: Uuid::new_v4(),
    };
    let (page, statements) = statement_log::capture(CandidateStateRepository::list_queue(
        &mut conn,
        &viewer,
        Some(kind),
        Some(after),
        50,
    ))
    .await;
    page.expect("queue page");
    let sql = statements
        .iter()
        .find(|s| s.normalized().contains("candidate_state = 'candidate'"))
        .unwrap_or_else(|| {
            panic!(
                "CALIBRATION: the capture must see the queue's statement:\n{}",
                statement_log::describe(&statements)
            )
        })
        .text()
        .to_string();
    let plan = sqlx::query_scalar::<_, String>(&format!("EXPLAIN (COSTS OFF) {sql}"))
        .bind(50_i64)
        .bind(after.created_at)
        .bind(after.id)
        .bind(kind.as_str())
        .bind(viewer.group_bind().expect("a scoped viewer"))
        .fetch_all(&mut *conn)
        .await
        .expect("explain the queue's statement");
    let at = plan
        .iter()
        .position(|l| l.contains(index))
        .unwrap_or_else(|| panic!("{index} is not used:\n{}", plan.join("\n")));
    assert!(
        plan[at].contains("Index Scan using"),
        "an ordered index scan:\n{}",
        plan.join("\n")
    );
    assert!(
        !plan[..at]
            .iter()
            .rev()
            .take_while(|l| !l.contains("Limit"))
            .any(|l| l.contains("Sort")),
        "the arm's limit reads the index's order, with no sort between:\n{}",
        plan.join("\n")
    );
    assert!(
        plan[at + 1].contains("Index Cond:") && plan[at + 1].contains("created_at"),
        "the keyset bounds the scan:\n{}",
        plan.join("\n")
    );
}
