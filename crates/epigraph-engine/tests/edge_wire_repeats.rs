//! The wake-up of an existing edge (`was_created: false`) stores no BBA when
//! another edge in force states the same fact and holds it: one fact counts
//! once, however often its link is stored.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::PgPool;
use epigraph_engine::edge_factor::{auto_wire_edge_if_epistemic, EdgeFactorOutcome};
use uuid::Uuid;

#[sqlx::test(migrations = "../../migrations")]
async fn a_wake_up_does_not_count_a_repeated_fact_again(pool: PgPool) {
    let (author, _) = fixture::seed_agent_with_group(&pool, "repeat-author").await;
    let (_scoped, viewer) = fixture::bypass(&pool).await;
    for (relationship, reversed) in [("supports", false), ("contradicts", true)] {
        let mut ends = Vec::new();
        for n in 0..2 {
            let claim =
                fixture::seed_public_claim(&pool, author, &format!("{relationship} {n}")).await;
            sqlx::query("UPDATE claims SET belief = 0.8, plausibility = 0.9 WHERE id = $1")
                .bind(claim)
                .execute(&pool)
                .await
                .expect("plant an interval");
            ends.push(claim);
        }
        let (a, b) = (ends[0], ends[1]);
        let (c, d) = if reversed { (b, a) } else { (a, b) };
        let mut edges = Vec::new();
        for (source, target) in [(a, b), (c, d)] {
            let id: Uuid = sqlx::query_scalar(
                "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
                 VALUES ($1, 'claim', $2, 'claim', $3) RETURNING id",
            )
            .bind(source)
            .bind(target)
            .bind(relationship)
            .fetch_one(&pool)
            .await
            .expect("insert edge");
            edges.push((id, source, target));
        }
        let mut outcomes = Vec::new();
        for (edge, source, target) in edges {
            let mut tx = pool.begin().await.expect("begin");
            outcomes.push(
                auto_wire_edge_if_epistemic(
                    &mut tx,
                    &viewer,
                    false,
                    edge,
                    source,
                    "claim",
                    target,
                    "claim",
                    relationship,
                    author,
                )
                .await,
            );
            tx.commit().await.expect("commit");
        }
        assert_eq!(
            outcomes,
            [Some(EdgeFactorOutcome::Wired), None],
            "{relationship}: the first copy is woken, the second repeats it"
        );
        let stored: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM mass_functions WHERE slot_kind = 'edge' AND claim_id = ANY($1)",
        )
        .bind(&ends)
        .fetch_one(&pool)
        .await
        .expect("count BBAs");
        assert_eq!(stored, 1, "{relationship}");
    }
}

async fn believed(pool: &PgPool, author: Uuid, content: &str) -> Uuid {
    let claim = fixture::seed_public_claim(pool, author, content).await;
    sqlx::query("UPDATE claims SET belief = 0.8, plausibility = 0.9 WHERE id = $1")
        .bind(claim)
        .execute(pool)
        .await
        .expect("plant an interval");
    claim
}

async fn link(pool: &PgPool, source: Uuid, target: Uuid, relationship: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', $3) RETURNING id",
    )
    .bind(source)
    .bind(target)
    .bind(relationship)
    .fetch_one(pool)
    .await
    .expect("insert edge")
}

async fn entries(pool: &PgPool, edges: &[Uuid]) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM mass_functions WHERE slot_kind = 'edge' AND slot_id = ANY($1)",
    )
    .bind(edges)
    .fetch_one(pool)
    .await
    .expect("count BBAs")
}

/// Until another backend of this database waits for a lock, or `task` ends.
async fn until_blocked<T>(pool: &PgPool, task: &tokio::task::JoinHandle<T>) -> bool {
    for _ in 0..500 {
        let waiting: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
                             WHERE datname = current_database() AND wait_event_type = 'Lock')",
        )
        .fetch_one(pool)
        .await
        .expect("read the waits");
        if waiting || task.is_finished() {
            return waiting;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    false
}

/// The two copies of a symmetric link, one each way round, are woken at once.
/// Their targets differ, so neither wake-up waits for the other's claim; the
/// pair's lock makes the second wait, and it finds the fact counted.
#[sqlx::test(migrations = "../../migrations")]
async fn two_wake_ups_of_a_reversed_link_at_once_count_it_once(pool: PgPool) {
    let (author, _) = fixture::seed_agent_with_group(&pool, "at-once").await;
    let (_scoped, viewer) = fixture::bypass(&pool).await;
    for relationship in ["contradicts", "corroborates"] {
        let a = believed(&pool, author, &format!("{relationship} a")).await;
        let b = believed(&pool, author, &format!("{relationship} b")).await;
        let forth = link(&pool, a, b, relationship).await;
        let back = link(&pool, b, a, relationship).await;

        let mut first = pool.begin().await.expect("begin");
        let one = auto_wire_edge_if_epistemic(
            &mut first,
            &viewer,
            false,
            forth,
            a,
            "claim",
            b,
            "claim",
            relationship,
            author,
        )
        .await;
        assert_eq!(one, Some(EdgeFactorOutcome::Wired), "{relationship}");
        let second = tokio::spawn({
            let pool = pool.clone();
            async move {
                let (_scoped, viewer) = fixture::bypass(&pool).await;
                let mut tx = pool.begin().await.expect("begin");
                let two = auto_wire_edge_if_epistemic(
                    &mut tx,
                    &viewer,
                    false,
                    back,
                    b,
                    "claim",
                    a,
                    "claim",
                    relationship,
                    author,
                )
                .await;
                tx.commit().await.expect("commit the second");
                two
            }
        });
        let waited = until_blocked(&pool, &second).await;
        first.commit().await.expect("commit the first");
        let two = second.await.expect("the second");
        assert_eq!(entries(&pool, &[forth, back]).await, 1, "{relationship}");
        assert!(waited, "{relationship}: the second waits");
        assert_eq!(two, None, "{relationship}");
    }
}

/// A writer that holds the target's row wakes a repeated symmetric link while a
/// supersession, which holds the target's link lock, waits for that row. The
/// wake-up asks for no link lock, so both end.
#[sqlx::test(migrations = "../../migrations")]
async fn a_wake_up_under_a_held_claim_does_not_deadlock_a_supersession(pool: PgPool) {
    use epigraph_db::ClaimRepository;
    let (author, _) = fixture::seed_agent_with_group(&pool, "supersession").await;
    let (_scoped, viewer) = fixture::bypass(&pool).await;
    let source = believed(&pool, author, "a source").await;
    let old = believed(&pool, author, "the old text").await;
    let head = believed(&pool, author, "the new text").await;
    for sql in [
        "UPDATE claims SET is_current = false WHERE id = $1 AND $2::uuid IS NOT NULL",
        "UPDATE claims SET supersedes = $1 WHERE id = $2",
    ] {
        sqlx::query(sql)
            .bind(old)
            .bind(head)
            .execute(&pool)
            .await
            .expect("supersede");
    }
    let asked = link(&pool, source, head, "contradicts").await;
    let copy = link(&pool, head, source, "contradicts").await;

    let mut writer = pool.begin().await.expect("begin");
    let held = ClaimRepository::current_state_locked(&mut *writer, &viewer, &[head])
        .await
        .expect("hold the target");
    assert_eq!(held.len(), 1, "PREMISE");
    let cascade = tokio::spawn({
        let pool = pool.clone();
        async move {
            let (_scoped, bypass) = fixture::bypass(&pool).await;
            let bypass = &bypass;
            fixture::as_role(&pool, "epigraph_maintenance", |mut conn| async move {
                let moved = ClaimRepository::migrate_superseded_edges_to_head_conn(
                    &mut conn, bypass, old, head,
                )
                .await
                .map(|_| ())
                .map_err(|e| e.to_string());
                (conn, moved)
            })
            .await
        }
    });
    assert!(until_blocked(&pool, &cascade).await, "the cascade waits");
    let woken = auto_wire_edge_if_epistemic(
        &mut writer,
        &viewer,
        false,
        asked,
        source,
        "claim",
        head,
        "claim",
        "contradicts",
        author,
    )
    .await;
    writer.commit().await.expect("commit the writer");
    assert_eq!(cascade.await.expect("the cascade"), Ok(()));
    assert_eq!(woken, Some(EdgeFactorOutcome::Wired));
    assert_eq!(entries(&pool, &[asked, copy]).await, 1);
}

/// Links that were counted twice before are both re-derived when a supersession
/// has moved them onto a new claim: the cascade replaces what each held, and
/// reports no failure.
#[sqlx::test(migrations = "../../migrations")]
async fn a_cascade_re_derives_both_entries_of_a_link_counted_twice(pool: PgPool) {
    let (author, _) = fixture::seed_agent_with_group(&pool, "cascade").await;
    let (_scoped, viewer) = fixture::bypass(&pool).await;
    let old = believed(&pool, author, "the superseded source").await;
    let new = believed(&pool, author, "the new source").await;
    let target = fixture::seed_public_claim(&pool, author, "the target").await;
    let mut edges = Vec::new();
    for _ in 0..2 {
        let edge = link(&pool, new, target, "supports").await;
        let mut tx = pool.begin().await.expect("begin");
        let wired = auto_wire_edge_if_epistemic(
            &mut tx, &viewer, true, edge, new, "claim", target, "claim", "supports", author,
        )
        .await;
        tx.commit().await.expect("commit");
        assert_eq!(wired, Some(EdgeFactorOutcome::Wired), "PREMISE");
        edges.push(edge);
    }
    let stored = || async {
        sqlx::query_scalar::<_, String>(
            "SELECT masses::text FROM mass_functions \
              WHERE slot_kind = 'edge' AND slot_id = ANY($1) ORDER BY slot_id",
        )
        .bind(&edges)
        .fetch_all(&pool)
        .await
        .expect("read the entries")
    };
    let before = stored().await;
    assert_eq!(before.len(), 2, "PREMISE");

    sqlx::query("UPDATE claims SET belief = 0.3, plausibility = 0.6 WHERE id = $1")
        .bind(new)
        .execute(&pool)
        .await
        .expect("move the source's interval");
    let mut tx = pool.begin().await.expect("begin");
    let report =
        epigraph_engine::retraction_cascade::cascade_after_supersede(&mut tx, &viewer, old, new)
            .await;
    tx.commit().await.expect("commit");
    assert!(report.errors.is_empty(), "{report:?}");
    let after = stored().await;
    assert_eq!(after.len(), 2, "{report:?}");
    assert_eq!(after[0], after[1], "both from the present belief");
    assert_ne!(after[0], before[0], "{report:?}");
}
