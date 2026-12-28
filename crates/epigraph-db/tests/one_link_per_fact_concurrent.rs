//! Two create-or-gets of one claim-to-claim link at the same time store one
//! edge: the second waits for the first and then finds its row. No unique index
//! covers `decomposes_to` (what a pull request's ingest links it to its commits
//! by) or most other relationships, so the wait is the link's own advisory lock.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::EdgeRepository;
use sqlx::{PgConnection, PgPool};
use std::future::Future;
use std::time::Duration;
use uuid::Uuid;

async fn claims(pool: &PgPool) -> (Uuid, Uuid) {
    let (agent, _) = fixture::seed_agent_with_group(pool, "one-link").await;
    let mut ids = Vec::new();
    for _ in 0..2 {
        let content = format!("one link {}", Uuid::new_v4());
        ids.push(fixture::seed_public_claim(pool, agent, &content).await);
    }
    (ids[0].min(ids[1]), ids[0].max(ids[1]))
}

/// The create-or-get of `POST /api/v1/edges` with `if_not_exists`.
async fn get_or_create(
    conn: &mut PgConnection,
    (source, relationship, target): (Uuid, &str, Uuid),
) -> (Uuid, bool) {
    let (row, created) = EdgeRepository::create_if_not_exists_signed_conn(
        conn,
        None,
        source,
        "claim",
        target,
        "claim",
        relationship,
        None,
        None,
        None,
    )
    .await
    .expect("create or get");
    (row.id, created)
}

/// Poll `second` until its session waits for another one.
async fn blocks<T>(pool: &PgPool, case: &str, second: std::pin::Pin<&mut impl Future<Output = T>>) {
    let blocked = async {
        loop {
            let waiting: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
                  WHERE datname = current_database() AND wait_event_type = 'Lock')",
            )
            .fetch_one(pool)
            .await
            .expect("read the waits");
            if waiting {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::select! {
        _ = second => panic!("{case}: the second did not wait for the first"),
        () = blocked => {}
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn two_writers_of_one_link_store_one_edge(pool: PgPool) {
    for (relationship, again, reversed) in [
        ("decomposes_to", "decomposes_to", false),
        // One relationship in two spellings, and one fact from either end
        // (there the pair's unique index makes the second wait).
        ("SUPPORTS", "supports", false),
        ("alternative_of", "alternative_of", true),
    ] {
        for first_commits in [true, false] {
            let case = format!("{relationship}, first commits: {first_commits}");
            let (a, b) = claims(&pool).await;
            let mut one = pool.begin().await.expect("begin");
            let (first, created) = get_or_create(&mut one, (a, relationship, b)).await;
            assert!(created, "{case}");

            let second = async {
                let mut two = pool.begin().await.expect("begin");
                let link = if reversed {
                    (b, again, a)
                } else {
                    (a, again, b)
                };
                let found = get_or_create(&mut two, link).await;
                two.commit().await.expect("commit the second");
                found
            };
            tokio::pin!(second);
            blocks(&pool, &case, second.as_mut()).await;
            let (stored, created) = if first_commits {
                one.commit().await.expect("commit the first");
                second.await
            } else {
                one.rollback().await.expect("roll the first back");
                second.await
            };
            assert_eq!(created, !first_commits, "{case}");
            assert_eq!(stored == first, first_commits, "{case}");
            let live: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM edges \
                  WHERE source_id = ANY($1) AND target_id = ANY($1) AND valid_to IS NULL",
            )
            .bind([a, b])
            .fetch_one(&pool)
            .await
            .expect("count");
            assert_eq!(live, 1, "{case}");
        }
    }
}

/// Only the same link waits: not one that is already stored, nor another
/// relationship, another direction or another claim.
#[sqlx::test(migrations = "../../migrations")]
async fn other_links_do_not_wait(pool: PgPool) {
    let (a, b) = claims(&pool).await;
    let (c, _) = claims(&pool).await;
    let mut stored = pool.begin().await.expect("begin");
    let (known, _) = get_or_create(&mut stored, (a, "refines", b)).await;
    stored.commit().await.expect("commit");

    let mut one = pool.begin().await.expect("begin");
    get_or_create(&mut one, (a, "decomposes_to", b)).await;
    assert_eq!(
        get_or_create(&mut one, (a, "refines", b)).await,
        (known, false)
    );
    let mut two = pool.begin().await.expect("begin");
    sqlx::query("SET LOCAL lock_timeout = '2s'")
        .execute(&mut *two)
        .await
        .expect("lock timeout");
    assert_eq!(
        get_or_create(&mut two, (a, "refines", b)).await,
        (known, false)
    );
    for link in [
        (b, "decomposes_to", a),
        (a, "elaborates", b),
        (a, "decomposes_to", c),
    ] {
        assert!(get_or_create(&mut two, link).await.1, "{link:?}");
    }
}

/// A writer of several links locks them in one order, whatever order it names
/// them in: while it waits for one it holds none that comes later.
#[sqlx::test(migrations = "../../migrations")]
async fn a_batch_locks_its_links_in_one_order(pool: PgPool) {
    let (a, b) = claims(&pool).await;
    let source = Uuid::new_v4();
    let (low, high) = ((source, a, "refines"), (source, b, "refines"));
    for links in [[low, high], [high, low]] {
        let mut one = pool.begin().await.expect("begin");
        EdgeRepository::lock_link_facts(&mut one, &[low])
            .await
            .expect("lock the first link");
        let second = async {
            let mut two = pool.begin().await.expect("begin");
            EdgeRepository::lock_link_facts(&mut two, &links)
                .await
                .expect("lock both links");
            two.rollback().await.expect("roll back");
        };
        tokio::pin!(second);
        blocks(&pool, "the batch", second.as_mut()).await;
        sqlx::query("SET LOCAL lock_timeout = '2s'")
            .execute(&mut *one)
            .await
            .expect("lock timeout");
        EdgeRepository::lock_link_facts(&mut one, &[high])
            .await
            .expect("the later link is free");
        one.commit().await.expect("commit");
        second.await;
    }
}
