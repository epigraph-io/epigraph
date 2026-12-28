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
        // One relationship in two spellings, and one fact from either end.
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

/// The creates of a symmetric claim link.
#[derive(Clone, Copy, Debug)]
enum Symmetric {
    /// `link_epistemic`'s.
    Oriented,
    /// `POST /api/v1/edges`'s.
    Row,
    /// The matcher's, and that of a match someone accepts.
    Matcher,
    /// A batch's locks, taken before its first link; then as `Oriented`.
    Batch,
}

async fn symmetric(
    conn: &mut PgConnection,
    by: Symmetric,
    (a, relationship, b): (Uuid, &str, Uuid),
) -> bool {
    let properties = serde_json::json!({});
    match by {
        Symmetric::Row => EdgeRepository::create_symmetric_if_absent_row_conn(
            conn,
            a,
            b,
            relationship,
            Some(properties),
            None,
            None,
        )
        .await
        .map(|(_, created)| created),
        Symmetric::Matcher => {
            EdgeRepository::create_symmetric_if_absent_conn(conn, a, b, relationship, properties)
                .await
        }
        Symmetric::Oriented | Symmetric::Batch => {
            if matches!(by, Symmetric::Batch) {
                EdgeRepository::lock_link_facts(conn, &[(a, b, relationship)])
                    .await
                    .expect("lock the batch's links");
            }
            EdgeRepository::create_symmetric_if_absent_oriented_conn(
                conn,
                a,
                b,
                relationship,
                properties,
            )
            .await
            .map(|link| link.was_created)
        }
    }
    .expect("create or get")
}

/// `contradicts` and `corroborates` state one fact about a pair of claims, from
/// either end: whichever two writers meet, in whichever direction, the second
/// waits and finds the first's link. The unique index on such links covers the
/// matcher's own only.
#[sqlx::test(migrations = "../../migrations")]
async fn two_writers_of_one_symmetric_link_store_one_edge(pool: PgPool) {
    use Symmetric::{Batch, Matcher, Oriented, Row};
    for (first, second) in [
        (Oriented, Oriented),
        (Row, Row),
        (Oriented, Batch),
        (Batch, Row),
        (Oriented, Matcher),
        (Matcher, Row),
    ] {
        for (relationship, again, reversed) in [
            ("contradicts", "CONTRADICTS", false),
            ("contradicts", "contradicts", true),
            ("corroborates", "corroborates", false),
            ("corroborates", "corroborates", true),
        ] {
            let case = format!("{first:?} {second:?} {relationship} reversed: {reversed}");
            let (a, b) = claims(&pool).await;
            let mut one = pool.begin().await.expect("begin");
            assert!(
                symmetric(&mut one, first, (a, relationship, b)).await,
                "{case}"
            );
            let other = async {
                let mut two = pool.begin().await.expect("begin");
                let (s, t) = if reversed { (b, a) } else { (a, b) };
                let created = symmetric(&mut two, second, (s, again, t)).await;
                two.commit().await.expect("commit the second");
                created
            };
            tokio::pin!(other);
            blocks(&pool, &case, other.as_mut()).await;
            one.commit().await.expect("commit the first");
            assert!(!other.await, "{case}");
            let live: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM edges WHERE source_id = ANY($1) AND target_id = ANY($1)",
            )
            .bind([a, b])
            .fetch_one(&pool)
            .await
            .expect("count");
            assert_eq!(live, 1, "{case}");

            // A link that is stored takes no lock of its own.
            let mut holder = pool.begin().await.expect("begin");
            EdgeRepository::lock_link_facts(&mut holder, &[(a, b, relationship)])
                .await
                .expect("hold the link's lock");
            if !matches!(second, Batch) {
                let mut three = pool.begin().await.expect("begin");
                sqlx::query("SET LOCAL lock_timeout = '2s'")
                    .execute(&mut *three)
                    .await
                    .expect("lock timeout");
                assert!(
                    !symmetric(&mut three, second, (b, again, a)).await,
                    "{case}"
                );
            }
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

/// Storing a symmetric link and giving its reverse a belief entry are under one
/// lock: `lock_link_facts` and `lock_symmetric_pairs_conn` name it alike, so the
/// entry's writer waits for the create, and a writer that has it from the create
/// takes no second one.
#[sqlx::test(migrations = "../../migrations")]
async fn a_symmetric_links_create_and_its_reverses_entry_share_a_lock(pool: PgPool) {
    let (a, b) = claims(&pool).await;
    for (stored, again) in [
        ("contradicts", "CONTRADICTS"),
        ("corroborates", "corroborates"),
        ("alternative_of", "alternative_of"),
    ] {
        let mut one = pool.begin().await.expect("begin");
        EdgeRepository::lock_link_facts(&mut one, &[(a, b, stored)])
            .await
            .expect("the create's lock");
        assert_eq!(link_locks(&mut one).await, 1, "{stored}: the create's");
        EdgeRepository::lock_symmetric_pairs_conn(&mut one, &[(b, a, again)])
            .await
            .expect("the entry's lock, held already");
        assert_eq!(link_locks(&mut one).await, 1, "{stored}");
        let entry = async {
            let mut two = pool.begin().await.expect("begin");
            EdgeRepository::lock_symmetric_pairs_conn(&mut two, &[(b, a, again)])
                .await
                .expect("the entry's lock");
            two.rollback().await.expect("roll back");
        };
        tokio::pin!(entry);
        blocks(&pool, stored, entry.as_mut()).await;
        one.rollback().await.expect("roll back");
        entry.await;
    }
}

/// How many links' own locks `conn` holds.
async fn link_locks(conn: &mut PgConnection) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM pg_locks \
          WHERE pid = pg_backend_pid() AND locktype = 'advisory' AND objsubid = 2 \
            AND classid::int8 = (hashtext('epigraph.link_fact')::int8 & 4294967295)",
    )
    .fetch_one(conn)
    .await
    .expect("read the locks")
}

/// A document's walk locks the links it is about to add, and none that its
/// create will find: in either spelling, retracted too, and an `alternative_of`
/// from its other end.
#[sqlx::test(migrations = "../../migrations")]
async fn a_walk_locks_only_the_links_that_no_row_states(pool: PgPool) {
    let (a, b) = claims(&pool).await;
    let mut conn = pool.acquire().await.expect("acquire");
    get_or_create(&mut conn, (a, "supports", b)).await;
    get_or_create(&mut conn, (a, "alternative_of", b)).await;
    let (retracted, _) = get_or_create(&mut conn, (a, "refines", b)).await;
    sqlx::query("UPDATE edges SET valid_to = now() WHERE id = $1")
        .bind(retracted)
        .execute(&mut *conn)
        .await
        .expect("retract");
    for (link, locks) in [
        ((a, b, "supports"), 0),
        ((a, b, "SUPPORTS"), 0),
        ((a, b, "refines"), 0),
        ((a, b, "alternative_of"), 0),
        ((b, a, "alternative_of"), 0),
        ((b, a, "supports"), 1),
        ((a, b, "elaborates"), 1),
    ] {
        let mut tx = pool.begin().await.expect("begin");
        EdgeRepository::lock_missing_link_facts(&mut tx, &[link])
            .await
            .expect("lock");
        assert_eq!(link_locks(&mut tx).await, locks, "{link:?}");
    }
}
