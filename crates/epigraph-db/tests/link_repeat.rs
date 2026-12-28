//! `epigraph_db::repos::link_repeat`: which stored links state one fact, and
//! whether that fact's belief entry is already held by another of them.
//!
//! The rule is written once, in SQL, and the link writers decide it for
//! themselves when they look for an existing link; the first test holds the
//! two against each other.

#[path = "viewer_fixture.rs"]
mod fixture;

use std::time::Duration;

use epigraph_core::edge::relationships::is_symmetric_claim_relationship;
use epigraph_db::repos::link_repeat::states_same_link_sql;
use epigraph_db::EdgeRepository;
use sqlx::PgPool;
use uuid::Uuid;

async fn link(
    conn: &mut sqlx::PgConnection,
    source: Uuid,
    target: Uuid,
    relationship: &str,
) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', $3) RETURNING id",
    )
    .bind(source)
    .bind(target)
    .bind(relationship)
    .fetch_one(conn)
    .await
    .expect("seed edge")
}

/// A belief entry in `link`'s slot, on `target`.
async fn entry(conn: &mut sqlx::PgConnection, link: Uuid, target: Uuid, withdrawn: bool) {
    sqlx::query(
        "INSERT INTO mass_functions (claim_id, frame_id, masses, slot_kind, slot_id, retracted_at, \
                                     retracted_by, retract_reason) \
         SELECT $1, f.id, '{\"0\": 0.5, \"0,1\": 0.5}'::jsonb, 'edge', $2, \
                CASE WHEN $3 THEN now() END, \
                CASE WHEN $3 THEN (SELECT agent_id FROM claims WHERE id = $1) END, \
                CASE WHEN $3 THEN 'test' END \
           FROM frames f ORDER BY f.name LIMIT 1",
    )
    .bind(target)
    .bind(link)
    .bind(withdrawn)
    .execute(conn)
    .await
    .expect("seed a belief entry");
}

/// Whether the rule takes the stored `link` for the link
/// `source -relationship-> target`.
async fn same(
    conn: &mut sqlx::PgConnection,
    link: Uuid,
    source: Uuid,
    target: Uuid,
    relationship: &str,
) -> bool {
    sqlx::query_scalar(&format!(
        "SELECT {} FROM edges a \
           CROSS JOIN (SELECT $2::uuid AS source_id, 'claim'::text AS source_type, \
                              $3::uuid AS target_id, 'claim'::text AS target_type, \
                              $4::text AS relationship) b \
          WHERE a.id = $1",
        states_same_link_sql("a", "b")
    ))
    .bind(link)
    .bind(source)
    .bind(target)
    .bind(relationship)
    .fetch_one(conn)
    .await
    .expect("evaluate the rule")
}

/// For every pair of stored and asked link, the rule calls them one link
/// exactly when the writer finds the stored one instead of storing another.
#[sqlx::test(migrations = "../../migrations")]
async fn the_rule_is_the_writers_own(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "repeats").await;
    let a = fixture::seed_public_claim(&pool, agent, "one end").await;
    let b = fixture::seed_public_claim(&pool, agent, "other end").await;
    let names = [
        "supports",
        "SUPPORTS",
        "refutes",
        "REFUTES",
        "contradicts",
        "CONTRADICTS",
        "corroborates",
        "CORROBORATES",
        "refines",
        "derived_from",
        "alternative_of",
    ];
    let mut repeats = 0;
    for stored in names {
        for asked in names {
            for (source, target) in [(a, b), (b, a)] {
                let mut tx = pool.begin().await.expect("begin");
                let first = link(&mut tx, a, b, stored).await;
                let one = same(&mut tx, first, source, target, asked).await;
                let created = if is_symmetric_claim_relationship(asked) || asked == "alternative_of"
                {
                    EdgeRepository::create_symmetric_if_absent_returning_conn(
                        &mut tx,
                        source,
                        target,
                        asked,
                        serde_json::json!({}),
                    )
                    .await
                    .expect("the symmetric writer")
                    .1
                } else {
                    EdgeRepository::create_if_not_exists_conn(
                        &mut tx, source, "claim", target, "claim", asked, None, None, None,
                    )
                    .await
                    .expect("the directional writer")
                    .1
                };
                tx.rollback().await.expect("rollback");
                assert_eq!(
                    one,
                    !created,
                    "stored {stored}, asked {asked}, same way round: {}",
                    source == a
                );
                repeats += usize::from(one);
            }
        }
    }
    // Four folded pairs of spellings and three names alone, and the same again
    // the other way round for the symmetric ones.
    assert_eq!(repeats, 4 * 4 + 3 + 2 * 4 + 1);
}

/// Which copies count: in force, committed, no narrower than the link asked
/// about, and holding an entry, a withdrawn one included.
#[sqlx::test(migrations = "../../migrations")]
async fn only_a_live_copy_that_holds_an_entry_counts(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "copies").await;
    let (_scoped, viewer) = fixture::bypass(&pool).await;
    let mut conn = pool.acquire().await.expect("acquire");
    for (case, change, counts) in [
        ("held", "", true),
        (
            "retired",
            "UPDATE edges SET valid_to = now() - interval '1 hour' WHERE id = $1",
            false,
        ),
        (
            "candidate",
            "UPDATE edges SET candidate_state = 'candidate' WHERE id = $1",
            false,
        ),
        ("no entry", "", false),
        ("withdrawn", "", true),
        ("narrower", "", false),
    ] {
        let a = fixture::seed_public_claim(&pool, agent, &format!("{case} a")).await;
        let b = fixture::seed_public_claim(&pool, agent, &format!("{case} b")).await;
        let copy = link(&mut conn, a, b, "supports").await;
        let asked = link(&mut conn, a, b, "supports").await;
        if case != "no entry" {
            entry(&mut conn, copy, b, case == "withdrawn").await;
        }
        if case == "narrower" {
            sqlx::query("UPDATE edges SET visibility = 'group', owner_group_id = $2 WHERE id = $1")
                .bind(copy)
                .bind(group)
                .execute(&mut *conn)
                .await
                .expect("narrow the copy");
        }
        let mut tx = pool.begin().await.expect("begin");
        if !change.is_empty() {
            // Past the guard that refuses a committed row the way back.
            sqlx::query("SET LOCAL session_replication_role = replica")
                .execute(&mut *tx)
                .await
                .expect("replica role");
            sqlx::query(change)
                .bind(copy)
                .execute(&mut *tx)
                .await
                .expect("change the copy");
        }
        let found = EdgeRepository::counted_repeat_locked_conn(&mut tx, &viewer, asked)
            .await
            .expect("look");
        tx.rollback().await.expect("rollback");
        assert_eq!(found, counts.then_some(copy), "{case}");
    }
}

/// The look waits for a writer that is storing the fact's entry on another
/// copy, and then sees it. The copies of the symmetric link have different
/// targets, so there only the link locks can hold it back.
#[sqlx::test(migrations = "../../migrations")]
async fn the_look_waits_for_an_open_writer(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "open writer").await;
    let (_scoped, viewer) = fixture::bypass(&pool).await;
    for (relationship, reversed) in [("supports", false), ("contradicts", true)] {
        let a = fixture::seed_public_claim(&pool, agent, &format!("{relationship} a")).await;
        let b = fixture::seed_public_claim(&pool, agent, &format!("{relationship} b")).await;
        let mut conn = pool.acquire().await.expect("acquire");
        let copy = link(&mut conn, a, b, relationship).await;
        let asked = if reversed {
            link(&mut conn, b, a, relationship).await
        } else {
            link(&mut conn, a, b, relationship).await
        };
        drop(conn);

        let mut writer = pool.begin().await.expect("begin the writer");
        EdgeRepository::lock_symmetric_link_ends_conn(&mut writer, &[copy])
            .await
            .expect("the writer's link locks");
        assert_eq!(
            EdgeRepository::counted_repeat_locked_conn(&mut writer, &viewer, copy)
                .await
                .expect("the writer looks"),
            None,
            "nothing is stored yet"
        );
        entry(&mut writer, copy, b, false).await;

        let mut other = pool.begin().await.expect("begin the other");
        let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *other)
            .await
            .expect("pid");
        let release = async {
            let mut waited = false;
            for _ in 0..100 {
                waited = sqlx::query_scalar("SELECT cardinality(pg_blocking_pids($1)) > 0")
                    .bind(pid)
                    .fetch_one(&pool)
                    .await
                    .expect("read the blockers");
                if waited {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            writer.commit().await.expect("commit the writer");
            waited
        };
        let (found, waited) = tokio::join!(
            EdgeRepository::counted_repeat_locked_conn(&mut other, &viewer, asked),
            release
        );
        assert!(waited, "{relationship}: the look must wait");
        assert_eq!(found.expect("look"), Some(copy), "{relationship}");
        other.rollback().await.expect("rollback");
    }
}
