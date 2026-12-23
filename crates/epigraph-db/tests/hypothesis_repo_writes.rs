//! `HypothesisRepository`'s two conditional UPDATEs change a row only for a
//! viewer that WRITES the claim's group.
//!
//! Everything runs on the harness superuser, which bypasses row security, so
//! the statement's own `{WRITABLE:claims}` predicate is the only thing that can
//! refuse. The group READER is the arm that tells the write set from the read
//! set: it reads the claim and must not change it.

mod viewer_fixture;

use epigraph_db::visibility::Viewer;
use epigraph_db::{DbError, HypothesisRepository};
use sqlx::PgPool;
use uuid::Uuid;
use viewer_fixture::{seed_agent_with_group, seed_group_claim};

struct World {
    claim: Uuid,
    writer: Viewer,
    reader: Viewer,
    stranger: Viewer,
}

async fn world(pool: &PgPool) -> World {
    let (owner, group) = seed_agent_with_group(pool, "hyp-writer").await;
    let (member, _) = seed_agent_with_group(pool, "hyp-reader").await;
    let (outsider, _) = seed_agent_with_group(pool, "hyp-stranger").await;
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'reader')",
    )
    .bind(group)
    .bind(member)
    .execute(pool)
    .await
    .expect("reader membership");
    let claim = seed_group_claim(pool, owner, group, "a group's hypothesis").await;
    let reader = Viewer::resolve(pool, member).await.expect("reader");
    assert!(
        reader.group_bind().is_some_and(|g| g.contains(&group))
            && !reader.writable_groups().contains(&group),
        "CALIBRATION: the reader reads the group and does not write it"
    );
    World {
        claim,
        writer: Viewer::resolve(pool, owner).await.expect("writer"),
        reader,
        stranger: Viewer::resolve(pool, outsider).await.expect("stranger"),
    }
}

async fn property(pool: &PgPool, claim: Uuid, key: &str) -> Option<String> {
    sqlx::query_scalar("SELECT properties->>$2 FROM claims WHERE id = $1")
        .bind(claim)
        .bind(key)
        .fetch_one(pool)
        .await
        .expect("properties")
}

#[sqlx::test(migrations = "../../migrations")]
async fn only_a_writer_caches_the_voi_score(pool: PgPool) {
    let w = world(&pool).await;
    let mut conn = pool.acquire().await.expect("conn");
    for (who, viewer, claim) in [
        ("reader", &w.reader, w.claim),
        ("stranger", &w.stranger, w.claim),
        ("missing row", &w.writer, Uuid::new_v4()),
    ] {
        let refused =
            HypothesisRepository::set_voi_score_conn(&mut conn, viewer, claim, 0.25).await;
        assert!(
            matches!(&refused, Err(DbError::WriteRefused { id, .. }) if *id == claim),
            "{who}: a write that changes no row is refused: {refused:?}"
        );
    }
    assert_eq!(property(&pool, w.claim, "voi_score").await, None);

    HypothesisRepository::set_voi_score_conn(&mut conn, &w.writer, w.claim, 0.25)
        .await
        .expect("the writer caches the score");
    assert_eq!(
        property(&pool, w.claim, "voi_score").await.as_deref(),
        Some("0.25")
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn only_a_writer_marks_a_hypothesis_promoted_and_only_once(pool: PgPool) {
    let w = world(&pool).await;
    let mut conn = pool.acquire().await.expect("conn");
    for (who, viewer, claim) in [
        ("reader", &w.reader, w.claim),
        ("stranger", &w.stranger, w.claim),
        ("missing row", &w.writer, Uuid::new_v4()),
    ] {
        let changed = HypothesisRepository::mark_promoted_conn(&mut conn, viewer, claim)
            .await
            .expect("no error");
        assert_eq!(changed, 0, "{who}");
    }
    assert_eq!(property(&pool, w.claim, "hypothesis_status").await, None);

    for expected in [1, 0] {
        let changed = HypothesisRepository::mark_promoted_conn(&mut conn, &w.writer, w.claim)
            .await
            .expect("the writer promotes");
        assert_eq!(changed, expected, "the second promotion changes nothing");
    }
    assert_eq!(
        property(&pool, w.claim, "hypothesis_status")
            .await
            .as_deref(),
        Some("promoted")
    );
}
