//! `MatchBlockerRepository` retrieves as its viewer (backlog c6a964f8).
//!
//! The matcher blockers' eight statements ran inline on a bare pool, which is
//! right for the corpus-wide sweep and a leak for any other caller. In the repo
//! each tenanted table they read, the seed's row and the neighbour's, is
//! spliced with the caller's viewer. These tests pin both halves on the harness
//! (superuser) connection, where row security does not apply and only the
//! spliced predicate can hide a row.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::repos::match_blocker::MatchBlockerRepository as Repo;
use epigraph_db::visibility::Viewer;
use sqlx::PgPool;
use uuid::Uuid;

/// A 1536-d vector literal whose first two components are `x`, `y`.
fn vector(x: f32, y: f32) -> String {
    format!("[{x},{y}{}]", ",0".repeat(1534))
}

struct Corpus {
    member: Uuid,
    group: Uuid,
    /// Public, embedded at a right angle to the other two, shares nothing else.
    far: Uuid,
    /// Public.
    public: Uuid,
    /// Private to `member`'s group; agrees with `public` on everything a
    /// blocker reads.
    private: Uuid,
}

async fn seed(pool: &PgPool) -> Corpus {
    let (member, group) = fixture::seed_agent_with_group(pool, "blocker").await;
    // UNIQUE (content_hash, agent_id): the twins need two authors.
    let (other, _) = fixture::seed_agent_with_group(pool, "blocker-other").await;
    let far = fixture::seed_public_claim(pool, member, "far").await;
    let public = fixture::seed_public_claim(pool, other, "public half").await;
    let private = fixture::seed_group_claim(pool, member, group, "private half").await;
    fixture::set_claim_embedding(pool, far, &vector(0.0, 1.0)).await;

    let entity: Uuid = sqlx::query_scalar(
        "INSERT INTO entities (id, canonical_name, type_top) \
         VALUES (gen_random_uuid(), 'blocker-entity', 'Concept') RETURNING id",
    )
    .fetch_one(pool)
    .await
    .expect("entity");
    let theme: Uuid = sqlx::query_scalar(
        "INSERT INTO claim_themes (label, centroid) VALUES ('t', $1::vector) RETURNING id",
    )
    .bind(vector(1.0, 0.0))
    .fetch_one(pool)
    .await
    .expect("theme");
    let run = Uuid::new_v4();
    for claim in [public, private] {
        fixture::set_claim_embedding(pool, claim, &vector(1.0, 0.0)).await;
        sqlx::query("UPDATE claims SET theme_id = $2, content_hash = sha256('twin') WHERE id = $1")
            .bind(claim)
            .bind(theme)
            .execute(pool)
            .await
            .expect("theme and hash");
        // triples and claim_clusters inherit the claim's tenancy (migration 070).
        sqlx::query(
            "INSERT INTO triples (id, claim_id, subject_id, predicate, object_literal, \
                                  confidence, extractor) \
             VALUES (gen_random_uuid(), $1, $2, 'p', 'lit', 0.9, 'test')",
        )
        .bind(claim)
        .bind(entity)
        .execute(pool)
        .await
        .expect("triple");
        sqlx::query(
            "INSERT INTO claim_clusters (claim_id, cluster_id, cluster_run_id, \
                                         centroid_distance, second_centroid_dist, \
                                         boundary_ratio, silhouette_score) \
             VALUES ($1, 7, $2, 0.0, 0.0, 0.0, 0.0)",
        )
        .bind(claim)
        .bind(run)
        .execute(pool)
        .await
        .expect("claim_clusters");
    }
    let private_rows: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM triples WHERE claim_id = $1 AND visibility <> 'public') \
              + (SELECT count(*) FROM claim_clusters WHERE claim_id = $1 AND visibility <> 'public')",
    )
    .bind(private)
    .fetch_one(pool)
    .await
    .expect("premise");
    assert_eq!(private_rows, 2, "PREMISE: derived rows are private too");
    Corpus {
        member,
        group,
        far,
        public,
        private,
    }
}

/// What the four seed-to-neighbour joins retrieve from `seed`, by statement.
async fn mates(pool: &PgPool, viewer: &Viewer, seed: Uuid) -> Vec<(&'static str, Vec<Uuid>)> {
    let mut conn = pool.acquire().await.expect("acquire");
    let clusters = Repo::cluster_mates(&mut conn, viewer, seed, 10).await;
    let twins = Repo::content_hash_twins(&mut conn, viewer, seed).await;
    let themes = Repo::theme_mates(&mut conn, viewer, seed, 10).await;
    let triples = Repo::shared_triple_mates(&mut conn, viewer, &[seed], 10)
        .await
        .expect("shared_triple_mates");
    assert!(triples.iter().all(|(s, _)| *s == seed));
    vec![
        ("cluster_mates", clusters.expect("cluster_mates")),
        ("content_hash_twins", twins.expect("content_hash_twins")),
        ("theme_mates", themes.expect("theme_mates")),
        (
            "shared_triple_mates",
            triples.into_iter().map(|(_, n)| n).collect(),
        ),
    ]
}

async fn nearest(pool: &PgPool, viewer: &Viewer, seed: Uuid) -> Vec<Uuid> {
    let mut conn = pool.acquire().await.expect("acquire");
    Repo::nearest_to_claim(&mut conn, viewer, seed, 10)
        .await
        .expect("nearest_to_claim")
}

async fn nearest_to_probe(pool: &PgPool, viewer: &Viewer, seed: Uuid) -> Vec<Uuid> {
    let mut conn = pool.acquire().await.expect("acquire");
    Repo::nearest_to_vector(&mut conn, viewer, seed, &vector(1.0, 0.0), 10)
        .await
        .expect("nearest_to_vector")
}

async fn eligible(pool: &PgPool, viewer: &Viewer, ids: &[Uuid]) -> Vec<Uuid> {
    let mut conn = pool.acquire().await.expect("acquire");
    Repo::eligible_ids(&mut conn, viewer, ids, &[])
        .await
        .expect("eligible_ids")
}

async fn probe_ids(pool: &PgPool, viewer: &Viewer, ids: &[Uuid]) -> Vec<Uuid> {
    let mut conn = pool.acquire().await.expect("acquire");
    let rows = Repo::probe_seeds(&mut conn, viewer, ids)
        .await
        .expect("probe_seeds");
    assert!(rows.iter().all(|(_, _, dims)| *dims == Some(1536)));
    rows.into_iter().map(|(id, _, _)| id).collect()
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_viewer_who_sees_both_claims_retrieves_each_from_the_other(pool: PgPool) {
    let c = seed(&pool).await;
    let (_scoped, bypass) = fixture::bypass(&pool).await;
    let member = Viewer::resolve(&pool, c.member).await.expect("resolve");

    for (who, viewer) in [("bypass", &*bypass), ("member", &member)] {
        for (from, to) in [(c.public, c.private), (c.private, c.public)] {
            for (statement, got) in mates(&pool, viewer, from).await {
                assert_eq!(got, vec![to], "{who}: {statement}");
            }
            assert_eq!(nearest(&pool, viewer, from).await, vec![to, c.far], "{who}");
            assert_eq!(
                nearest_to_probe(&pool, viewer, from).await,
                vec![to, c.far],
                "{who}"
            );
        }
        let both = [c.public, c.private];
        assert_eq!(eligible(&pool, viewer, &both).await.len(), 2, "{who}");
        assert_eq!(probe_ids(&pool, viewer, &both).await.len(), 2, "{who}");
    }
}

/// The neighbour's half: the private claim is never retrieved.
#[sqlx::test(migrations = "../../migrations")]
async fn the_public_viewer_never_retrieves_the_private_claim(pool: PgPool) {
    let c = seed(&pool).await;
    let public = fixture::public_viewer(&pool).await;

    for (statement, got) in mates(&pool, &public, c.public).await {
        assert!(got.is_empty(), "{statement}: {got:?}");
    }
    assert_eq!(nearest(&pool, &public, c.public).await, vec![c.far]);
    assert_eq!(
        nearest_to_probe(&pool, &public, c.public).await,
        vec![c.far]
    );
    let both = [c.public, c.private];
    assert_eq!(eligible(&pool, &public, &both).await, vec![c.public]);
    assert_eq!(probe_ids(&pool, &public, &both).await, vec![c.public]);
}

/// The seed's half: a private seed tells the public viewer nothing about what
/// it is near to or shares.
#[sqlx::test(migrations = "../../migrations")]
async fn a_seed_the_viewer_cannot_see_is_an_id_that_does_not_exist(pool: PgPool) {
    let c = seed(&pool).await;
    let public = fixture::public_viewer(&pool).await;

    for (statement, got) in mates(&pool, &public, c.private).await {
        assert!(got.is_empty(), "{statement}: {got:?}");
    }
    // `private` is nearest to `public` and `private_far` to `far`, so ranking by
    // either seed's own vector gives opposite orders. With no vector to rank by
    // both give the same unranked one.
    let private_far = fixture::seed_group_claim(&pool, c.member, c.group, "private far").await;
    fixture::set_claim_embedding(&pool, private_far, &vector(0.0, 1.0)).await;
    let (_scoped, bypass) = fixture::bypass(&pool).await;
    let ranked = |ids: Vec<Uuid>| -> Vec<Uuid> {
        ids.into_iter()
            .filter(|id| [c.public, c.far].contains(id))
            .collect()
    };
    assert_eq!(
        ranked(nearest(&pool, &bypass, c.private).await),
        vec![c.public, c.far],
        "PREMISE"
    );
    assert_eq!(
        ranked(nearest(&pool, &bypass, private_far).await),
        vec![c.far, c.public],
        "PREMISE"
    );
    assert_eq!(
        nearest(&pool, &public, c.private).await,
        nearest(&pool, &public, private_far).await
    );
}
