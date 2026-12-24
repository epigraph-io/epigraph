//! `IngestAuthorRepository` on a group's author nodes.
//!
//! `asserted_in_group_conn`: which of a plan's claims a
//! group itself credits to an author node (backlog 34864fb5). A workflow
//! ingest keeps a public node as the author of exactly these. Each test holds
//! one condition of the read; the claims it must not return differ from the
//! one it must in that condition alone.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::visibility::Viewer;
use epigraph_db::IngestAuthorRepository;
use sqlx::PgPool;
use uuid::Uuid;

struct Seeded {
    /// The public author node.
    author: Uuid,
    /// A writer of `group` and `other_group`.
    member: Uuid,
    group: Uuid,
    other_group: Uuid,
    /// A claim of `group` that `author` asserts.
    credited: Uuid,
}

async fn relate(pool: &PgPool, author: Uuid, claim: Uuid, relationship: &str) {
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'agent', $2, 'claim', $3)",
    )
    .bind(author)
    .bind(claim)
    .bind(relationship)
    .execute(pool)
    .await
    .expect("edge");
}

async fn seed(pool: &PgPool) -> Seeded {
    let (member, group) = fixture::seed_human_operator(pool, "credits-member").await;
    let other_group = fixture::verb_team_group(pool, "credits-team", member).await;
    let (author, _) = fixture::seed_agent_with_group(pool, "credits-author").await;
    let credited = fixture::seed_group_claim(pool, member, group, "a credited claim").await;
    relate(pool, author, credited, "asserts").await;
    Seeded {
        author,
        member,
        group,
        other_group,
        credited,
    }
}

impl Seeded {
    async fn asked(&self, pool: &PgPool, claims: &[Uuid]) -> Vec<Uuid> {
        let viewer = Viewer::resolve(pool, self.member).await.expect("viewer");
        let mut conn = pool.acquire().await.expect("acquire");
        IngestAuthorRepository::asserted_in_group_conn(
            &mut conn,
            &viewer,
            self.author,
            claims,
            self.group,
        )
        .await
        .expect("read")
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn only_the_groups_own_edge_counts(pool: PgPool) {
    let s = seed(&pool).await;
    let theirs =
        fixture::seed_group_claim(&pool, s.member, s.other_group, "another group's claim").await;
    relate(&pool, s.author, theirs, "asserts").await;
    let open = fixture::seed_public_claim(&pool, s.member, "a public claim").await;
    relate(&pool, s.author, open, "asserts").await;
    assert_eq!(
        s.asked(&pool, &[s.credited, theirs, open]).await,
        [s.credited]
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn only_the_claims_asked_about_are_returned(pool: PgPool) {
    let s = seed(&pool).await;
    let elsewhere =
        fixture::seed_group_claim(&pool, s.member, s.group, "a claim of another plan").await;
    relate(&pool, s.author, elsewhere, "asserts").await;
    assert_eq!(s.asked(&pool, &[s.credited]).await, [s.credited]);
    let uncredited = fixture::seed_group_claim(&pool, s.member, s.group, "a new claim").await;
    assert!(s.asked(&pool, &[uncredited]).await.is_empty());
}

#[sqlx::test(migrations = "../../migrations")]
async fn only_an_asserts_edge_counts(pool: PgPool) {
    let s = seed(&pool).await;
    let related = fixture::seed_group_claim(&pool, s.member, s.group, "a related claim").await;
    relate(&pool, s.author, related, "reviewed").await;
    assert_eq!(s.asked(&pool, &[s.credited, related]).await, [s.credited]);
}

/// Deliberate: a step that evolved closes its edges, and its author is still
/// its author.
#[sqlx::test(migrations = "../../migrations")]
async fn a_retracted_edge_counts(pool: PgPool) {
    let s = seed(&pool).await;
    sqlx::query("UPDATE edges SET valid_to = now() WHERE source_id = $1 AND target_id = $2")
        .bind(s.author)
        .bind(s.credited)
        .execute(&pool)
        .await
        .expect("retract");
    assert_eq!(s.asked(&pool, &[s.credited]).await, [s.credited]);
}

/// A group node stored under a key that several names derive is the node of
/// the name it stores only; another of those names gets a node of its own.
#[sqlx::test(migrations = "../../migrations")]
async fn a_node_under_a_shared_name_key_is_its_stored_names_only(pool: PgPool) {
    let s = seed(&pool).await;
    // The third name is plain ASCII, so the shared key is its own.
    let [stored, other, plain] = ["Eva M\u{fc}ller", "Eva M\u{f6}ller", "Eva Mller"];
    let shared = epigraph_crypto::did_key::did_key_for_author(None, stored).1;
    let mut conn = pool.acquire().await.expect("acquire");
    let node =
        epigraph_db::AgentRepository::create_group_author_conn(&mut conn, s.group, &shared, stored)
            .await
            .expect("a node under the shared key");

    let mut nodes = vec![node];
    for name in [other, plain] {
        assert_eq!(
            IngestAuthorRepository::group_name_node_conn(&mut conn, s.group, name)
                .await
                .expect("read"),
            None,
            "{name}"
        );
        nodes.push(
            IngestAuthorRepository::create_group_name_node_conn(&mut conn, s.group, name)
                .await
                .expect("create"),
        );
    }
    for (name, node) in [stored, other, plain].into_iter().zip(&nodes) {
        assert_eq!(
            IngestAuthorRepository::group_name_node_conn(&mut conn, s.group, name)
                .await
                .expect("read"),
            Some(*node),
            "{name}"
        );
    }
    nodes.sort_unstable();
    nodes.dedup();
    assert_eq!(nodes.len(), 3, "three names, three nodes");
}
