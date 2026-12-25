//! The in-query viewer predicate of every read of a named embedding space
//! (backlog e54da21d), with row security OUT of the picture.
//!
//! Each statement runs on the superuser pool, where row security admits every
//! row, so the predicate alone decides what comes back: a statement that lost
//! its `{VISIBILITY}` marker hands the stranger the private rows here, while
//! the application-role tests (`epigraph-mcp/tests/embedding_space_param.rs`)
//! would still pass on row security. The member's answer beside it shows the
//! private rows are there to be found.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::visibility::Viewer;
use epigraph_db::{
    ClaimRepository, EmbeddingSeedScope, EmbeddingSpaceRepository, StoredSpace, WorkflowRepository,
};
use sqlx::PgPool;
use uuid::Uuid;

const QUERY: &str = "[1,0,0,0,0,0,0,0]";
const TAG: &str = "rock";
const DOI: &str = "10.5555/rocks";

/// A unit vector whose cosine to the query is `cos`.
fn vector(cos: f64) -> String {
    format!("[{cos},{},0,0,0,0,0,0]", (1.0 - cos * cos).sqrt())
}

struct Corpus {
    member: Viewer,
    stranger: Viewer,
    agent: Uuid,
    group: Uuid,
    space: StoredSpace,
    space_id: Uuid,
}

async fn corpus(pool: &PgPool) -> Corpus {
    let unfiltered: bool = sqlx::query_scalar("SELECT NOT row_security_active('claims')")
        .fetch_one(pool)
        .await
        .expect("row security state");
    assert!(unfiltered, "these tests need row security out of the way");

    let (agent, group) = fixture::seed_agent_with_group(pool, "space-member").await;
    let (stranger, _) = fixture::seed_agent_with_group(pool, "space-stranger").await;
    let space_id: Uuid = sqlx::query_scalar(
        "INSERT INTO embedding_spaces (id, name, provider, model, dimension, weights_hash) \
         VALUES (gen_random_uuid(), 'local-8', 'local', 'test-model', 8, 'sha256:00') \
         RETURNING id",
    )
    .fetch_one(pool)
    .await
    .expect("register space");
    let space = EmbeddingSpaceRepository::list(pool)
        .await
        .expect("list")
        .iter()
        .find(|r| r.id == space_id)
        .and_then(StoredSpace::from_row)
        .expect("stored space");
    Corpus {
        member: Viewer::resolve(pool, agent).await.expect("member"),
        stranger: Viewer::resolve(pool, stranger).await.expect("stranger"),
        agent,
        group,
        space,
        space_id,
    }
}

impl Corpus {
    /// A claim with id `id`, owned by the member's group and private to it
    /// unless `public`, with a vector in the space when `cos` is given.
    async fn claim(&self, pool: &PgPool, id: u128, text: &str, public: bool, cos: Option<f64>) {
        let id = Uuid::from_u128(id);
        sqlx::query(
            "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                                 labels, visibility, owner_group_id) \
             VALUES ($1, $2, sha256($2::bytea), 0.8, $3, true, ARRAY[$4], $5, $6)",
        )
        .bind(id)
        .bind(text)
        .bind(self.agent)
        .bind(TAG)
        .bind(if public { "public" } else { "group" })
        .bind(self.group)
        .execute(pool)
        .await
        .expect("seed claim");
        if let Some(cos) = cos {
            self.store(pool, id, cos).await;
        }
    }

    async fn store(&self, pool: &PgPool, claim: Uuid, cos: f64) {
        sqlx::query(
            "INSERT INTO claim_embeddings (claim_id, space_id, vector) \
             VALUES ($1, $2, $3::vector)",
        )
        .bind(claim)
        .bind(self.space_id)
        .bind(vector(cos))
        .execute(pool)
        .await
        .expect("store vector");
    }
}

/// `low` and `high` bracket every other id, so a pair with a private side has
/// it first once and second once.
const LOW: u128 = 1;
const PUBLIC_A: u128 = 10;
const PUBLIC_B: u128 = 11;
const HIGH: u128 = 20;
/// Private, no vector: only the lexical leg can reach it.
const LEXICAL: u128 = 30;

fn sorted(ids: impl IntoIterator<Item = Uuid>) -> Vec<u128> {
    let mut ids: Vec<u128> = ids.into_iter().map(|id| id.as_u128()).collect();
    ids.sort_unstable();
    ids
}

#[sqlx::test(migrations = "../../migrations")]
async fn every_claim_read_of_a_space_hides_another_groups_claims_by_itself(pool: PgPool) {
    let c = corpus(&pool).await;
    c.claim(&pool, LOW, "obsidian flake", false, Some(0.99))
        .await;
    c.claim(&pool, PUBLIC_A, "granite outcrop", true, Some(0.98))
        .await;
    c.claim(&pool, PUBLIC_B, "basalt column", true, Some(0.97))
        .await;
    c.claim(&pool, HIGH, "marble slab", false, Some(0.96)).await;
    c.claim(&pool, LEXICAL, "zeolite crystal", false, None)
        .await;
    let theme: Uuid = sqlx::query_scalar(
        "INSERT INTO claim_themes (label, description, claim_count) \
         VALUES ('rocks', 'seeded', 5) RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .expect("theme");
    sqlx::query("UPDATE claims SET theme_id = $1")
        .bind(theme)
        .execute(&pool)
        .await
        .expect("assign theme");
    let all: Vec<Uuid> = [LOW, PUBLIC_A, PUBLIC_B, HIGH, LEXICAL]
        .map(Uuid::from_u128)
        .to_vec();
    sqlx::query(
        "WITH paper AS (INSERT INTO papers (doi, title) VALUES ($1, 'Rocks') RETURNING id) \
         INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         SELECT paper.id, 'paper', claim, 'claim', 'asserts' FROM paper, unnest($2::uuid[]) claim",
    )
    .bind(DOI)
    .bind(&all)
    .execute(&pool)
    .await
    .expect("the paper that asserts them");
    let mut conn = pool.acquire().await.expect("connection");

    for (who, viewer, vectors, lexical, pairs) in [
        (
            "member",
            &c.member,
            vec![LOW, PUBLIC_A, PUBLIC_B, HIGH],
            vec![LEXICAL],
            6,
        ),
        ("stranger", &c.stranger, vec![PUBLIC_A, PUBLIC_B], vec![], 1),
    ] {
        // With a document filter and without: two statements.
        for doi in [None, Some(DOI)] {
            let since = ClaimRepository::search_by_embedding_page_conn(
                &mut conn,
                viewer,
                Some(&c.space),
                QUERY,
                // Selects nothing when a space is given.
                1536,
                10,
                doi,
                None,
                EmbeddingSeedScope::AllClaims,
            )
            .await
            .expect("since");
            assert_eq!(
                sorted(since.hits.iter().map(|h| h.claim_id)),
                vectors,
                "{who}: since, {doi:?}"
            );
        }

        let scoped = ClaimRepository::search_by_embedding_scoped_in_space(
            &mut conn,
            viewer,
            Some(&c.space),
            QUERY,
            10,
            Some(&[TAG.to_string()]),
            None,
        )
        .await
        .expect("scoped");
        assert_eq!(
            sorted(scoped.iter().map(|h| h.claim_id)),
            vectors,
            "{who}: scoped"
        );

        // One leg at a time: a word no claim has leaves the dense leg, and the
        // lexical one is told apart by a claim with no vector.
        let mut hybrid = Vec::new();
        for text in ["qqzzv", "zeolite"] {
            hybrid.push(
                ClaimRepository::search_hybrid_page_in_space_conn(
                    &mut conn,
                    viewer,
                    Some(&c.space),
                    QUERY,
                    text,
                    50,
                    60,
                    10,
                    0,
                    None,
                    None,
                    None,
                    None,
                    0.4,
                )
                .await
                .expect("hybrid"),
            );
        }
        assert_eq!(
            sorted(hybrid[0].hits.iter().map(|h| h.claim_id)),
            vectors,
            "{who}: hybrid dense"
        );
        let with_lexical = [vectors.clone(), lexical].concat();
        assert_eq!(
            sorted(hybrid[1].hits.iter().map(|h| h.claim_id)),
            with_lexical,
            "{who}: hybrid lexical"
        );
        // The counts are over the pool, so a leg could leak in them alone.
        assert_eq!(
            hybrid
                .iter()
                .map(|p| p.candidates.matched)
                .collect::<Vec<_>>(),
            vec![vectors.len() as i64, with_lexical.len() as i64],
            "{who}: hybrid matched"
        );

        let distances =
            ClaimRepository::pairwise_cosine_distance_in_space(&pool, viewer, &all, 2.0, &c.space)
                .await
                .expect("pairwise");
        assert_eq!(distances.len(), pairs, "{who}: {distances:?}");

        let counts =
            EmbeddingSpaceRepository::theme_member_counts(&pool, viewer, &c.space, &[theme])
                .await
                .expect("theme counts");
        assert_eq!(
            counts.get(&theme),
            Some(&(vectors.len() as i64)),
            "{who}: theme"
        );

        let present = EmbeddingSpaceRepository::claims_with_vector(&pool, viewer, &c.space, &all)
            .await
            .expect("vectors");
        assert_eq!(sorted(present), vectors, "{who}: vectors");
    }
}

async fn workflow(pool: &PgPool, name: &str, visibility: &str, group: Uuid) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO workflows (id, canonical_name, generation, goal, metadata, visibility, \
                                owner_group_id) \
         VALUES (gen_random_uuid(), $1, 0, $1, '{}'::jsonb, $2, $3) RETURNING id",
    )
    .bind(name)
    .bind(visibility)
    .bind(group)
    .fetch_one(pool)
    .await
    .expect("seed workflow")
}

async fn executes(pool: &PgPool, workflow: Uuid, claim: u128, kind: &str) {
    let claim = Uuid::from_u128(claim);
    sqlx::query(
        "UPDATE claims SET properties = COALESCE(properties, '{}'::jsonb) \
                                        || jsonb_build_object('kind', $2::text) WHERE id = $1",
    )
    .bind(claim)
    .bind(kind)
    .execute(pool)
    .await
    .expect("mark the claim");
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'workflow', $2, 'claim', 'executes')",
    )
    .bind(workflow)
    .bind(claim)
    .execute(pool)
    .await
    .expect("executes edge");
}

async fn by_thesis(pool: &PgPool, viewer: &Viewer, space: &StoredSpace) -> Vec<(Uuid, f64)> {
    let mut conn = pool.acquire().await.expect("connection");
    WorkflowRepository::search_hierarchical_by_thesis_in_space(
        &mut conn, viewer, space, QUERY, 0.0, 10, None,
    )
    .await
    .expect("thesis search")
    .into_iter()
    .map(|r| (r.id, r.similarity))
    .collect()
}

/// The workflow and its thesis each decide alone: a public workflow with a
/// private thesis, and a private workflow with a public one, are both the
/// member's only.
#[sqlx::test(migrations = "../../migrations")]
async fn the_thesis_search_filters_the_workflow_and_the_thesis(pool: PgPool) {
    let c = corpus(&pool).await;
    c.claim(&pool, LOW, "open thesis", true, Some(0.9)).await;
    c.claim(&pool, PUBLIC_A, "closed thesis", false, Some(0.8))
        .await;
    c.claim(&pool, PUBLIC_B, "closed plan", true, Some(0.7))
        .await;
    let mut ids = Vec::new();
    for (name, visibility, thesis) in [
        ("open", "public", LOW),
        ("closed thesis", "public", PUBLIC_A),
        ("closed workflow", "group", PUBLIC_B),
    ] {
        let id = workflow(&pool, name, visibility, c.group).await;
        executes(&pool, id, thesis, "workflow_thesis").await;
        ids.push(id);
    }
    let found = |rows: Vec<(Uuid, f64)>| rows.into_iter().map(|r| r.0).collect::<Vec<_>>();
    assert_eq!(found(by_thesis(&pool, &c.member, &c.space).await), ids);
    assert_eq!(
        found(by_thesis(&pool, &c.stranger, &c.space).await),
        ids[..1]
    );
}

/// Only the CURRENT claim of kind `workflow_thesis` ranks a workflow: its
/// steps, and a retired thesis whose vector was left behind, are both nearer
/// the query here and must not be the similarity reported.
#[sqlx::test(migrations = "../../migrations")]
async fn the_thesis_search_ranks_by_the_current_thesis_alone(pool: PgPool) {
    let c = corpus(&pool).await;
    c.claim(&pool, LOW, "the thesis", true, Some(0.6)).await;
    c.claim(&pool, PUBLIC_A, "a step", true, Some(0.99)).await;
    c.claim(&pool, PUBLIC_B, "an old thesis", true, Some(0.95))
        .await;
    let id = workflow(&pool, "plan", "public", c.group).await;
    executes(&pool, id, LOW, "workflow_thesis").await;
    executes(&pool, id, PUBLIC_A, "workflow_step").await;
    executes(&pool, id, PUBLIC_B, "workflow_thesis").await;
    // The schema refuses a retired claim with a vector, so write past it.
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *tx)
        .await
        .expect("triggers off");
    sqlx::query("UPDATE claims SET is_current = false WHERE id = $1")
        .bind(Uuid::from_u128(PUBLIC_B))
        .execute(&mut *tx)
        .await
        .expect("retire");
    tx.commit().await.expect("commit");

    let rows = by_thesis(&pool, &c.stranger, &c.space).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].0, id);
    assert!((rows[0].1 - 0.6).abs() < 1e-5, "{rows:?}");
}
