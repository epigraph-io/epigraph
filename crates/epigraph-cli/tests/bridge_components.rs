use epigraph_cli::bridge::components::{
    compute_components, ComponentSummary, STRUCTURAL_RELATIONSHIPS,
};
use sqlx::PgPool;
use uuid::Uuid;

async fn seed_agent(pool: &PgPool) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO agents (id, public_key) VALUES ($1, decode($2, 'hex'))")
        .bind(id)
        .bind("aa".repeat(32))
        .execute(pool)
        .await
        .unwrap();
    id
}

async fn seed_claim(pool: &PgPool, agent_id: Uuid, level: i32) -> Uuid {
    let id = Uuid::new_v4();
    let hash_bytes: Vec<u8> = id
        .as_bytes()
        .iter()
        .copied()
        .chain(std::iter::repeat_n(0, 16))
        .take(32)
        .collect();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, agent_id, truth_value, properties) \
         VALUES ($1, $2, $3, $4, 0.5, jsonb_build_object('level', $5::int))",
    )
    .bind(id)
    .bind(format!("c-{id}"))
    .bind(hash_bytes)
    .bind(agent_id)
    .bind(level)
    .execute(pool)
    .await
    .unwrap();
    id
}

async fn seed_edge(
    pool: &PgPool,
    source_id: Uuid,
    source_type: &str,
    target_id: Uuid,
    target_type: &str,
    relationship: &str,
) {
    sqlx::query(
        "INSERT INTO edges (id, source_id, source_type, target_id, target_type, relationship) \
         VALUES (gen_random_uuid(), $1, $2, $3, $4, $5)",
    )
    .bind(source_id)
    .bind(source_type)
    .bind(target_id)
    .bind(target_type)
    .bind(relationship)
    .execute(pool)
    .await
    .unwrap();
}

#[sqlx::test(migrations = "../../migrations")]
async fn two_isolated_components(pool: PgPool) {
    let agent = seed_agent(&pool).await;
    // Section A with paragraphs A1, A2 linked by continues_argument.
    let s_a = seed_claim(&pool, agent, 1).await;
    let p_a1 = seed_claim(&pool, agent, 2).await;
    let p_a2 = seed_claim(&pool, agent, 2).await;
    seed_edge(&pool, s_a, "claim", p_a1, "claim", "decomposes_to").await;
    seed_edge(&pool, s_a, "claim", p_a2, "claim", "decomposes_to").await;
    seed_edge(&pool, p_a1, "claim", p_a2, "claim", "continues_argument").await;

    // Section B with paragraphs B1, B2 — no edge between A and B.
    let s_b = seed_claim(&pool, agent, 1).await;
    let p_b1 = seed_claim(&pool, agent, 2).await;
    let p_b2 = seed_claim(&pool, agent, 2).await;
    seed_edge(&pool, s_b, "claim", p_b1, "claim", "decomposes_to").await;
    seed_edge(&pool, s_b, "claim", p_b2, "claim", "decomposes_to").await;
    seed_edge(&pool, p_b1, "claim", p_b2, "claim", "continues_argument").await;

    let components = compute_components(&pool).await.unwrap();
    let sizes: Vec<usize> = components.iter().map(|c| c.size).collect();
    assert!(
        sizes.contains(&3),
        "section A's 3-claim component must appear; got sizes={sizes:?}"
    );
    assert_eq!(
        sizes.iter().filter(|&&s| s == 3).count(),
        2,
        "exactly two 3-claim components expected (A and B); got sizes={sizes:?}"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn shared_atom_unifies_components(pool: PgPool) {
    let agent = seed_agent(&pool).await;
    // Two paragraphs in different sections, each decomposes_to a distinct atom.
    // Then a CORROBORATES between the two atoms unifies the whole structure.
    let p1 = seed_claim(&pool, agent, 2).await;
    let a1 = seed_claim(&pool, agent, 3).await;
    seed_edge(&pool, p1, "claim", a1, "claim", "decomposes_to").await;

    let p2 = seed_claim(&pool, agent, 2).await;
    let a2 = seed_claim(&pool, agent, 3).await;
    seed_edge(&pool, p2, "claim", a2, "claim", "decomposes_to").await;

    seed_edge(&pool, a1, "claim", a2, "claim", "CORROBORATES").await;

    let components = compute_components(&pool).await.unwrap();
    let large = components
        .iter()
        .find(|c| c.size == 4)
        .expect("expected 1 component of size 4 (p1, a1, p2, a2)");
    assert!(large.claim_ids.contains(&p1));
    assert!(large.claim_ids.contains(&p2));
    assert!(large.claim_ids.contains(&a1));
    assert!(large.claim_ids.contains(&a2));
}

/// U014 PR-1 (backlog 3ce5e00c): `STRUCTURAL_RELATIONSHIPS` named only the
/// cross-source matcher's `CORROBORATES`. MCP `link_epistemic` writes
/// `corroborates`, and the planned normalise-on-write / data fold makes every
/// row lower case, so a lower-case corroboration must unify components exactly
/// as `shared_atom_unifies_components` shows the upper-case one does.
#[sqlx::test(migrations = "../../migrations")]
async fn lowercase_corroborates_unifies_components(pool: PgPool) {
    let agent = seed_agent(&pool).await;
    let p1 = seed_claim(&pool, agent, 2).await;
    let a1 = seed_claim(&pool, agent, 3).await;
    seed_edge(&pool, p1, "claim", a1, "claim", "decomposes_to").await;

    let p2 = seed_claim(&pool, agent, 2).await;
    let a2 = seed_claim(&pool, agent, 3).await;
    seed_edge(&pool, p2, "claim", a2, "claim", "decomposes_to").await;

    seed_edge(&pool, a1, "claim", a2, "claim", "corroborates").await;

    let components = compute_components(&pool).await.unwrap();
    let sizes: Vec<usize> = components.iter().map(|c| c.size).collect();
    let large = components.iter().find(|c| c.size == 4).unwrap_or_else(|| {
        panic!("a lower-case corroborates must join both halves; sizes={sizes:?}")
    });
    for id in [p1, a1, p2, a2] {
        assert!(large.claim_ids.contains(&id));
    }
}

/// A retracted structural edge joins nothing; one whose `valid_to` is still
/// ahead is in force and joins.
#[sqlx::test(migrations = "../../migrations")]
async fn only_edges_in_force_join_components(pool: PgPool) {
    let agent = seed_agent(&pool).await;
    let a = seed_claim(&pool, agent, 3).await;
    let b = seed_claim(&pool, agent, 3).await;
    let c = seed_claim(&pool, agent, 3).await;
    seed_edge(&pool, a, "claim", b, "claim", "CORROBORATES").await;
    seed_edge(&pool, b, "claim", c, "claim", "CORROBORATES").await;
    for (source, offset) in [(a, "-1 hour"), (b, "1 day")] {
        // `valid_from` moves too, so a past end is never before its start.
        let ended = sqlx::query(
            "UPDATE edges SET valid_from = now() - interval '2 hours', \
                              valid_to = now() + $2::interval \
              WHERE source_id = $1",
        )
        .bind(source)
        .bind(offset)
        .execute(&pool)
        .await
        .unwrap();
        assert_eq!(ended.rows_affected(), 1);
    }

    let mut members: Vec<Vec<Uuid>> = compute_components(&pool)
        .await
        .unwrap()
        .into_iter()
        .map(|c| c.claim_ids)
        .collect();
    members.sort_by_key(Vec::len);
    let mut joined = vec![b, c];
    joined.sort_unstable();
    assert_eq!(members, vec![vec![a], joined]);
}

/// A retired claim, and one still waiting for review, join nothing and are no
/// members, though their structural edges are in force.
#[sqlx::test(migrations = "../../migrations")]
async fn only_current_committed_claims_join_components(pool: PgPool) {
    let agent = seed_agent(&pool).await;
    for (is_current, state, joins) in [
        (true, "committed", true),
        (false, "committed", false),
        (true, "candidate", false),
    ] {
        let a = seed_claim(&pool, agent, 3).await;
        let b = seed_claim(&pool, agent, 3).await;
        let middle = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO claims (id, content, content_hash, agent_id, truth_value, is_current, \
                                 candidate_state) \
             VALUES ($1, 'middle ' || $1::text, sha256(convert_to($1::text, 'UTF8')), $2, 0.5, \
                     $3, $4::epigraph_candidate_state)",
        )
        .bind(middle)
        .bind(agent)
        .bind(is_current)
        .bind(state)
        .execute(&pool)
        .await
        .unwrap();
        for end in [a, b] {
            seed_edge(&pool, middle, "claim", end, "claim", "decomposes_to").await;
        }
        let in_force: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM edges WHERE source_id = $1 AND valid_to IS NULL",
        )
        .bind(middle)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            in_force, 2,
            "CALIBRATION: the middle claim's edges are in force"
        );

        let mut members: Vec<Vec<Uuid>> = compute_components(&pool)
            .await
            .unwrap()
            .into_iter()
            .map(|c| c.claim_ids)
            .filter(|ids| ids.iter().any(|id| [a, b, middle].contains(id)))
            .collect();
        members.sort();
        let mut expected = if joins {
            vec![vec![a, b, middle]]
        } else {
            vec![vec![a], vec![b]]
        };
        for ids in &mut expected {
            ids.sort_unstable();
        }
        expected.sort();
        assert_eq!(members, expected, "is_current={is_current}, {state}");
    }
}

/// A link that waits for review, or was rejected, joins nothing, though its
/// ends are committed and its window is open.
#[sqlx::test(migrations = "../../migrations")]
async fn only_committed_edges_join_components(pool: PgPool) {
    let agent = seed_agent(&pool).await;
    for (state, joins) in [
        ("committed", true),
        ("candidate", false),
        ("rejected", false),
    ] {
        let a = seed_claim(&pool, agent, 3).await;
        let b = seed_claim(&pool, agent, 3).await;
        seed_edge(&pool, a, "claim", b, "claim", "corroborates").await;
        // The guard of migration 417 admits no way back from `committed`.
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("SET LOCAL session_replication_role = replica")
            .execute(&mut *tx)
            .await
            .unwrap();
        let set = sqlx::query(
            "UPDATE edges SET candidate_state = $2::epigraph_candidate_state \
              WHERE source_id = $1 AND valid_to IS NULL",
        )
        .bind(a)
        .bind(state)
        .execute(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();
        assert_eq!(set.rows_affected(), 1, "CALIBRATION: the edge is in force");

        let joined = compute_components(&pool)
            .await
            .unwrap()
            .iter()
            .any(|c| c.claim_ids.contains(&a) && c.claim_ids.contains(&b));
        assert_eq!(joined, joins, "{state}");
    }
}

#[test]
fn structural_relationships_includes_all_five() {
    let names: Vec<&str> = STRUCTURAL_RELATIONSHIPS.to_vec();
    for r in [
        "decomposes_to",
        "CORROBORATES",
        "same_as",
        "same_source",
        "continues_argument",
    ] {
        assert!(names.contains(&r), "missing {r}");
    }
}

#[allow(dead_code)]
fn _types_exist(_s: ComponentSummary) {}
