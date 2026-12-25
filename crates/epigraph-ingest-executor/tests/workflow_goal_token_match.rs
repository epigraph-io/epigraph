//! Goals that differ in a date, a number or an id are different workflows,
//! however similar their vectors (backlog b8dfc935).
//!
//! Every vector here is fixed: no provider, and the similarity is stated by
//! the test. A stored goal at similarity `s` gets the unit vector
//! `(s, sqrt(1 - s^2), 0, ..)` against the query `(1, 0, 0, ..)`, so pgvector
//! computes exactly the cosine the test names. All rows and the caller share
//! one tenancy; the tenancy rule is tested in
//! `epigraph-mcp/tests/store_workflow_matches_existing.rs`.

use epigraph_core::TenancyDecl;
use epigraph_db::visibility::Viewer;
use epigraph_ingest_executor::{
    matching_workflow_conn, WorkflowGoalMatch, WorkflowGoalQuery, STORE_WORKFLOW_MATCH_THRESHOLD,
};
use sqlx::PgPool;
use uuid::Uuid;

const DIM: usize = 1536;

fn vector_at(similarity: f64) -> Vec<f32> {
    let mut v = vec![0.0_f32; DIM];
    #[allow(clippy::cast_possible_truncation)]
    {
        v[0] = similarity as f32;
        v[1] = (1.0 - similarity * similarity).sqrt() as f32;
    }
    v
}

struct Caller {
    agent: Uuid,
    group: Uuid,
}

async fn caller(pool: &PgPool) -> Caller {
    let agent = Uuid::new_v4();
    let key: Vec<u8> = agent.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query("INSERT INTO agents (id, public_key, display_name) VALUES ($1, $2, 'caller')")
        .bind(agent)
        .bind(&key)
        .execute(pool)
        .await
        .expect("seed the caller");
    let group = Uuid::new_v4();
    let key: Vec<u8> = group.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO groups (id, display_name, did_key, public_key, kind) \
         VALUES ($1, 'token match team', 'did:epigraph:test-team:' || $1::text, $2, 'team')",
    )
    .bind(group)
    .bind(&key)
    .execute(pool)
    .await
    .expect("seed the team");
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'writer')",
    )
    .bind(group)
    .bind(agent)
    .execute(pool)
    .await
    .expect("seed the membership");
    Caller { agent, group }
}

/// Generation `generation` of `lineage`, its goal at `similarity` to the query.
async fn stored(
    pool: &PgPool,
    who: &Caller,
    lineage: &str,
    generation: i32,
    parent: Option<Uuid>,
    goal: &str,
    similarity: f64,
) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO workflows (id, canonical_name, generation, parent_id, goal, visibility, \
                                owner_group_id, goal_embedding) \
         VALUES ($1, $2, $3, $4, $5, 'group', $6, $7::vector)",
    )
    .bind(id)
    .bind(lineage)
    .bind(generation)
    .bind(parent)
    .bind(goal)
    .bind(who.group)
    .bind(epigraph_db::pgvector_literal(&vector_at(similarity)))
    .execute(pool)
    .await
    .expect("seed a workflow");
    id
}

/// What storing `goal` under the unused name `new-plan` would match.
async fn matched(pool: &PgPool, who: &Caller, goal: &str) -> Option<WorkflowGoalMatch> {
    let viewer = Viewer::resolve(pool, who.agent).await.expect("viewer");
    let declared: TenancyDecl =
        serde_json::from_value::<epigraph_ingest::workflow::WorkflowTenancy>(serde_json::json!({
            "visibility": "group",
            "owner_group_id": who.group,
        }))
        .expect("tenancy")
        .decl();
    let mut tx = pool.begin().await.expect("begin");
    let found = matching_workflow_conn(
        &mut tx,
        &viewer,
        who.agent,
        Some(declared),
        WorkflowGoalQuery {
            canonical_name: "new-plan",
            goal,
            qvec: &vector_at(1.0),
        },
    )
    .await
    .expect("match");
    tx.rollback().await.expect("rollback");
    found
}

/// One stored goal at similarity 0.99, one query: does it match?
async fn pair_matches(pool: &PgPool, who: &Caller, stored_goal: &str, goal: &str) -> bool {
    let name = format!("plan-{}", Uuid::new_v4());
    let id = stored(pool, who, &name, 0, None, stored_goal, 0.99).await;
    let found = matched(pool, who, goal).await;
    if let Some(m) = &found {
        assert_eq!(m.id, id, "only one candidate is stored");
    }
    sqlx::query("UPDATE workflows SET goal_embedding = NULL WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await
        .expect("take the candidate out of the search");
    found.is_some()
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_near_identical_goal_matches_only_with_the_same_tokens(pool: PgPool) {
    let who = caller(&pool).await;
    for (what, stored_goal, goal, expected) in [
        (
            "a date-only difference",
            "Tidy the garden shed on 2026-10-22",
            "Tidy the garden shed on 2026-10-29",
            false,
        ),
        (
            "a number-only difference",
            "Water 12 tomato plants",
            "Water 15 tomato plants",
            false,
        ),
        (
            "an id difference",
            "Repair bicycle 3fa9c1d2",
            "Repair bicycle 7be04a16",
            false,
        ),
        (
            "a token on the new goal only",
            "Tidy the garden shed",
            "Tidy the garden shed on 2026-10-29",
            false,
        ),
        (
            "a token on the stored goal only",
            "Water 12 tomato plants",
            "Water the tomato plants",
            false,
        ),
        (
            "the same tokens reworded and reordered",
            "On 2026-10-29, water 12 tomato plants",
            "Give 12 tomato plants water on 29 October 2026",
            true,
        ),
        (
            "no tokens, reworded",
            "Tidy the garden shed",
            "Tidy up the shed in the garden",
            true,
        ),
        (
            "the exact same goal under another name",
            "Water 12 tomato plants on 2026-10-29",
            "Water 12 tomato plants on 2026-10-29",
            true,
        ),
    ] {
        assert_eq!(
            pair_matches(&pool, &who, stored_goal, goal).await,
            expected,
            "{what}: {stored_goal:?} / {goal:?}"
        );
    }
}

/// The same tokens do not lower the bar: the threshold still applies.
#[sqlx::test(migrations = "../../migrations")]
async fn the_same_tokens_below_the_threshold_do_not_match(pool: PgPool) {
    let who = caller(&pool).await;
    let below = STORE_WORKFLOW_MATCH_THRESHOLD - 0.01;
    stored(&pool, &who, "a", 0, None, "Water 12 tomato plants", below).await;
    assert!(matched(&pool, &who, "Paint 12 fence posts").await.is_none());

    let above = STORE_WORKFLOW_MATCH_THRESHOLD + 0.01;
    let id = stored(&pool, &who, "b", 0, None, "Water 12 tomato plants", above).await;
    let found = matched(&pool, &who, "Give 12 tomato plants water").await;
    assert_eq!(found.map(|m| m.id), Some(id));
}

/// More dated siblings than one page holds, all nearer than the valid
/// candidate: it is still found.
#[sqlx::test(migrations = "../../migrations")]
async fn ruled_out_nearer_goals_do_not_hide_a_valid_one(pool: PgPool) {
    let who = caller(&pool).await;
    for day in 1..=25 {
        stored(
            &pool,
            &who,
            &format!("shed-{day}"),
            0,
            None,
            &format!("Tidy the garden shed on 2026-10-{day:02}"),
            0.99,
        )
        .await;
    }
    let goal = "Tidy up the garden shed on 2026-10-29";
    assert!(
        matched(&pool, &who, goal).await.is_none(),
        "only dated siblings are stored"
    );
    let valid = stored(
        &pool,
        &who,
        "shed-29",
        0,
        None,
        "Tidy the garden shed on 2026-10-29",
        0.92,
    )
    .await;
    assert_eq!(
        matched(&pool, &who, goal).await.map(|m| m.id),
        Some(valid),
        "the valid candidate is hidden behind ruled-out ones"
    );
}

/// The rule holds for both goals a match rests on. A lineage's older
/// generation that is ruled out does not take the lineage with it, and an
/// older generation with the right tokens does not lead to a head without
/// them.
#[sqlx::test(migrations = "../../migrations")]
async fn a_lineage_is_judged_by_the_hit_and_by_its_head(pool: PgPool) {
    let who = caller(&pool).await;
    let old = "Water 12 tomato plants";
    let new = "Water 15 tomato plants";
    let first = stored(&pool, &who, "tomatoes", 0, None, old, 0.99).await;
    let head = stored(&pool, &who, "tomatoes", 1, Some(first), new, 0.95).await;

    let found = matched(&pool, &who, "Give 15 tomato plants water").await;
    assert_eq!(found.map(|m| m.id), Some(head));
    let found = matched(&pool, &who, "Give 12 tomato plants water").await;
    assert!(
        found.is_none(),
        "sent to a head with another number: {found:?}"
    );

    // The head has the tokens but is not itself similar; the similar goal is
    // an older one about another number.
    let old = stored(&pool, &who, "roses", 0, None, "Prune 7 roses", 0.99).await;
    stored(&pool, &who, "roses", 1, Some(old), "Prune 8 roses", 0.5).await;
    let found = matched(&pool, &who, "Trim 8 roses").await;
    assert!(
        found.is_none(),
        "matched through a goal with another number: {found:?}"
    );
}
