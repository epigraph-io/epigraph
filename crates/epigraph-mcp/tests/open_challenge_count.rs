//! `get_claim` and `recall` report how many OPEN challenges a claim carries
//! that the CALLER may read (backlog 9bc507f2), and the count changes nothing
//! else: an open challenge is an unapproved objection.
//!
//! The tools run on a server whose pools are downgraded to `epigraph_app`, so
//! row security applies as deployed. The repository's own in-query predicate
//! is checked on the superuser pool, which row security does not filter.

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;
use common::*;

use epigraph_db::visibility::Viewer;
use epigraph_db::{ChallengeRepository, ScopedPool, SessionGucMode};
use epigraph_mcp::server::EpiGraphMcpFull;
use epigraph_mcp::tools::challenges::{challenge_claim, list_challenges};
use epigraph_mcp::tools::claims::get_claim;
use epigraph_mcp::tools::memory::recall;
use epigraph_mcp::types::{
    ChallengeclaimParams, GetClaimParams, ListChallengesParams, RecallParams,
};
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

async fn app_role_server(pool: &PgPool) -> EpiGraphMcpFull {
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(pool)
            .await
            .expect("read epigraph_app");
    assert!(!bypassrls, "epigraph_app holds BYPASSRLS: arms are vacuous");
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let plain = fixture::downgraded_pool(pool, "epigraph_app").await;
    build_scoped_test_server(plain, scoped)
}

async fn challenge_in_state(pool: &PgPool, claim: Uuid, challenger: Uuid, state: &str) -> Uuid {
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO challenges (claim_id, challenger_id, challenge_type, explanation) \
         VALUES ($1, $2, 'factual_error', $3) RETURNING id",
    )
    .bind(claim)
    .bind(challenger)
    .bind(format!("objection in state {state}"))
    .fetch_one(pool)
    .await
    .expect("seed challenge");
    sqlx::query("UPDATE challenges SET state = $2 WHERE id = $1")
        .bind(id)
        .bind(state)
        .execute(pool)
        .await
        .expect("set the state");
    id
}

/// Make a challenge readable by `group` alone, and check it took.
async fn hide_in(pool: &PgPool, challenge: Uuid, group: Uuid) {
    sqlx::query("UPDATE challenges SET visibility = 'group', owner_group_id = $2 WHERE id = $1")
        .bind(challenge)
        .bind(group)
        .execute(pool)
        .await
        .expect("restrict the challenge");
    let row: (String, Uuid) =
        sqlx::query_as("SELECT visibility::text, owner_group_id FROM challenges WHERE id = $1")
            .bind(challenge)
            .fetch_one(pool)
            .await
            .expect("read the challenge");
    assert_eq!(row, ("group".to_string(), group), "CALIBRATION");
}

async fn shown_claim(server: &EpiGraphMcpFull, viewer: &Viewer, claim: Uuid) -> Value {
    let r = get_claim(
        server,
        viewer,
        GetClaimParams {
            claim_id: claim.to_string(),
            frame_id: None,
            perspective_id: None,
            viewer_lens: None,
        },
    )
    .await
    .expect("get_claim");
    first_text(&r)
}

/// The open rows `list_challenges` returns to `viewer`.
async fn listed_open(server: &EpiGraphMcpFull, viewer: &Viewer, claim: Uuid) -> usize {
    let r = list_challenges(
        server,
        viewer,
        ListChallengesParams {
            claim_id: claim.to_string(),
            include_parents: None,
        },
    )
    .await
    .expect("list_challenges");
    let body = first_text(&r).to_string();
    body.matches(r#""state":"pending""#).count() + body.matches(r#""state":"under_review""#).count()
}

fn recall_params(query: &str) -> RecallParams {
    serde_json::from_value(json!({"query": query, "min_truth": 0.0, "limit": 10}))
        .expect("recall params")
}

async fn recalled(server: &EpiGraphMcpFull, viewer: &Viewer, params: RecallParams) -> Value {
    first_text(&recall(server, viewer, params).await.expect("recall"))
}

fn hit(rows: &Value, claim: Uuid) -> Value {
    rows.as_array()
        .expect("an array of hits")
        .iter()
        .find(|r| r["claim_id"] == claim.to_string())
        .unwrap_or_else(|| panic!("claim {claim} not among the hits: {rows}"))
        .clone()
}

/// Only `pending` and `under_review` count, only those the caller may read, and
/// the number is the open rows `list_challenges` gives the same caller.
#[sqlx::test(migrations = "../../migrations")]
async fn both_reads_count_the_open_challenges_the_caller_may_read(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let (author, author_group) = fixture::seed_agent_with_group(&pool, "count-author").await;
    let (_outsider, _, stranger) = seed_caller(&pool, &["claims:read"]).await;
    let owner = Viewer::resolve(&pool, author).await.expect("owner viewer");

    let claim = fixture::seed_public_claim(&pool, author, "quorbulator gamma routing").await;
    let clean = fixture::seed_public_claim(&pool, author, "quorbulator delta routing").await;
    for state in [
        "pending",
        "under_review",
        "accepted",
        "rejected",
        "withdrawn",
    ] {
        challenge_in_state(&pool, claim, author, state).await;
    }
    let hidden = challenge_in_state(&pool, claim, author, "pending").await;
    hide_in(&pool, hidden, author_group).await;

    for (who, viewer, expected) in [("owner", &owner, 3), ("stranger", &stranger, 2)] {
        assert_eq!(
            shown_claim(&server, viewer, claim).await["open_challenge_count"],
            json!(expected),
            "get_claim, {who}"
        );
        assert_eq!(
            listed_open(&server, viewer, claim).await,
            expected,
            "list_challenges agrees, {who}"
        );
        assert_eq!(
            shown_claim(&server, viewer, clean).await["open_challenge_count"],
            json!(0),
            "get_claim says 0 for an unchallenged claim, {who}"
        );
        let page = recalled(&server, viewer, recall_params("quorbulator routing")).await;
        assert_eq!(
            hit(&page["results"], claim)["open_challenge_count"],
            json!(expected),
            "recall, {who}"
        );
        assert!(
            hit(&page["results"], clean)
                .get("open_challenge_count")
                .is_none(),
            "recall omits the key on an unchallenged hit, {who}"
        );
    }
}

/// The repository's own predicate, on a connection row security does not
/// filter: a hidden challenge on a readable claim, and a readable challenge on
/// a hidden claim, are both left out.
#[sqlx::test(migrations = "../../migrations")]
async fn the_count_query_filters_by_viewer_without_row_security(pool: PgPool) {
    let (author, author_group) = fixture::seed_agent_with_group(&pool, "count-repo").await;
    let (_, _, stranger) = seed_caller(&pool, &["claims:read"]).await;
    let owner = Viewer::resolve(&pool, author).await.expect("owner viewer");

    let public = fixture::seed_public_claim(&pool, author, "repo public claim").await;
    challenge_in_state(&pool, public, author, "pending").await;
    let hidden = challenge_in_state(&pool, public, author, "pending").await;
    hide_in(&pool, hidden, author_group).await;

    let private = fixture::seed_group_claim(&pool, author, author_group, "repo private").await;
    let open = challenge_in_state(&pool, private, author, "pending").await;
    sqlx::query("UPDATE challenges SET visibility = 'public' WHERE id = $1")
        .bind(open)
        .execute(&pool)
        .await
        .expect("a public challenge on a private claim");
    let visibility: String =
        sqlx::query_scalar("SELECT visibility::text FROM challenges WHERE id = $1")
            .bind(open)
            .fetch_one(&pool)
            .await
            .expect("read the challenge");
    assert_eq!(visibility, "public", "CALIBRATION");

    let ids = [public, private];
    let counts = |v: Viewer| {
        let pool = pool.clone();
        async move {
            ChallengeRepository::open_counts_by_claim_ids(&pool, &v, &ids)
                .await
                .expect("counts")
        }
    };
    assert_eq!(counts(owner).await, [(public, 2), (private, 1)].into());
    assert_eq!(counts(stranger).await, [(public, 1)].into());
}

/// Filing a challenge through the tool changes the count and nothing else a
/// reader ranks, filters or groups by.
#[sqlx::test(migrations = "../../migrations")]
async fn an_open_challenge_changes_only_the_count(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let (author, _) = fixture::seed_agent_with_group(&pool, "count-neutral").await;
    let (_, token, caller) = seed_caller(&pool, &["claims:write"]).await;
    let claim = fixture::seed_public_claim(&pool, author, "zarnthex epsilon finding").await;

    let filtered = || RecallParams {
        exclude_contested: true,
        ..recall_params("zarnthex finding")
    };
    let grouped = || RecallParams {
        epistemic_partition: true,
        ..recall_params("zarnthex finding")
    };
    let claim_before = shown_claim(&server, &caller, claim).await;
    let hit_before = hit(
        &recalled(&server, &caller, filtered()).await["results"],
        claim,
    );
    let groups_before = recalled(&server, &caller, grouped()).await["epistemic_partition"].clone();
    assert_eq!(claim_before["open_challenge_count"], json!(0));

    challenge_claim(
        &server,
        &caller,
        ChallengeclaimParams {
            claim_id: claim.to_string(),
            challenge_type: "flawed_methodology".to_string(),
            explanation: "the control arm was not blinded".to_string(),
        },
        Some(&token),
    )
    .await
    .expect("the challenge lands");

    let mut claim_after = shown_claim(&server, &caller, claim).await;
    assert_eq!(claim_after["open_challenge_count"], json!(1));
    claim_after["open_challenge_count"] = json!(0);
    assert_eq!(claim_after, claim_before, "get_claim");

    // Still served under exclude_contested, with the same scores.
    let mut hit_after = hit(
        &recalled(&server, &caller, filtered()).await["results"],
        claim,
    );
    let count = hit_after
        .as_object_mut()
        .expect("a hit")
        .remove("open_challenge_count");
    assert_eq!(count, Some(json!(1)));
    assert_eq!(hit_after, hit_before, "recall");

    // Same bucket, and the count is shown there too.
    let mut groups_after =
        recalled(&server, &caller, grouped()).await["epistemic_partition"].clone();
    let mut shown = 0;
    for bucket in groups_after.as_object_mut().expect("buckets").values_mut() {
        for h in bucket.as_array_mut().into_iter().flatten() {
            if h.as_object_mut()
                .expect("a hit")
                .remove("open_challenge_count")
                == Some(json!(1))
            {
                shown += 1;
            }
        }
    }
    assert_eq!(shown, 1, "the count reaches the partitioned shape");
    assert_eq!(groups_after, groups_before, "epistemic_partition");
}
