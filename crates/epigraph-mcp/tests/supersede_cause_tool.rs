//! MCP `supersede_claim`'s `cause`, and who reads what a supersession recorded
//! (backlog de65d02f; migration 489), on the APPLICATION ROLE. The HTTP twin's
//! cases are in `epigraph-api/tests/supersede_validation_http.rs`.

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;
use common::*;

use epigraph_auth::{AuthContext, ClientType};
use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_mcp::server::EpiGraphMcpFull;
use epigraph_mcp::tools::claims::get_claim;
use epigraph_mcp::tools::graph::get_neighborhood;
use epigraph_mcp::tools::supersede::supersede_claim;
use epigraph_mcp::types::{GetClaimParams, GetNeighborhoodParams, SupersedeClaimParams};
use serde_json::Value;
use sqlx::PgPool;
use uuid::Uuid;

const REASON: &str = "a reason only the group may read";

async fn app_role_server(pool: &PgPool) -> EpiGraphMcpFull {
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let plain = fixture::downgraded_pool(pool, "epigraph_app").await;
    build_scoped_test_server(plain, scoped)
}

fn writer(agent: Uuid) -> AuthContext {
    AuthContext {
        client_id: Uuid::new_v4(),
        agent_id: Some(agent),
        owner_id: Some(Uuid::new_v4()),
        client_type: ClientType::Human,
        scopes: vec!["claims:write".to_string()],
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    }
}

async fn viewer(pool: &PgPool, agent: Uuid) -> Viewer {
    Viewer::resolve(pool, agent).await.expect("resolve")
}

/// The author's supersession of `old`, with `cause` as the JSON the tool gets
/// (absent when `None`).
async fn supersede(
    server: &EpiGraphMcpFull,
    pool: &PgPool,
    author: Uuid,
    old: Uuid,
    cause: Option<&str>,
) -> Result<Uuid, String> {
    let mut args = serde_json::json!({
        "claim_id": old, "content": format!("{old}, said again"), "truth_value": 0.6,
        "reason": REASON,
    });
    if let Some(cause) = cause {
        args["cause"] = cause.into();
    }
    let params: SupersedeClaimParams = serde_json::from_value(args).expect("params");
    supersede_claim(
        server,
        &viewer(pool, author).await,
        params,
        Some(&writer(author)),
    )
    .await
    .map(|out| {
        first_text(&out)["new_claim_id"]
            .as_str()
            .and_then(|s| s.parse().ok())
            .expect("new_claim_id")
    })
    .map_err(|e| e.message.to_string())
}

async fn claim_as(server: &EpiGraphMcpFull, pool: &PgPool, caller: Uuid, claim: Uuid) -> Value {
    let out = get_claim(
        server,
        &viewer(pool, caller).await,
        GetClaimParams {
            claim_id: claim.to_string(),
            frame_id: None,
            perspective_id: None,
            viewer_lens: None,
        },
    )
    .await
    .expect("get_claim");
    first_text(&out)
}

async fn neighborhood_as(
    server: &EpiGraphMcpFull,
    pool: &PgPool,
    caller: Uuid,
    claim: Uuid,
) -> String {
    let out = get_neighborhood(
        server,
        &viewer(pool, caller).await,
        GetNeighborhoodParams {
            node_id: claim.to_string(),
            relationship: None,
            direction: None,
            limit: None,
            include_retired: Some(true),
        },
    )
    .await
    .expect("get_neighborhood");
    first_text(&out).to_string()
}

/// The written reasons and sources of the edges into `claim` that `caller` is
/// answered. On the superuser pool, so the query's own predicate decides, with
/// no row security behind it.
async fn edges_into(pool: &PgPool, caller: Uuid, claim: Uuid) -> String {
    let edges = epigraph_db::EdgeRepository::get_by_target(
        pool,
        &viewer(pool, caller).await,
        claim,
        "claim",
    )
    .await
    .expect("edges");
    edges
        .iter()
        .map(|e| format!("{} {}\n", e.source_id, e.properties))
        .collect()
}

/// Each cause is recorded on the retired claim and on the `supersedes` edge,
/// and `get_claim` answers it with `provenance: live`. A call that gives none
/// stores none and is answered as `cause_not_given`, never as a correction; a
/// record that cannot say so is answered with neither.
#[sqlx::test(migrations = "../../migrations")]
async fn the_cause_is_recorded_and_read_back(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let (h, hg) = fixture::seed_agent_with_group(&pool, "cause-author").await;
    let mut unstated = None;
    for (given, recorded) in [
        (Some("correction"), Some("correction")),
        (Some("update"), Some("update")),
        (Some("restatement"), Some("restatement")),
        (None, None),
    ] {
        let old = fixture::seed_group_claim(&pool, h, hg, &format!("cause: {given:?}")).await;
        let new = supersede(&server, &pool, h, old, given)
            .await
            .unwrap_or_else(|e| panic!("{given:?}: {e}"));
        let got = claim_as(&server, &pool, h, old).await;
        let r = &got["retirement"];
        assert_eq!(r["kind"], "revision", "{got}");
        assert_eq!(r["retired_into"], new.to_string(), "{got}");
        assert_eq!(
            r.get("cause").and_then(Value::as_str),
            recorded,
            "{given:?}: {got}"
        );
        assert_eq!(
            r.get("cause_not_given"),
            recorded.is_none().then_some(&Value::Bool(true)),
            "{given:?}: {got}"
        );
        assert_eq!(r["provenance"], "live", "{got}");
        let stored: Option<String> =
            sqlx::query_scalar("SELECT retired_cause FROM claims WHERE id = $1")
                .bind(old)
                .fetch_one(&pool)
                .await
                .expect("the stored cause");
        assert_eq!(stored.as_deref(), recorded, "{given:?}");
        let edge: Value = sqlx::query_scalar(
            "SELECT properties FROM edges WHERE source_id = $1 AND target_id = $2 \
                AND relationship = 'supersedes'",
        )
        .bind(new)
        .bind(old)
        .fetch_one(&pool)
        .await
        .expect("the supersedes edge");
        assert_eq!(
            edge.get("kind").and_then(Value::as_str),
            recorded,
            "{given:?}: {edge}"
        );
        assert_eq!(edge["reason"], REASON, "{edge}");
        if given.is_none() {
            unstated = Some(old);
        }
    }

    // The same revision as a row retired before causes were recorded, or typed
    // afterwards: nothing is said about its cause.
    for provenance in [None, Some("backfilled")] {
        sqlx::query("UPDATE claims SET retired_provenance = $2 WHERE id = $1")
            .bind(unstated.expect("the call without a cause"))
            .bind(provenance)
            .execute(&pool)
            .await
            .expect("restate the provenance");
        let got = claim_as(&server, &pool, h, unstated.expect("set")).await;
        let r = got["retirement"].as_object().expect("a record");
        assert_eq!(r["kind"], "revision", "{got}");
        assert_eq!(r.get("provenance").and_then(Value::as_str), provenance);
        assert!(
            !r.contains_key("cause") && !r.contains_key("cause_not_given"),
            "{provenance:?}: {got}"
        );
    }
}

/// Any other word is refused before anything is written, and the answer names
/// the three.
#[sqlx::test(migrations = "../../migrations")]
async fn an_unknown_cause_is_refused_and_writes_nothing(pool: PgPool) {
    const COUNTS: &str = "SELECT (SELECT count(*) FROM claims), (SELECT count(*) FROM edges), \
                                 (SELECT count(*) FROM claims WHERE NOT is_current)";
    let server = app_role_server(&pool).await;
    let (h, hg) = fixture::seed_agent_with_group(&pool, "cause-unknown").await;
    let old = fixture::seed_group_claim(&pool, h, hg, "cause: refused").await;
    // Provision whatever a first call provisions before counting.
    server.server_agent_id().await.expect("server agent");
    let before: (i64, i64, i64) = sqlx::query_as(COUNTS)
        .fetch_one(&pool)
        .await
        .expect("counts");
    for cause in ["Correction", "", "refuted", "typo"] {
        let e = supersede(&server, &pool, h, old, Some(cause))
            .await
            .expect_err("an unknown cause");
        for known in ["correction", "update", "restatement"] {
            assert!(e.contains(known), "{cause:?}: {e}");
        }
        let after: (i64, i64, i64) = sqlx::query_as(COUNTS)
            .fetch_one(&pool)
            .await
            .expect("counts");
        assert_eq!(after, before, "{cause:?} wrote something");
    }
}

/// A public claim whose replacement is private to a group: every reader learns
/// that it was revised and why in one word; only a reader of the replacement
/// gets its id, the edge or the written reason. Nobody is told for whom the
/// retirer acted.
#[sqlx::test(migrations = "../../migrations")]
async fn the_reason_and_the_successor_are_only_for_its_readers(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let (h, hg) = fixture::seed_agent_with_group(&pool, "cause-read-author").await;
    let (o, _) = fixture::seed_agent_with_group(&pool, "cause-read-outsider").await;
    let old = fixture::seed_public_claim(&pool, h, "cause: a public claim").await;
    sqlx::query("UPDATE claims SET owner_group_id = $2 WHERE id = $1")
        .bind(old)
        .bind(hg)
        .execute(&pool)
        .await
        .expect("the author's group owns it");
    let new = supersede(&server, &pool, h, old, Some("update"))
        .await
        .expect("supersede");
    let narrowed =
        sqlx::query("UPDATE claims SET visibility = 'group', owner_group_id = $2 WHERE id = $1")
            .bind(new)
            .bind(hg)
            .execute(&pool)
            .await
            .expect("narrow the successor")
            .rows_affected();
    assert_eq!(narrowed, 1);

    let author = claim_as(&server, &pool, h, old).await;
    assert_eq!(author["retirement"]["retired_into"], new.to_string());
    let around = neighborhood_as(&server, &pool, h, old).await;
    let edges = edges_into(&pool, h, old).await;
    assert!(
        around.contains(&new.to_string())
            && edges.contains(&new.to_string())
            && edges.contains(REASON),
        "CALIBRATION: a reader of both gets the edge and its reason: {around} {edges}"
    );

    let outsider = claim_as(&server, &pool, o, old).await;
    let r = &outsider["retirement"];
    assert_eq!(r["kind"], "revision", "{outsider}");
    assert_eq!(r["cause"], "update", "{outsider}");
    assert!(r.get("retired_into").is_none(), "{outsider}");
    let around = neighborhood_as(&server, &pool, o, old).await;
    for (what, text) in [
        ("get_claim", outsider.to_string()),
        ("get_neighborhood", around),
        ("the edges", edges_into(&pool, o, old).await),
    ] {
        assert!(!text.contains(REASON), "{what} gives the reason: {text}");
        assert!(
            !text.contains(&new.to_string()),
            "{what} names the successor: {text}"
        );
    }
    let mut keys: Vec<&String> = author["retirement"]
        .as_object()
        .expect("object")
        .keys()
        .collect();
    keys.sort();
    assert_eq!(
        keys,
        ["cause", "kind", "provenance", "retired_at", "retired_into"],
        "neither the retirer nor its operator is answered"
    );
}
