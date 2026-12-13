//! The opt-in viewer lens on `get_claim` and `get_belief` (backlog c08ba5fa):
//! `viewer_lens: true` adds `lensed_belief` with `kind = "viewer"`, the
//! claim's belief folded on read from every input the CALLER may read.
//!
//! The fixture is a public claim whose only input is an edge co-owned by two
//! groups, so the shared belief never folds it. A caller inside both groups
//! is served the fold of that input; a caller inside one is served the
//! vacuous value; without the flag the key is absent; the flag and a
//! perspective lens (or a `frame_id`) together are refused.
//!
//! The fold reads group-private rows (the co-owned edge, its membership
//! checks), which row security hides from an unstamped application session
//! while the superuser test pool bypasses it. So the served values are
//! asserted twice: on the default test server, and on a server whose pools
//! both run as `epigraph_app` (as `member_framed_belief_app_role.rs` does),
//! with the graph seeded on the harness pool.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::visibility::Viewer;
use epigraph_db::{PgPool, ScopedPool, SessionGucMode};
use epigraph_engine::edge_factor::{
    auto_wire_ds_for_edge, ensure_binary_frame, recompute_atom_cache, CacheWriteCause,
    EdgeFactorOutcome, LegacyFold,
};
use epigraph_mcp::tools::claims::get_claim;
use epigraph_mcp::tools::ds::get_belief;
use epigraph_mcp::types::{GetBeliefParams, GetClaimParams};
use epigraph_mcp::{embed::McpEmbedder, EpiGraphMcpFull};
use rmcp::model::{CallToolResult, ErrorCode};
use serde_json::Value;
use uuid::Uuid;

mod common;
use common::build_test_server;

struct Fixture {
    target: Uuid,
    both: Viewer,
    co_owner_only: Viewer,
}

/// A public `target` whose only input is a `supports` edge from a believed
/// public source, co-owned by `both`'s personal group and a team both
/// viewers are in, with the shared cache recomputed after the narrowing.
async fn co_owned_input(pool: &PgPool) -> Fixture {
    let public = fixture::public_viewer(pool).await;
    let (both, owner_group) = fixture::seed_human_operator(pool, "mcp-lens-both").await;
    let (co_only, _) = fixture::seed_human_operator(pool, "mcp-lens-co-only").await;
    let (author, _) = fixture::seed_agent_with_group(pool, "mcp-lens-author").await;
    let team = fixture::verb_team_group(pool, "Synthetic MCP Lens Team", both).await;
    fixture::verb_team_group_add(pool, team, co_only, "reader").await;

    let mut conn = pool.acquire().await.expect("acquire");
    ensure_binary_frame(&mut conn, &public)
        .await
        .expect("binary_truth");
    let target = fixture::seed_public_claim(pool, author, "mcp lens target").await;
    let source = fixture::seed_public_claim(pool, author, "mcp lens source").await;
    sqlx::query("UPDATE claims SET belief = 0.8, plausibility = 0.9 WHERE id = $1")
        .bind(source)
        .execute(pool)
        .await
        .expect("believe the source");
    let edge = fixture::seed_edge(pool, source, target).await;
    let out = auto_wire_ds_for_edge(&mut conn, &public, edge, author, source, target, "supports")
        .await
        .expect("wire the edge factor");
    assert_eq!(out, EdgeFactorOutcome::Wired, "PREMISE: the edge wires");
    sqlx::query(
        "UPDATE edges SET visibility = 'group', owner_group_id = $2, co_owner_group_id = $3 \
          WHERE id = $1",
    )
    .bind(edge)
    .bind(owner_group)
    .bind(team)
    .execute(pool)
    .await
    .expect("co-own the edge");
    recompute_atom_cache(
        &mut conn,
        &public,
        target,
        CacheWriteCause::Organic,
        LegacyFold::OwnerFrame,
    )
    .await
    .expect("recompute the shared cache");

    Fixture {
        target,
        both: Viewer::resolve(pool, both).await.expect("resolve both"),
        co_owner_only: Viewer::resolve(pool, co_only)
            .await
            .expect("resolve co-owner only"),
    }
}

fn parse_json(result: &CallToolResult) -> Value {
    let text = result
        .content
        .first()
        .and_then(|c| c.as_text())
        .map(|t| t.text.clone())
        .expect("text content block");
    serde_json::from_str(&text).expect("response is JSON")
}

fn claim_params(claim: Uuid, viewer_lens: Option<bool>) -> GetClaimParams {
    GetClaimParams {
        claim_id: claim.to_string(),
        frame_id: None,
        perspective_id: None,
        viewer_lens,
    }
}

fn belief_params(claim: Uuid, viewer_lens: Option<bool>) -> GetBeliefParams {
    GetBeliefParams {
        claim_id: claim.to_string(),
        frame_id: None,
        perspective_id: None,
        viewer_lens,
    }
}

/// A server whose plain and scoped pools both run as `epigraph_app`, so
/// every read is under row security as in production.
async fn app_role_server(pool: &PgPool) -> EpiGraphMcpFull {
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let plain = fixture::downgraded_pool(pool, "epigraph_app").await;
    let signer = epigraph_crypto::AgentSigner::from_bytes(&[0x6bu8; 32]).expect("signer");
    let embedder = McpEmbedder::new(plain.clone(), None).with_scoped_pool(scoped.clone());
    EpiGraphMcpFull::new(plain, signer, embedder, false).with_scoped_pool(scoped)
}

/// `lensed_belief` of `get_claim` and of `get_belief` for `viewer`.
async fn both_tools(
    server: &EpiGraphMcpFull,
    viewer: &Viewer,
    claim: Uuid,
    viewer_lens: Option<bool>,
) -> [Value; 2] {
    let c = get_claim(server, viewer, claim_params(claim, viewer_lens))
        .await
        .expect("get_claim");
    let b = get_belief(server, viewer, belief_params(claim, viewer_lens))
        .await
        .expect("get_belief");
    [
        parse_json(&c)["lensed_belief"].clone(),
        parse_json(&b)["lensed_belief"].clone(),
    ]
}

/// A caller inside both groups is served a non-vacuous fold; a caller
/// inside one is served the vacuous value.
async fn assert_served_lenses(server: &EpiGraphMcpFull, f: &Fixture) {
    for lens in both_tools(server, &f.both, f.target, Some(true)).await {
        assert_eq!(lens["kind"], "viewer", "{lens}");
        assert!(lens.get("perspective_id").is_none(), "{lens}");
        let belief = lens["belief"].as_f64().expect("belief");
        assert!(
            belief > 0.0,
            "a caller inside both groups is served the co-owned input's fold: {lens}"
        );
    }

    for lens in both_tools(server, &f.co_owner_only, f.target, Some(true)).await {
        assert_eq!(lens["kind"], "viewer", "{lens}");
        assert_eq!(
            (lens["belief"].as_f64(), lens["plausibility"].as_f64()),
            (Some(0.0), Some(1.0)),
            "a caller inside one group is served the vacuous value: {lens}"
        );
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_viewer_lens_folds_what_the_caller_reads_on_the_app_role(pool: PgPool) {
    let f = co_owned_input(&pool).await;
    assert_served_lenses(&app_role_server(&pool).await, &f).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_viewer_lens_folds_what_the_caller_reads(pool: PgPool) {
    let f = co_owned_input(&pool).await;
    let server = build_test_server(pool.clone());
    assert_served_lenses(&server, &f).await;

    for flag in [None, Some(false)] {
        for lens in both_tools(&server, &f.both, f.target, flag).await {
            assert!(lens.is_null(), "{flag:?}: no lensed_belief key, got {lens}");
        }
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_viewer_lens_excludes_a_perspective_and_a_frame(pool: PgPool) {
    let f = co_owned_input(&pool).await;
    let server = build_test_server(pool.clone());
    let perspective = Some(Uuid::new_v4().to_string());

    let err = get_claim(
        &server,
        &f.both,
        GetClaimParams {
            frame_id: Some(Uuid::new_v4().to_string()),
            perspective_id: perspective.clone(),
            ..claim_params(f.target, Some(true))
        },
    )
    .await
    .expect_err("get_claim refuses both lenses");
    assert_eq!(err.code, ErrorCode::INVALID_PARAMS);
    assert!(err.message.contains("viewer_lens"), "{}", err.message);

    let err = get_belief(
        &server,
        &f.both,
        GetBeliefParams {
            frame_id: Some(Uuid::new_v4().to_string()),
            perspective_id: perspective,
            ..belief_params(f.target, Some(true))
        },
    )
    .await
    .expect_err("get_belief refuses both lenses");
    assert_eq!(err.code, ErrorCode::INVALID_PARAMS);
    assert!(err.message.contains("viewer_lens"), "{}", err.message);

    // The viewer lens folds on the shared cache's frame, so a caller's own
    // frame_id beside it would frame the main value and the lens apart.
    let err = get_belief(
        &server,
        &f.both,
        GetBeliefParams {
            frame_id: Some(Uuid::new_v4().to_string()),
            ..belief_params(f.target, Some(true))
        },
    )
    .await
    .expect_err("get_belief refuses frame_id beside the viewer lens");
    assert_eq!(err.code, ErrorCode::INVALID_PARAMS);
    assert!(
        err.message.contains("viewer_lens") && err.message.contains("frame_id"),
        "{}",
        err.message
    );
}
