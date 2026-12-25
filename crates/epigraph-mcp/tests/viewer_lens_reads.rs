//! The opt-in viewer lens on `get_claim`, `get_belief`, `recall` and
//! `recall_with_context` (backlog c08ba5fa):
//! `viewer_lens: true` adds `lensed_belief` with `kind = "viewer"`, the
//! claim's belief folded on read from every input the CALLER may read.
//!
//! The fixture is a public claim whose only input is an edge co-owned by two
//! groups, so the shared belief never folds it. A caller inside both groups
//! is served the fold of that input; a caller inside one is served no
//! lens, as on a claim with no input; without the flag the key is absent; the flag and a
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
use epigraph_db::{MassFunctionRepository, PgPool, ScopedPool, SessionGucMode};
use epigraph_engine::edge_factor::{
    auto_wire_ds_for_edge, ensure_binary_frame, recompute_atom_cache, CacheWriteCause,
    EdgeFactorOutcome, LegacyFold,
};
use epigraph_mcp::tools::claims::get_claim;
use epigraph_mcp::tools::ds::get_belief;
use epigraph_mcp::tools::memory::__test_only::recall_with_pgvec;
use epigraph_mcp::tools::recall::__test_only::recall_with_context_with_pgvec;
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
/// inside one is served no lens.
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
        assert!(
            lens.is_null(),
            "a caller inside one group may read no input, so has no lens: {lens}"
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

// ── the recall page ─────────────────────────────────────────────────────────

/// The query vector every embedded claim of the page shares.
fn unit_pgvec() -> String {
    let mut v = vec!["0.0"; 1536];
    v[0] = "1.0";
    format!("[{}]", v.join(","))
}

#[derive(Clone, Copy, Debug)]
enum Tool {
    Recall,
    RecallWithContext,
}

const BOTH_RECALLS: [Tool; 2] = [Tool::Recall, Tool::RecallWithContext];

/// `args` over the tool's defaults, for a query every fixture claim matches.
async fn recall_page(
    tool: Tool,
    server: &EpiGraphMcpFull,
    viewer: &Viewer,
    args: Value,
) -> Result<Value, rmcp::ErrorData> {
    let mut params = serde_json::json!({"query": "lens", "min_truth": 0.0, "limit": 20});
    params
        .as_object_mut()
        .expect("object")
        .extend(args.as_object().expect("object").clone());
    let out = match tool {
        Tool::Recall => {
            let params = serde_json::from_value(params).expect("RecallParams");
            recall_with_pgvec(server, viewer, params, Some(unit_pgvec())).await
        }
        Tool::RecallWithContext => {
            let params = serde_json::from_value(params).expect("RecallWithContextParams");
            recall_with_context_with_pgvec(server, viewer, params, 1536, &unit_pgvec()).await
        }
    };
    out.map(|r| parse_json(&r))
}

/// `(claim id, hit)` in rank order.
fn hits(page: &Value) -> Vec<(String, Value)> {
    page["results"]
        .as_array()
        .unwrap_or_else(|| panic!("results: {page}"))
        .iter()
        .map(|h| {
            let id = h.get("claim_id").or_else(|| h.get("paragraph_id"));
            let id = id.and_then(Value::as_str).expect("hit id");
            (id.to_string(), h.clone())
        })
        .collect()
}

/// Embed every claim of the fixture graph, and add a decomposed claim and
/// one with no input: neither has a frame to fold on. Returns those two.
async fn recallable(pool: &PgPool) -> [Uuid; 2] {
    let (author, _) = fixture::seed_agent_with_group(pool, "mcp-lens-page").await;
    let compound = fixture::seed_public_claim(pool, author, "mcp lens compound").await;
    let bare = fixture::seed_public_claim(pool, author, "mcp lens bare").await;
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', 'decomposes_to')",
    )
    .bind(compound)
    .bind(bare)
    .execute(pool)
    .await
    .expect("decompose");
    sqlx::query("UPDATE claims SET embedding = $1::vector")
        .bind(unit_pgvec())
        .execute(pool)
        .await
        .expect("embed");
    [compound, bare]
}

/// Every stored belief: all `claims` and `ds_combined_beliefs` rows (the
/// second holds the scoped beliefs too), as text.
async fn stored_beliefs(pool: &PgPool) -> String {
    sqlx::query_scalar(
        "SELECT (SELECT COALESCE(jsonb_agg(to_jsonb(c) ORDER BY c.id), '[]') FROM claims c)::text \
             || (SELECT COALESCE(jsonb_agg(to_jsonb(d) ORDER BY d.id), '[]') \
                   FROM ds_combined_beliefs d)::text",
    )
    .fetch_one(pool)
    .await
    .expect("stored beliefs")
}

/// On `epigraph_app`: each hit of a page carries the caller's own fold, the
/// page itself (ids, order, scores) is the one served without the flag, and
/// no stored belief changes.
#[sqlx::test(migrations = "../../migrations")]
async fn a_recall_page_carries_each_callers_own_lens_on_the_app_role(pool: PgPool) {
    let f = co_owned_input(&pool).await;
    let unfoldable = recallable(&pool).await;
    let server = app_role_server(&pool).await;
    let before = stored_beliefs(&pool).await;

    for tool in BOTH_RECALLS {
        for (who, viewer) in [("both", &f.both), ("co-owner only", &f.co_owner_only)] {
            let at = format!("{tool:?}, {who}");
            let plain = hits(
                &recall_page(tool, &server, viewer, serde_json::json!({}))
                    .await
                    .expect("plain page"),
            );
            for (id, hit) in &plain {
                assert!(
                    hit.get("lensed_belief").is_none(),
                    "{at}: no flag, no key on {id}: {hit}"
                );
            }

            let page = recall_page(
                tool,
                &server,
                viewer,
                serde_json::json!({"viewer_lens": true}),
            )
            .await
            .expect("lensed page");
            assert!(page.get("degraded").is_none(), "{at}: {page}");
            let mut lensed = hits(&page);
            let lens_of = |id: Uuid| {
                let (_, hit) = lensed
                    .iter()
                    .find(|(h, _)| *h == id.to_string())
                    .unwrap_or_else(|| panic!("{at}: PREMISE: {id} is recalled: {page}"));
                hit.get("lensed_belief").cloned()
            };
            if who == "both" {
                let lens =
                    lens_of(f.target).unwrap_or_else(|| panic!("{at}: a lens on the target"));
                assert_eq!(lens["kind"], "viewer", "{at}: {lens}");
                assert!(lens.get("perspective_id").is_none(), "{at}: {lens}");
                assert!(
                    lens["belief"].as_f64().expect("belief") > 0.0,
                    "{at}: a caller inside both groups folds the co-owned input: {lens}"
                );
                // The page serves what the single read serves.
                let [single, _] = both_tools(&server, viewer, f.target, Some(true)).await;
                assert_eq!(lens, single, "{at}: the page and get_claim agree");
            } else {
                assert_eq!(
                    lens_of(f.target),
                    None,
                    "{at}: a caller who may read no input is answered as on a claim with none"
                );
            }
            for id in unfoldable {
                assert_eq!(lens_of(id), None, "{at}: nothing to fold on {id}");
            }

            for (_, hit) in &mut lensed {
                hit.as_object_mut().expect("hit").remove("lensed_belief");
            }
            assert_eq!(lensed, plain, "{at}: the lens annotates and nothing else");
        }
    }
    assert_eq!(
        stored_beliefs(&pool).await,
        before,
        "a lensed page stores no belief"
    );
}

/// `recall` serves the page and names `lens` in `degraded` when a hit's lens
/// could not be computed: once for a claim whose stored BBA cannot be folded,
/// once for a page whose frame cannot be read.
#[sqlx::test(migrations = "../../migrations")]
async fn a_recall_page_reports_a_lens_it_could_not_compute(pool: PgPool) {
    let f = co_owned_input(&pool).await;
    let (author, _) = fixture::seed_agent_with_group(&pool, "mcp-lens-refused").await;
    let refused = fixture::seed_public_claim(&pool, author, "mcp lens refused").await;
    recallable(&pool).await;
    let server = app_role_server(&pool).await;
    let page_of = |lens: bool| {
        recall_page(
            Tool::Recall,
            &server,
            &f.both,
            serde_json::json!({ "viewer_lens": lens }),
        )
    };
    let page = page_of(true).await.expect("page");
    assert!(page.get("degraded").is_none(), "PREMISE: {page}");

    let binary: Uuid = sqlx::query_scalar("SELECT id FROM frames WHERE name = 'binary_truth'")
        .fetch_one(&pool)
        .await
        .expect("binary_truth");
    MassFunctionRepository::store_with_perspective(
        &pool,
        refused,
        binary,
        Some(author),
        None,
        &serde_json::json!({"0": "not a number", "0,1": 0.5}),
        None,
        None,
        Some(1.0),
        None,
        "unknown",
        None,
    )
    .await
    .expect("store a BBA no fold accepts");

    for what in ["one claim", "the frame"] {
        if what == "the frame" {
            // The first cause goes, so the second is measured alone.
            sqlx::query("DELETE FROM mass_functions WHERE claim_id = $1")
                .bind(refused)
                .execute(&pool)
                .await
                .expect("drop the BBA");
            sqlx::query("UPDATE frames SET hypotheses = ARRAY['x', NULL] WHERE id = $1")
                .bind(binary)
                .execute(&pool)
                .await
                .expect("a frame no reader decodes");
        }
        let plain = page_of(false).await.expect("plain page");
        assert!(plain.get("degraded").is_none(), "{what}: {plain}");
        let page = page_of(true).await.expect("the page is served");
        assert_eq!(
            page["degraded"],
            serde_json::json!(["lens"]),
            "{what}: {page}"
        );

        let mut lensed = hits(&page);
        for (id, hit) in &mut lensed {
            let lens = hit.as_object_mut().expect("hit").remove("lensed_belief");
            if *id == refused.to_string() {
                assert_eq!(lens, None, "{what}: no lens on the refused claim");
            }
            if what == "one claim" && *id == f.target.to_string() {
                assert!(lens.is_some(), "{what}: the other claims keep theirs");
            }
        }
        assert_eq!(lensed, hits(&plain), "{what}: the page is the plain one");
        let recalled = |id: Uuid| lensed.iter().any(|(h, _)| *h == id.to_string());
        assert!(
            recalled(refused) && recalled(f.target),
            "PREMISE: both are recalled: {page}"
        );
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_recall_page_refuses_the_viewer_lens_beside_a_frame_or_a_perspective(pool: PgPool) {
    let f = co_owned_input(&pool).await;
    let server = build_test_server(pool.clone());
    let id = Uuid::new_v4().to_string();
    for tool in BOTH_RECALLS {
        for (beside, args) in [
            (
                "frame_id",
                serde_json::json!({"viewer_lens": true, "frame_id": id}),
            ),
            (
                "perspective_id",
                serde_json::json!({"viewer_lens": true, "frame_id": id, "perspective_id": id}),
            ),
        ] {
            let err = recall_page(tool, &server, &f.both, args)
                .await
                .expect_err("refused");
            assert_eq!(err.code, ErrorCode::INVALID_PARAMS, "{tool:?}, {beside}");
            assert!(
                err.message.contains("viewer_lens") && err.message.contains(beside),
                "{tool:?}, {beside}: {}",
                err.message
            );
        }
    }
}
