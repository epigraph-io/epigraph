//! The derivation-chain MCP surface (backlog 3216b086 / design F2): served as
//! `get_provenance` with `shape="chain"`, and by the deprecated
//! `get_provenance_chain` alias until it is retired (backlog 20e616ce).
//!
//! The repo-layer traversal contract is pinned in
//! `epigraph-db/tests/provenance_chain_test.rs`. This test covers what those
//! cannot see: that the tool is actually reachable, that a mixed-direction
//! chain survives serialization, that topological order is preserved in the
//! JSON a caller receives, that `get_provenance` shape=chain returns exactly
//! that chain, and the alias's dated forward/refuse contract.

#[path = "viewer_fixture.rs"]
mod fixture;

use chrono::NaiveDate;
use epigraph_mcp::tools::provenance::get_provenance;
use epigraph_mcp::tools::provenance_chain::{
    chain_alias_forward, chain_alias_verdict, chain_response, get_provenance_chain_alias,
    retired_refusal, AliasVerdict, GET_PROVENANCE_CHAIN_REFUSES_FROM,
};
use epigraph_mcp::tools::viewer::request_viewer;
use epigraph_mcp::types::{GetProvenanceChainParams, GetProvenanceParams};
use rmcp::model::{CallToolResult, ErrorCode};
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

fn build_test_server(pool: PgPool) -> epigraph_mcp::EpiGraphMcpFull {
    use epigraph_crypto::AgentSigner;
    use epigraph_mcp::embed::McpEmbedder;
    use epigraph_mcp::EpiGraphMcpFull;
    let signer = AgentSigner::from_bytes(&[0u8; 32]).expect("signer");
    let embedder = McpEmbedder::new(pool.clone(), None);
    {
        // Every deployed server carries a ScopedPool; content reads refuse
        // without one (`EpiGraphMcpFull::read_as`). Lazy, on this fixture's
        // own connect options.
        let scoped = epigraph_db::ScopedPool::connect_lazy_for_tests(
            (*pool.connect_options()).clone(),
            epigraph_db::SessionGucMode::Session,
        );
        EpiGraphMcpFull::new(pool, signer, embedder, /*read_only=*/ false).with_scoped_pool(scoped)
    }
}

async fn seed_agent(pool: &PgPool) -> Uuid {
    sqlx::query_scalar::<_, Uuid>(
        "INSERT INTO agents (public_key, display_name, agent_type, labels)
         VALUES (sha256(gen_random_uuid()::text::bytea), 'test-provchain-mcp', 'system', ARRAY['test'])
         RETURNING id",
    )
    .fetch_one(pool).await.expect("seed agent")
}

async fn seed_claim(pool: &PgPool, agent: Uuid, content: &str) -> Uuid {
    sqlx::query_scalar::<_, Uuid>(
        "INSERT INTO claims (content, content_hash, truth_value, agent_id, is_current)
         VALUES ($1, sha256($1::bytea), 0.7, $2, true) RETURNING id",
    )
    .bind(content)
    .bind(agent)
    .fetch_one(pool)
    .await
    .expect("seed claim")
}

async fn seed_edge(pool: &PgPool, source: Uuid, target: Uuid, rel: &str) {
    sqlx::query(
        "INSERT INTO edges (source_id, target_id, source_type, target_type, relationship)
         VALUES ($1, $2, 'claim', 'claim', $3)",
    )
    .bind(source)
    .bind(target)
    .bind(rel)
    .execute(pool)
    .await
    .expect("seed edge");
}

/// End-to-end: a chain mixing an INCOMING `supports` hop with an OUTGOING
/// `supersedes` hop must come back through the tool in evidence-first order.
/// This is the shape that breaks if the frontier is wired single-direction.
#[sqlx::test(migrations = "../../migrations")]
async fn tool_returns_mixed_direction_chain_in_topological_order(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let agent = seed_agent(&pool).await;
    let root = seed_claim(&pool, agent, "final conclusion").await;
    let evidence = seed_claim(&pool, agent, "supporting evidence").await;
    let predecessor = seed_claim(&pool, agent, "earlier version").await;

    seed_edge(&pool, evidence, root, "supports").await; // incoming
    seed_edge(&pool, root, predecessor, "supersedes").await; // outgoing

    let server = build_test_server(pool);
    let out = chain_response(
        &server,
        &viewer,
        GetProvenanceChainParams {
            claim_id: root.to_string(),
            max_depth: Some(4),
            relationships: None,
            include_retired: None,
        },
    )
    .await
    .expect("tool call ok");

    let text = out
        .content
        .iter()
        .find_map(|c| c.as_text().map(|t| t.text.clone()))
        .expect("text content");
    let json: serde_json::Value = serde_json::from_str(&text).expect("parse JSON");

    assert_eq!(json["root"], serde_json::json!(root.to_string()));
    let nodes = json["nodes"].as_array().expect("nodes array");
    assert_eq!(
        nodes.len(),
        3,
        "root + supports ancestor + supersedes ancestor"
    );

    let order: Vec<String> = nodes
        .iter()
        .map(|n| n["id"].as_str().unwrap().to_string())
        .collect();
    let idx = |id: Uuid| order.iter().position(|x| *x == id.to_string()).unwrap();
    assert!(
        idx(root) == order.len() - 1,
        "the conclusion must sort LAST: {order:?}"
    );
    assert!(
        idx(evidence) < idx(root) && idx(predecessor) < idx(root),
        "both ancestors precede the conclusion"
    );

    assert_eq!(json["truncated"], serde_json::json!(false));
    assert!(json["cycles"].as_array().unwrap().is_empty());
    assert_eq!(json["edges"].as_array().unwrap().len(), 2);
}

/// The `relationships` filter narrows the walk: restricting to `supports`
/// must drop the supersedes ancestor.
#[sqlx::test(migrations = "../../migrations")]
async fn relationships_filter_narrows_the_walk(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let agent = seed_agent(&pool).await;
    let root = seed_claim(&pool, agent, "conclusion b").await;
    let evidence = seed_claim(&pool, agent, "evidence b").await;
    let predecessor = seed_claim(&pool, agent, "predecessor b").await;
    seed_edge(&pool, evidence, root, "supports").await;
    seed_edge(&pool, root, predecessor, "supersedes").await;

    let server = build_test_server(pool);
    let out = chain_response(
        &server,
        &viewer,
        GetProvenanceChainParams {
            claim_id: root.to_string(),
            max_depth: Some(4),
            relationships: Some(vec!["supports".to_string()]),
            include_retired: None,
        },
    )
    .await
    .expect("tool call ok");

    let text = out
        .content
        .iter()
        .find_map(|c| c.as_text().map(|t| t.text.clone()))
        .unwrap();
    let json: serde_json::Value = serde_json::from_str(&text).unwrap();
    let ids: Vec<String> = json["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n["id"].as_str().unwrap().to_string())
        .collect();

    assert!(
        ids.contains(&evidence.to_string()),
        "supports ancestor kept"
    );
    assert!(
        !ids.contains(&predecessor.to_string()),
        "supersedes ancestor dropped when the filter excludes it"
    );
}

/// A bad UUID is a parameter error, not a 500.
#[sqlx::test(migrations = "../../migrations")]
async fn invalid_uuid_is_rejected(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = build_test_server(pool);
    let err = chain_response(
        &server,
        &viewer,
        GetProvenanceChainParams {
            claim_id: "not-a-uuid".to_string(),
            max_depth: None,
            relationships: None,
            include_retired: None,
        },
    )
    .await
    .expect_err("invalid uuid must be rejected");
    let msg = format!("{err:?}");
    assert!(
        msg.to_lowercase().contains("uuid") || msg.to_lowercase().contains("invalid"),
        "{msg}"
    );
}

// ── get_provenance shape=chain and the dated alias (backlog 20e616ce) ──

fn json_of(out: &CallToolResult) -> Value {
    let text = out
        .content
        .iter()
        .find_map(|c| c.as_text().map(|t| t.text.clone()))
        .expect("text content");
    serde_json::from_str(&text).expect("parse JSON")
}

/// `edges` is collected from a set, so its order is not stable across two
/// calls; every other field is ordered by the walk.
fn edges_sorted(mut v: Value) -> Value {
    if let Some(edges) = v["edges"].as_array_mut() {
        edges.sort_by_key(|e| e.to_string());
    }
    v
}

fn provenance(
    claim_id: Uuid,
    shape: Option<&str>,
    rels: Option<Vec<String>>,
) -> GetProvenanceParams {
    GetProvenanceParams {
        claim_id: claim_id.to_string(),
        shape: shape.map(str::to_string),
        max_depth: None,
        relationships: rels,
        include_retired: None,
        max_nodes: None,
        max_content_chars: None,
        max_output_chars: None,
    }
}

fn chain_params(claim_id: Uuid, rels: Option<Vec<String>>) -> GetProvenanceChainParams {
    GetProvenanceChainParams {
        claim_id: claim_id.to_string(),
        max_depth: None,
        relationships: rels,
        include_retired: None,
    }
}

/// Seed root <-supports- evidence, root -supersedes-> predecessor, and
/// root <-corroborates- corroborator (an edge the bundle does not walk).
async fn seed_mixed_chain(pool: &PgPool) -> (Uuid, Uuid, Uuid, Uuid) {
    let agent = seed_agent(pool).await;
    let root = seed_claim(pool, agent, "shape conclusion").await;
    let evidence = seed_claim(pool, agent, "shape evidence").await;
    let predecessor = seed_claim(pool, agent, "shape predecessor").await;
    let corroborator = seed_claim(pool, agent, "shape corroborator").await;
    seed_edge(pool, evidence, root, "supports").await;
    seed_edge(pool, root, predecessor, "supersedes").await;
    seed_edge(pool, corroborator, root, "corroborates").await;
    (root, evidence, predecessor, corroborator)
}

/// `get_provenance` with shape=chain returns the chain walk's response,
/// field for field, and not the bundle: defaults (depth 4, every
/// relationship) and a relationships filter both pass through.
#[sqlx::test(migrations = "../../migrations")]
async fn get_provenance_shape_chain_returns_the_chain_walk(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let (root, evidence, predecessor, corroborator) = seed_mixed_chain(&pool).await;
    let server = build_test_server(pool);

    let via_shape = json_of(
        &get_provenance(&server, &viewer, provenance(root, Some("chain"), None))
            .await
            .expect("shape=chain ok"),
    );
    let via_chain = json_of(
        &chain_response(&server, &viewer, chain_params(root, None))
            .await
            .expect("chain ok"),
    );
    assert_eq!(edges_sorted(via_shape.clone()), edges_sorted(via_chain));
    assert_eq!(via_shape["root"], json!(root.to_string()));
    assert!(
        via_shape.get("entities").is_none(),
        "not the bundle: {via_shape}"
    );
    let ids: Vec<&str> = via_shape["nodes"]
        .as_array()
        .expect("nodes")
        .iter()
        .map(|n| n["id"].as_str().unwrap())
        .collect();
    for id in [root, evidence, predecessor, corroborator] {
        assert!(ids.contains(&id.to_string().as_str()), "{id} in {ids:?}");
    }
    assert_eq!(ids.last().copied(), Some(root.to_string().as_str()));

    let rels = Some(vec!["supports".to_string()]);
    let filtered = json_of(
        &get_provenance(
            &server,
            &viewer,
            provenance(root, Some("chain"), rels.clone()),
        )
        .await
        .expect("filtered shape=chain ok"),
    );
    let filtered_chain = json_of(
        &chain_response(&server, &viewer, chain_params(root, rels))
            .await
            .expect("filtered chain ok"),
    );
    assert_eq!(edges_sorted(filtered.clone()), edges_sorted(filtered_chain));
    assert_eq!(filtered["nodes"].as_array().unwrap().len(), 2, "{filtered}");
}

/// An unknown shape, and relationships with the bundle, are parameter
/// errors raised before any read.
#[sqlx::test(migrations = "../../migrations")]
async fn get_provenance_refuses_an_unknown_shape_and_relationships_with_bundle(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let (root, ..) = seed_mixed_chain(&pool).await;
    let server = build_test_server(pool);

    let err = get_provenance(&server, &viewer, provenance(root, Some("graph"), None))
        .await
        .expect_err("unknown shape refused");
    assert_eq!(err.code, ErrorCode::INVALID_PARAMS, "{err:?}");
    assert!(err.message.contains("shape"), "{err:?}");

    for shape in [None, Some("bundle")] {
        let err = get_provenance(
            &server,
            &viewer,
            provenance(root, shape, Some(vec!["supports".to_string()])),
        )
        .await
        .expect_err("relationships with bundle refused");
        assert_eq!(err.code, ErrorCode::INVALID_PARAMS, "{shape:?}: {err:?}");
        assert!(err.message.contains("relationships"), "{err:?}");
    }

    // The bundle is still the default.
    let bundle = json_of(
        &get_provenance(&server, &viewer, provenance(root, None, None))
            .await
            .expect("bundle ok"),
    );
    assert!(bundle.get("entities").is_some(), "{bundle}");
}

/// While it forwards, the alias returns the chain shape plus a `deprecated`
/// notice naming the replacement and the refusal date.
#[sqlx::test(migrations = "../../migrations")]
async fn the_alias_forwards_the_chain_with_a_deprecated_notice(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let (root, ..) = seed_mixed_chain(&pool).await;
    let server = build_test_server(pool);

    let mut alias = json_of(
        &chain_alias_forward(&server, &viewer, chain_params(root, None))
            .await
            .expect("alias ok"),
    );
    assert_eq!(
        alias["deprecated"],
        json!({"use": "get_provenance with shape=\"chain\"", "refuses_from": "2027-01-31"})
    );
    alias.as_object_mut().unwrap().remove("deprecated");
    let shaped = json_of(
        &get_provenance(&server, &viewer, provenance(root, Some("chain"), None))
            .await
            .expect("shape=chain ok"),
    );
    assert!(shaped.get("deprecated").is_none(), "{shaped}");
    assert_eq!(edges_sorted(alias), edges_sorted(shaped));
}

#[test]
fn the_alias_forwards_on_2027_01_30_and_refuses_from_2027_01_31() {
    let day = |y, m, d| NaiveDate::from_ymd_opt(y, m, d).unwrap();
    assert_eq!(GET_PROVENANCE_CHAIN_REFUSES_FROM, day(2027, 1, 31));
    assert_eq!(chain_alias_verdict(day(2027, 1, 30)), AliasVerdict::Forward);
    assert_eq!(chain_alias_verdict(day(2027, 1, 31)), AliasVerdict::Refuse);
    assert_eq!(chain_alias_verdict(day(2027, 2, 1)), AliasVerdict::Refuse);
}

#[test]
fn the_retired_refusal_is_a_non_retryable_caller_error_naming_the_replacement() {
    let err = retired_refusal();
    assert_eq!(err.code, ErrorCode::INVALID_REQUEST, "{err:?}");
    assert_eq!(
        err.data,
        Some(json!({
            "status": "retired",
            "surface": "get_provenance_chain",
            "replacement": "get_provenance shape=chain",
            "retryable": false,
        }))
    );
}

fn description(name: &str) -> String {
    epigraph_mcp::EpiGraphMcpFull::all_tools_json()
        .as_array()
        .expect("all_tools_json returns an array")
        .iter()
        .find(|t| t["name"] == name)
        .and_then(|t| t["description"].as_str())
        .unwrap_or_else(|| panic!("{name} is registered with a description"))
        .to_string()
}

#[test]
fn the_descriptions_name_the_chain_shape_and_the_deprecation() {
    let alias = description("get_provenance_chain");
    assert!(
        alias.starts_with(
            "DEPRECATED: use get_provenance with shape=\"chain\"; refuses from 2027-01-31."
        ),
        "{alias}"
    );
    let shaped = description("get_provenance");
    assert!(shaped.contains("shape=\"chain\""), "{shaped}");
}

/// Regression pin: both names stay read-scoped over HTTP.
#[test]
fn both_names_require_claims_read() {
    for tool in ["get_provenance", "get_provenance_chain"] {
        assert_eq!(
            epigraph_mcp::scope_map::required_scope(tool),
            Some("claims:read"),
            "{tool}"
        );
    }
}

/// `max_depth` reaches the chain walk through `get_provenance`: on
/// far -supports-> mid -supports-> root, depth 1 stops at `mid` and reports
/// `truncated`, while the default depth (4) reaches `far`.
#[sqlx::test(migrations = "../../migrations")]
async fn get_provenance_shape_chain_honours_max_depth(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let agent = seed_agent(&pool).await;
    let root = seed_claim(&pool, agent, "depth conclusion").await;
    let mid = seed_claim(&pool, agent, "depth intermediate").await;
    let far = seed_claim(&pool, agent, "depth far evidence").await;
    seed_edge(&pool, mid, root, "supports").await;
    seed_edge(&pool, far, mid, "supports").await;
    let server = build_test_server(pool);

    let node_ids = |v: &Value| -> Vec<String> {
        v["nodes"]
            .as_array()
            .expect("nodes")
            .iter()
            .map(|n| n["id"].as_str().unwrap().to_string())
            .collect()
    };

    let deep = json_of(
        &get_provenance(&server, &viewer, provenance(root, Some("chain"), None))
            .await
            .expect("default depth ok"),
    );
    assert!(
        node_ids(&deep).contains(&far.to_string()),
        "CALIBRATION: the default depth reaches the far node: {deep}"
    );

    let shallow = json_of(
        &get_provenance(
            &server,
            &viewer,
            GetProvenanceParams {
                max_depth: Some(1),
                ..provenance(root, Some("chain"), None)
            },
        )
        .await
        .expect("depth 1 ok"),
    );
    let ids = node_ids(&shallow);
    assert!(ids.contains(&mid.to_string()), "{shallow}");
    assert!(
        !ids.contains(&far.to_string()),
        "depth 1 stops at mid: {shallow}"
    );
    assert_eq!(shallow["truncated"], json!(true), "{shallow}");
}

/// The served alias on its last forwarding day (stdio caller): the chain
/// with the `deprecated` notice, equal to shape=chain apart from it.
#[sqlx::test(migrations = "../../migrations")]
async fn the_served_alias_forwards_with_the_notice_on_2027_01_30(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let (root, ..) = seed_mixed_chain(&pool).await;
    let server = build_test_server(pool);
    let last_day = NaiveDate::from_ymd_opt(2027, 1, 30).unwrap();

    let mut alias = json_of(
        &get_provenance_chain_alias(
            &server,
            last_day,
            request_viewer(&server, None),
            chain_params(root, None),
        )
        .await
        .expect("the alias forwards on 2027-01-30"),
    );
    assert_eq!(
        alias["deprecated"],
        json!({"use": "get_provenance with shape=\"chain\"", "refuses_from": "2027-01-31"}),
        "{alias}"
    );
    alias.as_object_mut().unwrap().remove("deprecated");
    let shaped = json_of(
        &get_provenance(&server, &viewer, provenance(root, Some("chain"), None))
            .await
            .expect("shape=chain ok"),
    );
    assert_eq!(edges_sorted(alias), edges_sorted(shaped));
}

/// The served alias from the retirement date refuses before it resolves the
/// caller: a token with no agent principal, which resolution would refuse
/// with its own -32600, still gets the retired refusal.
#[sqlx::test(migrations = "../../migrations")]
async fn the_served_alias_refuses_from_2027_01_31_before_resolving_the_caller(pool: PgPool) {
    let (root, ..) = seed_mixed_chain(&pool).await;
    let server = build_test_server(pool);
    let unresolvable = epigraph_auth::AuthContext {
        client_id: Uuid::new_v4(),
        agent_id: None,
        owner_id: None,
        client_type: epigraph_auth::ClientType::Human,
        scopes: vec!["claims:read".to_string()],
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    };
    let retired = NaiveDate::from_ymd_opt(2027, 1, 31).unwrap();

    let before = get_provenance_chain_alias(
        &server,
        retired.pred_opt().unwrap(),
        request_viewer(&server, Some(&unresolvable)),
        chain_params(root, None),
    )
    .await
    .expect_err("CALIBRATION: the day before, this caller fails to resolve");
    assert!(before.data.is_none(), "CALIBRATION: {before:?}");

    for (today, caller) in [(retired, Some(&unresolvable)), (retired, None)] {
        let err = get_provenance_chain_alias(
            &server,
            today,
            request_viewer(&server, caller),
            chain_params(root, None),
        )
        .await
        .expect_err("retired");
        assert_eq!(err.code, ErrorCode::INVALID_REQUEST, "{err:?}");
        let data = err.data.as_ref().expect("retired data");
        assert_eq!(data["status"], json!("retired"), "{err:?}");
        assert_eq!(
            data["replacement"],
            json!("get_provenance shape=chain"),
            "{err:?}"
        );
    }
}

/// Both shapes leave out a retired link and what lies past it, and
/// `include_retired` returns them marked.
#[sqlx::test(migrations = "../../migrations")]
async fn a_retired_link_is_served_only_on_request_and_marked(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let agent = seed_agent(&pool).await;
    let root = seed_claim(&pool, agent, "retired: conclusion").await;
    let live = seed_claim(&pool, agent, "retired: live support").await;
    let past = seed_claim(&pool, agent, "retired: withdrawn support").await;
    seed_edge(&pool, live, root, "supports").await;
    seed_edge(&pool, past, root, "supports").await;
    sqlx::query("UPDATE edges SET valid_to = now() - interval '1 second' WHERE source_id = $1")
        .bind(past)
        .execute(&pool)
        .await
        .expect("retire the link");
    let server = build_test_server(pool);
    for include in [None, Some(false), Some(true)] {
        let ask = |shape: Option<&str>| GetProvenanceParams {
            include_retired: include,
            ..provenance(root, shape, None)
        };
        let shown = include == Some(true);
        let chain = json_of(
            &get_provenance(&server, &viewer, ask(Some("chain")))
                .await
                .expect("chain"),
        );
        let mut edges: Vec<(String, Option<bool>)> = chain["edges"]
            .as_array()
            .expect("edges")
            .iter()
            .map(|e| {
                (
                    e["source"].as_str().unwrap().to_string(),
                    e.get("retired").map(|r| r.as_bool().unwrap()),
                )
            })
            .collect();
        edges.sort();
        let mut want = vec![(live.to_string(), None)];
        if shown {
            want.push((past.to_string(), Some(true)));
        }
        want.sort();
        assert_eq!(edges, want, "{include:?}");

        let bundle = json_of(
            &get_provenance(&server, &viewer, ask(None))
                .await
                .expect("bundle"),
        );
        let entity = bundle["entities"]
            .as_array()
            .expect("entities")
            .iter()
            .find(|e| e["@id"] == json!(format!("claim:{root}")))
            .expect("the target");
        assert_eq!(
            entity["parent_ids"].as_array().unwrap().len(),
            if shown { 2 } else { 1 }
        );
        assert_eq!(
            entity.get("retired_parent_ids"),
            shown.then_some(&json!([format!("claim:{past}")])),
            "{include:?}"
        );
    }
}
