//! The `space` parameter of `recall`, `recall_with_context`, `list_themes`,
//! `get_theme` and `find_workflow` (backlog e54da21d).
//!
//! The corpus gives two claims OPPOSITE ranks in the default space
//! (`claims.embedding`) and in a second one (`claim_embeddings`), so a reader
//! that ignored the parameter, or read the wrong store, returns the wrong
//! order. The second space has 8 dimensions, so a query vector of one space
//! reaching the other's store is a pgvector error, not a plausible answer.
//!
//! Every reader runs as `epigraph_app` through a `ScopedPool`, as in `main.rs`;
//! the superuser `pool` only seeds.

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;

use std::sync::Arc;

use async_trait::async_trait;
use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_embeddings::service::{EmbeddingService, TokenUsage};
use epigraph_embeddings::EmbeddingError;
use epigraph_mcp::embed::McpEmbedder;
use epigraph_mcp::tools::memory::recall;
use epigraph_mcp::tools::recall::recall_with_context;
use epigraph_mcp::tools::themes::{get_theme, list_themes};
use epigraph_mcp::tools::workflows::{find_workflow, store_workflow};
use epigraph_mcp::{EpiGraphMcpFull, SpaceEmbedder};
use rmcp::model::{CallToolResult, ContentBlock};
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

const SPACE: &str = "local-8";
const DEFAULT: &str = "openai-3-small-1536";
/// Shares no word with any seeded content, so only a vector can match.
const QUERY: &str = "zzqx vlorp";

/// Embeds every text to axis 0 of its dimension.
struct AxisZero(usize);

#[async_trait]
impl EmbeddingService for AxisZero {
    async fn generate(&self, _: &str) -> Result<Vec<f32>, EmbeddingError> {
        let mut v = vec![0.0; self.0];
        v[0] = 1.0;
        Ok(v)
    }
    async fn batch_generate(&self, texts: &[&str]) -> Result<Vec<Vec<f32>>, EmbeddingError> {
        let mut out = Vec::new();
        for t in texts {
            out.push(self.generate(t).await?);
        }
        Ok(out)
    }
    fn dimension(&self) -> usize {
        self.0
    }
    fn token_usage(&self) -> TokenUsage {
        TokenUsage::default()
    }
    fn reset_token_usage(&self) {}
    async fn health_check(&self) -> Result<(), EmbeddingError> {
        Ok(())
    }
}

/// A provider that is up but fails on every query.
struct Failing;

#[async_trait]
impl EmbeddingService for Failing {
    async fn generate(&self, _: &str) -> Result<Vec<f32>, EmbeddingError> {
        Err(EmbeddingError::ConfigError("down".into()))
    }
    async fn batch_generate(&self, _: &[&str]) -> Result<Vec<Vec<f32>>, EmbeddingError> {
        Err(EmbeddingError::ConfigError("down".into()))
    }
    fn dimension(&self) -> usize {
        8
    }
    fn token_usage(&self) -> TokenUsage {
        TokenUsage::default()
    }
    fn reset_token_usage(&self) {}
    async fn health_check(&self) -> Result<(), EmbeddingError> {
        Ok(())
    }
}

/// A unit vector of `dim` whose cosine to axis 0 is `cos`; the rest of its
/// weight is on `axis`.
fn vector(dim: usize, cos: f64, axis: usize) -> String {
    let mut v = vec![0.0; dim];
    v[0] = cos;
    v[axis] = (1.0 - cos * cos).sqrt();
    let parts: Vec<String> = v.iter().map(f64::to_string).collect();
    format!("[{}]", parts.join(","))
}

/// A server on the application role with no embedder for any space.
async fn bare_server(pool: &PgPool) -> EpiGraphMcpFull {
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let plain = scoped.inner().clone();
    let signer = epigraph_crypto::AgentSigner::from_bytes(&[0x5eu8; 32]).expect("signer");
    let embedder = McpEmbedder::new(plain.clone(), None).with_scoped_pool(scoped.clone());
    EpiGraphMcpFull::new(plain, signer, embedder, false).with_scoped_pool(scoped)
}

/// The embedder [`register_space`] expects of `space`: axis 0 of `dimension`.
fn embedder_for(space: &str, dimension: usize) -> SpaceEmbedder {
    SpaceEmbedder {
        space: space.into(),
        model: "test-model".into(),
        weights_hash: Some("test-weights".into()),
        service: Arc::new(AxisZero(dimension)),
    }
}

async fn space_server(pool: &PgPool) -> EpiGraphMcpFull {
    bare_server(pool)
        .await
        .with_space_embedder(embedder_for(SPACE, 8))
}

async fn register_space(pool: &PgPool, name: &str, dimension: i32) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO embedding_spaces (id, name, provider, model, dimension, weights_hash) \
         VALUES (gen_random_uuid(), $1, 'local', 'test-model', $2, 'test-weights') RETURNING id",
    )
    .bind(name)
    .bind(dimension)
    .fetch_one(pool)
    .await
    .expect("register space")
}

async fn store_in(pool: &PgPool, space: Uuid, claim: Uuid, vec: &str) {
    sqlx::query(
        "INSERT INTO claim_embeddings (claim_id, space_id, vector) VALUES ($1, $2, $3::vector)",
    )
    .bind(claim)
    .bind(space)
    .bind(vec)
    .execute(pool)
    .await
    .expect("store vector");
}

struct Corpus {
    space: Uuid,
    member: Uuid,
    stranger: Uuid,
    theme: Uuid,
    /// Ranks first in the space, second in the default.
    space_first: Uuid,
    /// Ranks first in the default, second in the space.
    default_first: Uuid,
    /// Has a vector in the default space only.
    default_only: Uuid,
    /// Private to `member`'s group; has a vector in the space only.
    private: Uuid,
}

async fn seed(pool: &PgPool) -> Corpus {
    let space = register_space(pool, SPACE, 8).await;
    let (member, group) = fixture::seed_agent_with_group(pool, "space-member").await;
    let (stranger, _) = fixture::seed_agent_with_group(pool, "space-stranger").await;

    let space_first = fixture::seed_public_claim(pool, member, "granite outcrop").await;
    fixture::set_claim_embedding(pool, space_first, &vector(1536, 0.6, 1)).await;
    store_in(pool, space, space_first, &vector(8, 0.95, 1)).await;

    let default_first = fixture::seed_public_claim(pool, member, "basalt column").await;
    fixture::set_claim_embedding(pool, default_first, &vector(1536, 0.95, 2)).await;
    store_in(pool, space, default_first, &vector(8, 0.6, 2)).await;

    let default_only = fixture::seed_public_claim(pool, member, "marble slab").await;
    fixture::set_claim_embedding(pool, default_only, &vector(1536, 0.8, 3)).await;

    let private = fixture::seed_group_claim(pool, member, group, "obsidian flake").await;
    store_in(pool, space, private, &vector(8, 0.8, 3)).await;

    let theme: Uuid = sqlx::query_scalar(
        "INSERT INTO claim_themes (label, description, claim_count, centroid) \
         VALUES ('rocks', 'seeded', 4, $1::vector) RETURNING id",
    )
    .bind(vector(1536, 0.9, 4))
    .fetch_one(pool)
    .await
    .expect("theme");
    sqlx::query("UPDATE claims SET theme_id = $1 WHERE id = ANY($2)")
        .bind(theme)
        .bind(vec![space_first, default_first, default_only, private])
        .execute(pool)
        .await
        .expect("assign theme");

    Corpus {
        space,
        member,
        stranger,
        theme,
        space_first,
        default_first,
        default_only,
        private,
    }
}

async fn viewer_of(pool: &PgPool, agent: Uuid) -> Viewer {
    Viewer::resolve(pool, agent).await.expect("viewer")
}

fn text_of(result: &CallToolResult) -> String {
    match result.content.first().expect("content") {
        ContentBlock::Text(t) => t.text.clone(),
        other => panic!("expected text, got {other:?}"),
    }
}

fn json_of(result: &CallToolResult) -> Value {
    serde_json::from_str(&text_of(result)).expect("json")
}

fn params<T: serde::de::DeserializeOwned>(v: Value) -> T {
    serde_json::from_value(v).expect("params")
}

/// The ids under `key` in `results`, in rank order.
fn ranked(body: &Value, key: &str) -> Vec<Uuid> {
    body["results"]
        .as_array()
        .unwrap_or_else(|| panic!("a results array: {body}"))
        .iter()
        .map(|r| r[key].as_str().expect("id").parse().expect("uuid"))
        .collect()
}

/// `body` without the one field that is fresh per call.
fn without_event_id(mut body: Value) -> Value {
    body.as_object_mut()
        .expect("object")
        .remove("recall_event_id");
    body
}

async fn last_audit_params(pool: &PgPool, tool: &str) -> Value {
    for _ in 0..100 {
        let row: Option<Value> = sqlx::query_scalar(
            "SELECT params FROM recall_events WHERE tool = $1 ORDER BY created_at DESC LIMIT 1",
        )
        .bind(tool)
        .fetch_optional(pool)
        .await
        .expect("audit row");
        if let Some(row) = row {
            return row;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("{tool} wrote no audit row");
}

#[sqlx::test(migrations = "../../migrations")]
async fn recall_searches_the_named_space_and_hides_another_groups_claim(pool: PgPool) {
    let c = seed(&pool).await;
    let server = space_server(&pool).await;
    for (who, agent, expected) in [
        (
            "member",
            c.member,
            vec![c.space_first, c.private, c.default_first],
        ),
        ("stranger", c.stranger, vec![c.space_first, c.default_first]),
    ] {
        let viewer = viewer_of(&pool, agent).await;
        let body = json_of(
            &recall(
                &server,
                &viewer,
                params(json!({"query": QUERY, "min_truth": 0.0, "space": SPACE})),
            )
            .await
            .expect("recall"),
        );
        assert_eq!(ranked(&body, "claim_id"), expected, "{who}: {body}");
        assert_eq!(body["space"], SPACE, "{who}");
    }
    assert_eq!(last_audit_params(&pool, "recall").await["space"], SPACE);

    // The default space ranks the same claims the other way round.
    let viewer = viewer_of(&pool, c.stranger).await;
    let body = json_of(
        &epigraph_mcp::tools::memory::__test_only::recall_with_pgvec(
            &server,
            &viewer,
            params(json!({"query": QUERY, "min_truth": 0.0})),
            Some(vector(1536, 1.0, 1)),
        )
        .await
        .expect("default recall"),
    );
    assert_eq!(
        ranked(&body, "claim_id"),
        vec![c.default_first, c.default_only, c.space_first],
        "{body}"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn recall_with_context_searches_the_named_space(pool: PgPool) {
    let c = seed(&pool).await;
    let server = space_server(&pool).await;
    for (who, agent, expected) in [
        (
            "member",
            c.member,
            vec![c.space_first, c.private, c.default_first],
        ),
        ("stranger", c.stranger, vec![c.space_first, c.default_first]),
    ] {
        let viewer = viewer_of(&pool, agent).await;
        let body = json_of(
            &recall_with_context(
                &server,
                &viewer,
                params(json!({"query": QUERY, "min_truth": 0.0, "space": SPACE})),
            )
            .await
            .expect("recall_with_context"),
        );
        assert_eq!(ranked(&body, "paragraph_id"), expected, "{who}: {body}");
        assert_eq!(body["space"], SPACE, "{who}");
        assert_eq!(body["centroid_dim_used"], 8, "{who}");
    }
    assert_eq!(
        last_audit_params(&pool, "recall_with_context").await["space"],
        SPACE
    );
}

/// Two claims that are the same vector in the space and orthogonal beyond the
/// query axis in the default: only distances measured in the space drop one.
#[sqlx::test(migrations = "../../migrations")]
async fn both_recalls_measure_diversity_in_the_named_space(pool: PgPool) {
    let c = seed(&pool).await;
    let twin = fixture::seed_public_claim(&pool, c.member, "gneiss boulder").await;
    fixture::set_claim_embedding(&pool, twin, &vector(1536, 0.0, 7)).await;
    store_in(&pool, c.space, twin, &vector(8, 0.95, 1)).await;
    let server = space_server(&pool).await;
    let viewer = viewer_of(&pool, c.stranger).await;

    for radius in [None, Some(0.05)] {
        let p = json!({
            "query": QUERY, "min_truth": 0.0, "space": SPACE, "diversity_radius": radius,
        });
        let flat = json_of(
            &recall(&server, &viewer, params(p.clone()))
                .await
                .expect("recall"),
        );
        let context = json_of(
            &recall_with_context(&server, &viewer, params(p))
                .await
                .expect("recall_with_context"),
        );
        for ids in [ranked(&flat, "claim_id"), ranked(&context, "paragraph_id")] {
            assert!(ids.contains(&c.default_first), "{radius:?}: {ids:?}");
            let twins = [twin, c.space_first];
            let kept = twins.iter().filter(|t| ids.contains(t)).count();
            let expected = if radius.is_some() { 1 } else { 2 };
            assert_eq!(kept, expected, "{radius:?}: {ids:?}");
        }
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn theme_readers_report_the_named_space(pool: PgPool) {
    let c = seed(&pool).await;
    let server = space_server(&pool).await;
    for (who, agent, members, in_space) in
        [("member", c.member, 4, 3), ("stranger", c.stranger, 3, 2)]
    {
        let viewer = viewer_of(&pool, agent).await;
        let body = json_of(
            &list_themes(&server, &viewer, params(json!({"space": SPACE})))
                .await
                .expect("list_themes"),
        );
        assert_eq!(body["space"], SPACE, "{who}");
        let theme = &body["themes"][0];
        assert_eq!(theme["member_count"], members, "{who}: {body}");
        assert_eq!(theme["space_member_count"], in_space, "{who}: {body}");
        assert!(theme["centroid_dim"].is_null(), "{who}: {body}");

        let body = json_of(
            &get_theme(
                &server,
                &viewer,
                params(json!({"theme_id": c.theme, "space": SPACE})),
            )
            .await
            .expect("get_theme"),
        );
        assert_eq!(body["space"], SPACE, "{who}");
        assert_eq!(body["theme"]["space_member_count"], in_space, "{who}");
        assert!(body["theme"]["centroid_dim"].is_null(), "{who}: {body}");
        let flags = body["members"].as_array().expect("members");
        assert_eq!(flags.len(), members, "{who}: {body}");
        for m in flags {
            let has = m["claim_id"] != json!(c.default_only);
            assert_eq!(m["in_space"], has, "{who}: {m}");
        }
    }
}

async fn stored_workflow(server: &EpiGraphMcpFull, viewer: &Viewer, goal: &str) -> Uuid {
    let tenancy = common::stdio_public_tenancy(server).await;
    let result = store_workflow(
        server,
        viewer,
        epigraph_mcp::types::StoreWorkflowParams {
            force_new: None,
            tenancy: Some(tenancy),
            goal: goal.to_string(),
            steps: vec![format!("{goal}: first step")],
            prerequisites: None,
            expected_outcome: None,
            confidence: None,
            tags: None,
        },
        None,
    )
    .await
    .expect("store_workflow");
    common::parse_uuid_field(&common::first_text(&result), "workflow_id")
}

#[sqlx::test(migrations = "../../migrations")]
async fn find_workflow_ranks_by_the_thesis_in_the_named_space(pool: PgPool) {
    let c = seed(&pool).await;
    let writer = common::build_scoped_test_server(pool.clone(), fixture::scoped_pool(&pool).await);
    let public = fixture::public_viewer(&pool).await;
    let mut ids = Vec::new();
    for (goal, default_cos, space_cos) in [
        ("prune orchard trees", 0.95, Some(0.6)),
        ("temper steel blades", 0.6, Some(0.95)),
        ("weave willow baskets", 0.8, None),
    ] {
        let id = stored_workflow(&writer, &public, goal).await;
        sqlx::query("UPDATE workflows SET goal_embedding = $2::vector WHERE id = $1")
            .bind(id)
            .bind(vector(1536, default_cos, 5))
            .execute(&pool)
            .await
            .expect("goal embedding");
        let thesis = thesis_of(&pool, id).await;
        if let Some(cos) = space_cos {
            store_in(&pool, c.space, thesis, &vector(8, cos, 5)).await;
        }
        ids.push(id);
    }
    let found = |result: &CallToolResult| -> (Vec<Uuid>, Value) {
        let body = json_of(result);
        let ids = body
            .as_array()
            .expect("array")
            .iter()
            .map(|r| {
                r["workflow_id"]
                    .as_str()
                    .expect("id")
                    .parse()
                    .expect("uuid")
            })
            .collect();
        (ids, body)
    };

    let server = space_server(&pool).await;
    let viewer = viewer_of(&pool, c.stranger).await;
    let (in_space, body) = found(
        &find_workflow(
            &server,
            &viewer,
            params(json!({"goal": QUERY, "min_truth": 0.0, "space": SPACE})),
        )
        .await
        .expect("find_workflow"),
    );
    assert_eq!(in_space, vec![ids[1], ids[0]], "{body}");
    assert!(
        body.as_array().unwrap().iter().all(|r| r["space"] == SPACE),
        "{body}"
    );

    let mut default_bodies = Vec::new();
    for named in [None, Some(DEFAULT)] {
        let result = epigraph_mcp::tools::workflows::__test_only::find_workflow_with_pgvec(
            &server,
            &viewer,
            params(json!({"goal": QUERY, "min_truth": 0.0, "space": named})),
            Some(vector(1536, 1.0, 1)),
        )
        .await
        .expect("default find_workflow");
        let (order, body) = found(&result);
        assert_eq!(order, vec![ids[0], ids[2], ids[1]], "{body}");
        default_bodies.push(text_of(&result));
    }
    assert_eq!(default_bodies[0], default_bodies[1]);
    assert!(!default_bodies[0].contains("\"space\""));
}

/// Naming the default space is the same answer as omitting the parameter, and
/// neither says anything about spaces.
#[sqlx::test(migrations = "../../migrations")]
async fn naming_the_default_space_changes_nothing(pool: PgPool) {
    let c = seed(&pool).await;
    let server = space_server(&pool).await;
    let viewer = viewer_of(&pool, c.member).await;
    let query = vector(1536, 1.0, 1);
    let mut answers: Vec<Vec<String>> = Vec::new();
    for named in [None, Some(DEFAULT)] {
        let p = json!({"query": QUERY, "min_truth": 0.0, "space": named});
        let a = epigraph_mcp::tools::memory::__test_only::recall_with_pgvec(
            &server,
            &viewer,
            params(p.clone()),
            Some(query.clone()),
        )
        .await
        .expect("recall");
        assert_eq!(ranked(&json_of(&a), "claim_id").len(), 3);
        let b = epigraph_mcp::tools::recall::__test_only::recall_with_context_with_pgvec(
            &server,
            &viewer,
            params(p),
            1536,
            &query,
        )
        .await
        .expect("recall_with_context");
        assert_eq!(ranked(&json_of(&b), "paragraph_id").len(), 3);
        let t = list_themes(&server, &viewer, params(json!({"space": named})))
            .await
            .expect("list_themes");
        assert_eq!(json_of(&t)["themes"][0]["centroid_dim"], 1536);
        let g = get_theme(
            &server,
            &viewer,
            params(json!({"theme_id": c.theme, "space": named})),
        )
        .await
        .expect("get_theme");
        answers.push(vec![
            without_event_id(json_of(&a)).to_string(),
            without_event_id(json_of(&b)).to_string(),
            text_of(&t),
            text_of(&g),
        ]);
    }
    assert_eq!(answers[0], answers[1]);
    for answer in &answers[0] {
        assert!(!answer.contains("space"), "{answer}");
    }
    for tool in ["recall", "recall_with_context"] {
        let audit = last_audit_params(&pool, tool).await;
        assert!(audit.get("space").is_none(), "{tool}: {audit}");
    }
}

/// Every refusal names the space and none falls back to the default.
#[sqlx::test(migrations = "../../migrations")]
async fn a_space_that_cannot_be_searched_is_refused(pool: PgPool) {
    let c = seed(&pool).await;
    let retired = register_space(&pool, "old-8", 8).await;
    sqlx::query("UPDATE embedding_spaces SET retired_at = now() WHERE id = $1")
        .bind(retired)
        .execute(&pool)
        .await
        .expect("retire");
    let viewer = viewer_of(&pool, c.member).await;
    let server = space_server(&pool).await;

    for (name, says) in [
        ("no-such-space", "unknown embedding space"),
        ("old-8", "retired"),
        ("jina-v4-1024", "holds evidence vectors"),
        ("openai-3-large-3072", "offline-only"),
    ] {
        let q = json!({"query": QUERY, "space": name});
        let errors = [
            recall(&server, &viewer, params(q.clone())).await,
            recall_with_context(&server, &viewer, params(q)).await,
            list_themes(&server, &viewer, params(json!({"space": name}))).await,
            get_theme(
                &server,
                &viewer,
                params(json!({"theme_id": c.theme, "space": name})),
            )
            .await,
            find_workflow(
                &server,
                &viewer,
                params(json!({"goal": QUERY, "space": name})),
            )
            .await,
        ];
        for (i, e) in errors.into_iter().enumerate() {
            let e = e.expect_err("refused");
            assert_eq!(e.code.0, -32602, "{name} reader {i}: {e:?}");
            assert!(e.message.contains(says), "{name} reader {i}: {}", e.message);
        }
    }

    // Live, but this server has no provider for it: the readers that embed
    // refuse; the theme readers embed nothing and answer.
    let bare = bare_server(&pool).await;
    let q = json!({"query": QUERY, "space": SPACE});
    for e in [
        recall(&bare, &viewer, params(q.clone())).await,
        recall_with_context(&bare, &viewer, params(q)).await,
        find_workflow(
            &bare,
            &viewer,
            params(json!({"goal": QUERY, "space": SPACE})),
        )
        .await,
    ] {
        let e = e.expect_err("no provider");
        assert_eq!(e.code.0, -32602, "{e:?}");
        assert!(e.message.contains("no embedding provider"), "{}", e.message);
    }
    list_themes(&bare, &viewer, params(json!({"space": SPACE})))
        .await
        .expect("list_themes embeds nothing");

    // A provider that is not the space's is a server fault, not an answer. One
    // of the right dimension would otherwise rank plausibly and wrongly.
    let right = || embedder_for(SPACE, 8);
    for (differs, embedder) in [
        ("dimension", embedder_for(SPACE, 4)),
        (
            "model",
            SpaceEmbedder {
                model: "another-model".into(),
                ..right()
            },
        ),
        (
            "weights",
            SpaceEmbedder {
                weights_hash: Some("other-weights".into()),
                ..right()
            },
        ),
        (
            "weights",
            SpaceEmbedder {
                weights_hash: None,
                ..right()
            },
        ),
    ] {
        let wrong = bare_server(&pool).await.with_space_embedder(embedder);
        let e = recall(
            &wrong,
            &viewer,
            params(json!({"query": QUERY, "space": SPACE})),
        )
        .await
        .expect_err(differs);
        assert_eq!(e.code.0, -32603, "{differs}: {e:?}");
        assert!(
            e.message.contains(&format!("registered {differs}")),
            "{differs}: {}",
            e.message
        );
    }
}

/// A space's provider that fails on the query is an error in every reader that
/// embeds, although the query's words match a claim and a workflow: a page of
/// text matches labelled with the space would pass for the space's answer.
#[sqlx::test(migrations = "../../migrations")]
async fn a_failing_provider_is_an_error_in_a_named_space(pool: PgPool) {
    let c = seed(&pool).await;
    let writer = common::build_scoped_test_server(pool.clone(), fixture::scoped_pool(&pool).await);
    let public = fixture::public_viewer(&pool).await;
    stored_workflow(&writer, &public, "granite outcrop").await;
    let server = bare_server(&pool).await.with_space_embedder(SpaceEmbedder {
        service: Arc::new(Failing),
        ..embedder_for(SPACE, 8)
    });
    let viewer = viewer_of(&pool, c.stranger).await;
    let q = json!({"query": "granite outcrop", "min_truth": 0.0, "space": SPACE});
    for (reader, answer) in [
        ("recall", recall(&server, &viewer, params(q.clone())).await),
        (
            "recall_with_context",
            recall_with_context(&server, &viewer, params(q)).await,
        ),
        (
            "find_workflow",
            find_workflow(
                &server,
                &viewer,
                params(json!({"goal": "granite outcrop", "min_truth": 0.0, "space": SPACE})),
            )
            .await,
        ),
    ] {
        let e = answer.expect_err(reader);
        assert_eq!(e.code.0, -32603, "{reader}: {e:?}");
    }
}

/// The thesis claim of `workflow`.
async fn thesis_of(pool: &PgPool, workflow: Uuid) -> Uuid {
    sqlx::query_scalar(
        "SELECT c.id FROM edges e JOIN claims c ON c.id = e.target_id \
          WHERE e.source_id = $1 AND e.relationship = 'executes' \
            AND c.properties->>'kind' = 'workflow_thesis'",
    )
    .bind(workflow)
    .fetch_one(pool)
    .await
    .expect("the workflow's thesis claim")
}

/// A hierarchical search that fails in a named space is an error, even when
/// flat workflows fill the page: without it the best match is missing and
/// nothing says so. The default space keeps degrading.
#[sqlx::test(migrations = "../../migrations")]
async fn a_failed_workflow_search_in_a_named_space_is_an_error(pool: PgPool) {
    let c = seed(&pool).await;
    let writer = common::build_scoped_test_server(pool.clone(), fixture::scoped_pool(&pool).await);
    let public = fixture::public_viewer(&pool).await;
    let id = stored_workflow(&writer, &public, "temper steel blades").await;
    let thesis = thesis_of(&pool, id).await;
    store_in(&pool, c.space, thesis, &vector(8, 0.99, 5)).await;
    // Flat workflows, less alike, that fill half the page and more.
    for i in 0..3 {
        let flat = flat_workflow(&pool, c.member, &format!("flat plan {i}")).await;
        store_in(&pool, c.space, flat, &vector(8, 0.1, 3)).await;
    }
    let server = space_server(&pool).await;
    let viewer = viewer_of(&pool, c.stranger).await;
    let q = json!({"goal": QUERY, "min_truth": 0.0, "limit": 4, "space": SPACE});
    let healthy = json_of(
        &find_workflow(&server, &viewer, params(q.clone()))
            .await
            .expect("healthy"),
    );
    assert_eq!(healthy[0]["workflow_id"], json!(id), "{healthy}");
    assert_eq!(healthy.as_array().map(Vec::len), Some(4), "{healthy}");

    // A vector of another dimension, which the row guard refuses, makes the
    // thesis read fail and leaves the flat one working.
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *tx)
        .await
        .expect("triggers off");
    sqlx::query("UPDATE claim_embeddings SET vector = '[1,0]'::vector WHERE claim_id = $1")
        .bind(thesis)
        .execute(&mut *tx)
        .await
        .expect("break the vector");
    tx.commit().await.expect("commit");
    let e = find_workflow(&server, &viewer, params(q))
        .await
        .expect_err("a failed search is not an empty one");
    assert_eq!(e.code.0, -32603, "{e:?}");
}

/// A flat workflow claim with the given content.
async fn flat_workflow(pool: &PgPool, agent: Uuid, content: &str) -> Uuid {
    let id = fixture::seed_public_claim(pool, agent, content).await;
    sqlx::query("UPDATE claims SET labels = ARRAY['workflow'] WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await
        .expect("label");
    id
}

/// A space nothing is embedded in yet returns nothing, although the goal's
/// words match a workflow of each store: a text match echoed with the space
/// would pass for its answer. The default space does fall back to them.
#[sqlx::test(migrations = "../../migrations")]
async fn an_empty_named_space_returns_no_text_matches(pool: PgPool) {
    let c = seed(&pool).await;
    register_space(&pool, "empty-8", 8).await;
    let writer = common::build_scoped_test_server(pool.clone(), fixture::scoped_pool(&pool).await);
    let public = fixture::public_viewer(&pool).await;
    let goal = "temper steel blades";
    let stored = stored_workflow(&writer, &public, goal).await;
    let flat = flat_workflow(&pool, c.member, goal).await;
    let server = bare_server(&pool)
        .await
        .with_space_embedder(embedder_for("empty-8", 8));
    let viewer = viewer_of(&pool, c.stranger).await;

    let named = json_of(
        &find_workflow(
            &server,
            &viewer,
            params(json!({"goal": goal, "min_truth": 0.0, "limit": 8, "space": "empty-8"})),
        )
        .await
        .expect("an empty space is not an error"),
    );
    assert_eq!(named, json!([]));

    let default = json_of(
        &epigraph_mcp::tools::workflows::__test_only::find_workflow_with_pgvec(
            &server,
            &viewer,
            params(json!({"goal": goal, "min_truth": 0.0, "limit": 8})),
            None,
        )
        .await
        .expect("default find_workflow"),
    );
    let ids: Vec<&Value> = default
        .as_array()
        .expect("array")
        .iter()
        .map(|r| &r["workflow_id"])
        .collect();
    for id in [stored, flat] {
        assert!(ids.contains(&&json!(id)), "{id}: {default}");
    }
}

/// The search finds the workflow and the read of its steps fails: an error in
/// a named space, not a page without it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_failed_step_read_in_a_named_space_is_an_error(pool: PgPool) {
    let c = seed(&pool).await;
    let writer = common::build_scoped_test_server(pool.clone(), fixture::scoped_pool(&pool).await);
    let public = fixture::public_viewer(&pool).await;
    let id = stored_workflow(&writer, &public, "temper steel blades").await;
    let thesis = thesis_of(&pool, id).await;
    store_in(&pool, c.space, thesis, &vector(8, 0.9, 5)).await;
    let server = space_server(&pool).await;
    let viewer = viewer_of(&pool, c.stranger).await;
    let q = json!({"goal": QUERY, "min_truth": 0.0, "space": SPACE});
    let healthy = json_of(
        &find_workflow(&server, &viewer, params(q.clone()))
            .await
            .expect("healthy"),
    );
    assert_eq!(healthy[0]["workflow_id"], json!(id), "{healthy}");

    // Only the step read takes the steps' text: without one it cannot decode.
    sqlx::query("ALTER TABLE claims ALTER COLUMN content DROP NOT NULL")
        .execute(&pool)
        .await
        .expect("allow a missing text");
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *tx)
        .await
        .expect("triggers off");
    let broken = sqlx::query(
        "UPDATE claims SET content = NULL WHERE properties->>'level' = '2' \
            AND id IN (SELECT target_id FROM edges \
                        WHERE source_id = $1 AND relationship = 'executes')",
    )
    .bind(id)
    .execute(&mut *tx)
    .await
    .expect("remove the step's text");
    assert_eq!(broken.rows_affected(), 1);
    tx.commit().await.expect("commit");
    let e = find_workflow(&server, &viewer, params(q))
        .await
        .expect_err("a failed step read is not an empty page");
    assert_eq!(e.code.0, -32603, "{e:?}");
}

/// The same for a flat workflow whose claim cannot be read.
#[sqlx::test(migrations = "../../migrations")]
async fn a_failed_claim_read_in_a_named_space_is_an_error(pool: PgPool) {
    let c = seed(&pool).await;
    let flat = flat_workflow(&pool, c.member, "temper steel blades").await;
    store_in(&pool, c.space, flat, &vector(8, 0.9, 5)).await;
    let server = space_server(&pool).await;
    let viewer = viewer_of(&pool, c.stranger).await;
    let q = json!({"goal": QUERY, "min_truth": 0.0, "space": SPACE});
    let healthy = json_of(
        &find_workflow(&server, &viewer, params(q.clone()))
            .await
            .expect("healthy"),
    );
    assert_eq!(healthy[0]["workflow_id"], json!(flat), "{healthy}");

    // A truth value the claim type refuses: the row is found and not decoded.
    sqlx::query("ALTER TABLE claims DROP CONSTRAINT claims_truth_value_bounds")
        .execute(&pool)
        .await
        .expect("drop the bounds");
    sqlx::query("UPDATE claims SET truth_value = 2.0 WHERE id = $1")
        .bind(flat)
        .execute(&pool)
        .await
        .expect("break the claim");
    let e = find_workflow(&server, &viewer, params(q))
        .await
        .expect_err("an unreadable match is not a missing one");
    assert_eq!(e.code.0, -32603, "{e:?}");
}

/// The default space keeps degrading: its hierarchical search fails (a query
/// vector of the wrong length; "portable" skips the flat search, which has
/// always returned its error) and the text match still answers.
#[sqlx::test(migrations = "../../migrations")]
async fn a_failed_workflow_search_in_the_default_space_falls_back_to_text(pool: PgPool) {
    let c = seed(&pool).await;
    let writer = common::build_scoped_test_server(pool.clone(), fixture::scoped_pool(&pool).await);
    let public = fixture::public_viewer(&pool).await;
    let goal = "temper steel blades";
    let id = stored_workflow(&writer, &public, goal).await;
    sqlx::query(
        "UPDATE workflows SET goal_embedding = $2::vector, \
                metadata = metadata || '{\"portability\": \"portable\"}' WHERE id = $1",
    )
    .bind(id)
    .bind(vector(1536, 0.9, 5))
    .execute(&pool)
    .await
    .expect("goal embedding and marker");
    let server = bare_server(&pool).await;
    let viewer = viewer_of(&pool, c.stranger).await;
    for (length, by_vector) in [(1536, true), (8, false)] {
        let body = json_of(
            &epigraph_mcp::tools::workflows::__test_only::find_workflow_with_pgvec(
                &server,
                &viewer,
                params(json!({"goal": goal, "min_truth": 0.0, "portability": "portable"})),
                Some(vector(length, 1.0, 1)),
            )
            .await
            .expect("the default space degrades"),
        );
        assert_eq!(body[0]["workflow_id"], json!(id), "{length}: {body}");
        let similarity = body[0]["similarity"].as_f64().expect("similarity");
        assert_eq!(similarity > 0.0, by_vector, "{length}: {body}");
    }
}

/// Affinity is measured on default goal vectors. The space here has the
/// default's dimension, so a query vector that reached them would be compared
/// without an error and reported.
#[sqlx::test(migrations = "../../migrations")]
async fn a_named_space_of_the_default_s_dimension_reports_no_affinity(pool: PgPool) {
    let c = seed(&pool).await;
    let wide = register_space(&pool, "local-1536", 1536).await;
    let writer = common::build_scoped_test_server(pool.clone(), fixture::scoped_pool(&pool).await);
    let public = fixture::public_viewer(&pool).await;
    let id = stored_workflow(&writer, &public, "temper steel blades").await;
    store_in(
        &pool,
        wide,
        thesis_of(&pool, id).await,
        &vector(1536, 0.9, 5),
    )
    .await;
    sqlx::query("UPDATE workflows SET goal_embedding = $2::vector WHERE id = $1")
        .bind(id)
        .bind(vector(1536, 0.9, 5))
        .execute(&pool)
        .await
        .expect("goal embedding");
    sqlx::query(
        "INSERT INTO behavioral_executions (workflow_id, goal_text, success, goal_embedding) \
         VALUES ($1, 'an earlier run', true, $2::vector)",
    )
    .bind(id)
    .bind(vector(1536, 1.0, 1))
    .execute(&pool)
    .await
    .expect("run");
    let server = bare_server(&pool)
        .await
        .with_space_embedder(embedder_for("local-1536", 1536));
    let viewer = viewer_of(&pool, c.stranger).await;

    let named = json_of(
        &find_workflow(
            &server,
            &viewer,
            params(json!({"goal": QUERY, "min_truth": 0.0, "space": "local-1536"})),
        )
        .await
        .expect("find_workflow"),
    );
    assert_eq!(named[0]["workflow_id"], json!(id), "{named}");
    assert!(named[0].get("behavioral_affinity").is_none(), "{named}");

    // The default space, same vector: the run is there to be found.
    let default = json_of(
        &epigraph_mcp::tools::workflows::__test_only::find_workflow_with_pgvec(
            &server,
            &viewer,
            params(json!({"goal": QUERY, "min_truth": 0.0})),
            Some(vector(1536, 1.0, 1)),
        )
        .await
        .expect("default find_workflow"),
    );
    assert_eq!(default[0]["workflow_id"], json!(id), "{default}");
    assert!(default[0]["behavioral_affinity"].is_number(), "{default}");
}

/// Options that read theme centroids, goal vectors or the columns have no
/// counterpart in another space, and are refused there only.
#[sqlx::test(migrations = "../../migrations")]
async fn options_only_the_default_space_has_are_refused_in_another(pool: PgPool) {
    let c = seed(&pool).await;
    let viewer = viewer_of(&pool, c.member).await;
    let server = space_server(&pool).await;
    for (option, value) in [
        ("route", json!("hierarchical")),
        ("route", json!("auto")),
        ("include_workflows", json!(true)),
    ] {
        let mut q = json!({"query": QUERY, "space": SPACE});
        q[option] = value;
        let e = recall(&server, &viewer, params(q.clone()))
            .await
            .expect_err("refused");
        assert_eq!(e.code.0, -32602, "{q}: {e:?}");
        assert!(e.message.contains(option), "{q}: {}", e.message);
        q["space"] = DEFAULT.into();
        recall(&server, &viewer, params(q.clone()))
            .await
            .unwrap_or_else(|e| panic!("{q}: {e:?}"));
    }
    for (option, value) in [("diverse", json!(true)), ("centroid_dim", json!(1536))] {
        let mut q = json!({"query": QUERY, "space": SPACE});
        q[option] = value;
        let e = recall_with_context(&server, &viewer, params(q.clone()))
            .await
            .expect_err("refused");
        assert_eq!(e.code.0, -32602, "{q}: {e:?}");
        assert!(e.message.contains(option), "{q}: {}", e.message);
    }
}
