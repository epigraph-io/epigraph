//! Theme counts and every centroid-derived read are served per viewer, on the
//! APPLICATION ROLE (backlog 408e1f7a).
//!
//! A theme's centroid is a mean over all of its members' embeddings, and
//! membership is assigned corpus-wide, so a theme made mostly (or only) of one
//! team's private claims has a centroid that encodes those claims. The rule:
//! a caller is served a theme's centroid, or anything ranked by it, only when
//! it can read at least one of the theme's current members AND at least half
//! of them; theme counts count only themes it can read a member of.
//!
//! Pinned here, against the code before the change:
//!
//! * `recall_with_context`'s `corpus_scope.themes_total` counts only the
//!   themes the caller can read a member of, the population `list_themes`'
//!   `total` reports (it counted every `claim_themes` row).
//!
//! The team that owns the private claims is the control: it is served the
//! theme, with the true count.
//!
//! The server is built from ONE `ScopedPool` logged in as `epigraph_app`, as
//! `theme_read_tools_app_role.rs` builds it. The superuser `pool` the harness
//! hands each test only seeds rows.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_mcp::embed::McpEmbedder;
use epigraph_mcp::tools::recall::__test_only::recall_with_context_with_pgvec;
use epigraph_mcp::tools::themes::{list_themes, ListThemesParams};
use epigraph_mcp::EpiGraphMcpFull;
use rmcp::model::{CallToolResult, ContentBlock};
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

const DIM: usize = 1536;
const STRIDE: usize = DIM / 16;
/// Matches no seeded content, so `recall`'s lexical leg contributes nothing.
const QUERY: &str = "zyxwvthemecentroidquery";

fn vec_to_pgvec(v: &[f32]) -> String {
    format!(
        "[{}]",
        v.iter()
            .map(|x| x.to_string())
            .collect::<Vec<_>>()
            .join(",")
    )
}

/// Bucket 0 at `query_share` plus `far_bucket` at 1.0: its cosine to the
/// query (pure bucket 0) is set by `query_share`.
fn mixed(far_bucket: usize, query_share: f32) -> String {
    let mut v = vec![0.0f32; DIM];
    for slot in v.iter_mut().take(STRIDE) {
        *slot = query_share;
    }
    for slot in v.iter_mut().skip(far_bucket * STRIDE).take(STRIDE) {
        *slot = 1.0;
    }
    vec_to_pgvec(&v)
}

/// Pure bucket 0: the query.
fn query_bucket() -> String {
    let mut v = vec![0.0f32; DIM];
    for slot in v.iter_mut().take(STRIDE) {
        *slot = 1.0;
    }
    vec_to_pgvec(&v)
}

/// A server built ONLY from a `ScopedPool` logged in as `epigraph_app`, and
/// that pool.
async fn app_server(pool: &PgPool) -> (EpiGraphMcpFull, ScopedPool) {
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let plain = scoped.inner().clone();
    let role: String = sqlx::query_scalar("SELECT session_user::text")
        .fetch_one(&plain)
        .await
        .expect("session_user");
    assert_eq!(
        role, "epigraph_app",
        "PREMISE: the server's plain pool must be the application role"
    );
    let signer = epigraph_crypto::AgentSigner::from_bytes(&[0x7au8; 32]).expect("signer");
    let embedder = McpEmbedder::new(plain.clone(), None).with_scoped_pool(scoped.clone());
    let server =
        EpiGraphMcpFull::new(plain, signer, embedder, false).with_scoped_pool(scoped.clone());
    (server, scoped)
}

fn json_of(result: &CallToolResult) -> Value {
    match result.content.first().expect("content") {
        ContentBlock::Text(t) => serde_json::from_str(&t.text).expect("json"),
        other => panic!("expected text, got {other:?}"),
    }
}

async fn seed_theme(pool: &PgPool, label: &str, centroid: Option<&str>) -> Uuid {
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO claim_themes (label, description, claim_count) \
         VALUES ($1, 'seeded by theme_centroid_per_viewer_app_role', 9999) RETURNING id",
    )
    .bind(label)
    .fetch_one(pool)
    .await
    .expect("insert theme");
    if let Some(c) = centroid {
        sqlx::query("UPDATE claim_themes SET centroid = $2::vector WHERE id = $1")
            .bind(id)
            .bind(c)
            .execute(pool)
            .await
            .expect("set centroid");
    }
    id
}

async fn member_of(pool: &PgPool, claim: Uuid, theme: Uuid, embedding: &str) {
    fixture::set_claim_embedding(pool, claim, embedding).await;
    sqlx::query("UPDATE claims SET truth_value = 0.8, theme_id = $2 WHERE id = $1")
        .bind(claim)
        .bind(theme)
        .execute(pool)
        .await
        .expect("assign theme");
}

async fn viewer_of(pool: &PgPool, agent: Uuid) -> Viewer {
    Viewer::resolve(pool, agent).await.expect("viewer")
}

/// `corpus_scope.themes_total` counts a theme only when the caller can read
/// one of its members, the population `list_themes` pages through. Before the
/// change it was `COUNT(*) FROM claim_themes`: the outsider was told 2.
#[sqlx::test(migrations = "../../migrations")]
async fn themes_total_counts_only_themes_the_caller_reads_a_member_of(pool: PgPool) {
    let (team_author, team) = fixture::seed_agent_with_group(&pool, "408e1f7a-team").await;
    let (outsider, _) = fixture::seed_agent_with_group(&pool, "408e1f7a-outsider").await;

    // A theme made only of the team's private claims, and an open theme.
    let hidden = seed_theme(&pool, "408e1f7a-hidden", Some(&query_bucket())).await;
    for i in 0..2 {
        let c = fixture::seed_group_claim(&pool, team_author, team, &format!("hidden m{i}")).await;
        member_of(&pool, c, hidden, &mixed(5 + i, 1.0)).await;
    }
    let open = seed_theme(&pool, "408e1f7a-open", Some(&mixed(7, 1.0))).await;
    let c = fixture::seed_public_claim(&pool, team_author, "open member").await;
    member_of(&pool, c, open, &mixed(8, 1.0)).await;

    let (server, _scoped) = app_server(&pool).await;
    let params = || -> epigraph_mcp::tools::recall::RecallWithContextParams {
        serde_json::from_value(json!({ "query": QUERY, "min_truth": 0.0 })).expect("params")
    };

    for (who, agent, want) in [("outsider", outsider, 1), ("team", team_author, 2)] {
        let viewer = viewer_of(&pool, agent).await;
        let body = json_of(
            &recall_with_context_with_pgvec(&server, &viewer, params(), 1536, &query_bucket())
                .await
                .unwrap_or_else(|e| panic!("recall_with_context as {who}: {e:?}")),
        );
        assert_eq!(
            body["corpus_scope"]["themes_total"].as_i64(),
            Some(want),
            "{who}: themes_total must count only the themes the caller reads a member of: \
             {}",
            body["corpus_scope"]
        );
        let listed = json_of(
            &list_themes(
                &server,
                &viewer,
                serde_json::from_value::<ListThemesParams>(json!({})).expect("params"),
            )
            .await
            .expect("list_themes"),
        );
        assert_eq!(
            listed["total"].as_i64(),
            Some(want),
            "{who}: list_themes and corpus_scope must describe one population: {listed}"
        );
    }
    let _ = (hidden, open);
}
