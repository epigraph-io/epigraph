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
//! Pinned here, each against the code before the change:
//!
//! * `recall_with_context`'s `corpus_scope.themes_total` counts only the
//!   themes the caller can read a member of, the population `list_themes`'
//!   `total` reports (it counted every `claim_themes` row);
//! * MCP `recall`'s theme leg (route `hierarchical`) neither names nor routes
//!   by a theme the caller reads fewer than half the members of, and still
//!   serves one it reads exactly half of (it shortlisted any theme with one
//!   readable member);
//! * the diverse pipeline `recall_with_context diverse=true` runs
//!   (`run_diverse_pipeline_conn`) does not spend its shortlist on a theme made
//!   only of another team's private claims (it ranked every theme row, so the
//!   outsider was routed into that theme and fell back to flat retrieval).
//!
//! Each test has the team that owns the private claims as its control: it is
//! served the theme, with the true count.
//!
//! The server is built from ONE `ScopedPool` logged in as `epigraph_app`, as
//! `theme_read_tools_app_role.rs` builds it. The superuser `pool` the harness
//! hands each test only seeds rows.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_engine::diverse_retrieval::{run_diverse_pipeline_conn, DiverseRetrievalConfig};
use epigraph_mcp::embed::McpEmbedder;
use epigraph_mcp::tools::memory::__test_only::recall_with_pgvec;
use epigraph_mcp::tools::recall::__test_only::recall_with_context_with_pgvec;
use epigraph_mcp::tools::themes::{list_themes, ListThemesParams};
use epigraph_mcp::types::RecallParams;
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
/// that pool (for the engine-level read).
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

/// The theme leg (route `hierarchical`) is ranked by centroid, so a theme the
/// caller reads FEWER than half the members of is neither named nor routed
/// by, while one it reads EXACTLY half of is (the boundary is inclusive). The
/// team that reads every member is served both, nearest first.
///
/// The minority theme's centroid IS the query, nearer than the half theme's,
/// so before the change the outsider's shortlist named it first and its one
/// public member reached the page through it.
#[sqlx::test(migrations = "../../migrations")]
async fn the_theme_leg_omits_a_theme_the_caller_reads_fewer_than_half_of(pool: PgPool) {
    let (team_author, team) = fixture::seed_agent_with_group(&pool, "408e1f7a-leg-team").await;
    let (outsider, _) = fixture::seed_agent_with_group(&pool, "408e1f7a-leg-outsider").await;

    // Minority: 1 public of 3 (the outsider reads a third).
    let minority = seed_theme(&pool, "408e1f7a-minority", Some(&query_bucket())).await;
    let m_pub = fixture::seed_public_claim(&pool, team_author, "minority public").await;
    member_of(&pool, m_pub, minority, &mixed(3, 1.0)).await;
    for i in 0..2 {
        let c =
            fixture::seed_group_claim(&pool, team_author, team, &format!("minority p{i}")).await;
        member_of(&pool, c, minority, &mixed(4 + i, 1.0)).await;
    }
    // Half: 1 public of 2 (the outsider reads exactly half).
    let half = seed_theme(&pool, "408e1f7a-half", Some(&mixed(7, 2.0))).await;
    let h_pub = fixture::seed_public_claim(&pool, team_author, "half public").await;
    member_of(&pool, h_pub, half, &mixed(8, 1.0)).await;
    let h_priv = fixture::seed_group_claim(&pool, team_author, team, "half private").await;
    member_of(&pool, h_priv, half, &mixed(9, 1.0)).await;

    let (server, _scoped) = app_server(&pool).await;
    let params = || -> RecallParams {
        serde_json::from_value(
            json!({ "query": QUERY, "min_truth": 0.0, "limit": 10, "route": "hierarchical" }),
        )
        .expect("params")
    };
    let recall = |viewer: Viewer| {
        let server = &server;
        async move {
            let out = recall_with_pgvec(server, &viewer, params(), Some(query_bucket()))
                .await
                .expect("recall ok");
            json_of(&out)
        }
    };
    let named = |body: &Value| -> Vec<String> {
        body["theme_leg"]["themes"]
            .as_array()
            .unwrap_or_else(|| panic!("theme_leg.themes: {body}"))
            .iter()
            .map(|t| t["theme_id"].as_str().expect("theme_id").to_string())
            .collect()
    };
    let ids = |body: &Value| -> Vec<String> {
        let mut v: Vec<String> = body["results"]
            .as_array()
            .unwrap_or_else(|| panic!("results: {body}"))
            .iter()
            .map(|r| r["claim_id"].as_str().expect("claim_id").to_string())
            .collect();
        v.sort();
        v
    };

    let theirs = recall(viewer_of(&pool, outsider).await).await;
    assert_eq!(theirs["route_used"], "hierarchical", "{theirs}");
    assert_eq!(
        named(&theirs),
        vec![half.to_string()],
        "the outsider reads 1 of the minority theme's 3 members: its centroid must not route \
         the outsider or be named, and the half theme keeps its slot: {theirs}"
    );
    assert!(
        !theirs.to_string().contains("408e1f7a-minority"),
        "the minority theme's label reached the outsider: {theirs}"
    );
    assert_eq!(
        ids(&theirs),
        vec![h_pub.to_string()],
        "only the half theme's readable member is served through the theme leg: {theirs}"
    );

    let mine = recall(viewer_of(&pool, team_author).await).await;
    assert_eq!(
        named(&mine),
        vec![minority.to_string(), half.to_string()],
        "the team reads every member, so it is served both themes, nearest first: {mine}"
    );
}

/// The diverse shortlist is ranked by centroid, so a theme made only of
/// another team's private claims must not take a shortlist slot. With one
/// slot and that theme nearest the query, the code before the change gave the
/// outsider a shortlist it can read nothing through, the coverage guard
/// refused it, and the pipeline returned nothing (the caller then falls back
/// to flat retrieval). The team is routed through its own theme.
#[sqlx::test(migrations = "../../migrations")]
async fn the_diverse_shortlist_skips_a_theme_of_only_private_members(pool: PgPool) {
    let (team_author, team) = fixture::seed_agent_with_group(&pool, "408e1f7a-div-team").await;
    let (outsider, _) = fixture::seed_agent_with_group(&pool, "408e1f7a-div-outsider").await;

    let hidden = seed_theme(&pool, "408e1f7a-div-hidden", Some(&query_bucket())).await;
    let mut privs = Vec::new();
    for i in 0..2 {
        let c =
            fixture::seed_group_claim(&pool, team_author, team, &format!("div hidden {i}")).await;
        member_of(&pool, c, hidden, &mixed(5 + i, 3.0)).await;
        privs.push(c);
    }
    let open = seed_theme(&pool, "408e1f7a-div-open", Some(&mixed(7, 1.0))).await;
    let mut pubs = Vec::new();
    for (i, share) in [2.0f32, 1.5].into_iter().enumerate() {
        let c = fixture::seed_public_claim(&pool, team_author, &format!("div open {i}")).await;
        member_of(&pool, c, open, &mixed(8 + i, share)).await;
        pubs.push(c);
    }

    let (_server, scoped) = app_server(&pool).await;
    let config = || DiverseRetrievalConfig {
        centroid_dim: 1536,
        max_themes: 1,
        candidate_pool: 50,
        budget: 10,
        alpha: 0.4,
        paragraph_only: false,
        since: None,
    };
    let selected = |viewer: Viewer| {
        let scoped = &scoped;
        async move {
            let mut read = scoped.read_as(&viewer).await.expect("stamped read");
            let who: String = sqlx::query_scalar("SELECT session_user::text")
                .fetch_one(&mut *read)
                .await
                .expect("session_user");
            assert_eq!(who, "epigraph_app", "PREMISE: the application role");
            let got = run_diverse_pipeline_conn(&mut read, &viewer, &query_bucket(), config())
                .await
                .expect("diverse pipeline");
            let mut ids: Vec<Uuid> = got.into_iter().map(|(id, _, _)| id).collect();
            ids.sort();
            ids
        }
    };

    let mut want_pubs = pubs.clone();
    want_pubs.sort();
    assert_eq!(
        selected(viewer_of(&pool, outsider).await).await,
        want_pubs,
        "the outsider's one shortlist slot must go to the theme it can read, not to the theme \
         made only of the team's private claims"
    );
    let mut want_privs = privs.clone();
    want_privs.sort();
    assert_eq!(
        selected(viewer_of(&pool, team_author).await).await,
        want_privs,
        "CONTROL: the team reads every member of its own theme and is routed through it"
    );
}
