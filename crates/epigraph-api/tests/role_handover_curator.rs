//! A role handover, and the workflow lineages a curator agent publishes
//! (backlogs f5d657dd, cdfc586a and 6a1825ef).
//!
//! THE RULED DESIGN (f5d657dd, option a): when a role changes hands, the new
//! holder brings a NEW curator agent, linked to the new holder and admitted by
//! being a writer of the group that owns the lineages. The old curator does
//! not follow the role: it loses its authority with its own holder. The
//! runbook is `docs/deploy.md`, "Handing a curated role over".
//!
//! The world, on a fresh database, armed (migration 122), with every server
//! under test on the application role:
//!
//! * a role `R` bound to a keyless team group `G` at `writer`, in migration
//!   179's `attached_agents` mode (165's `group_role_bindings`). `G` is
//!   administered by a third human;
//! * holder `H1`, a registered human with a live assignment of `R`
//!   (`role_assignments`);
//! * the old curator `C1`: a stdio agent live-linked to `H1` (107) and attached
//!   to `R` (166's `role_agents`), which publishes generation 0 of a workflow
//!   private to `G` and of a workflow public in `G`, and is the recorded
//!   submitter of both;
//! * `H2`, a second registered human, and its curator `C2`, a stdio agent
//!   live-linked to `H2` and attached to no role.
//!
//! [`the_new_holders_curator_carries_the_lineages_and_the_old_one_is_refused`]
//! walks the runbook's order: `H2` joins `G` and takes the role, `C2` joins
//! `G` as a writer and proves itself while `C1` still works, and only then
//! does `H1`'s assignment end. After it `C2` adds a step, evolves a step and
//! publishes the next generation of both workflows; `C1` is refused all three
//! on both, and nothing is written.
//!
//! WHY THE OLD CURATOR IS NOT CARRIED ACROSS. The same test pins the reason:
//! an attached agent is a member of `G` only while its OWN human holds the role
//! (179), it writes nothing at all while its human does not (166's `ROL01`),
//! and an agent is linked to one operator, ever (161's
//! `epigraph_link_operator` refuses a second), so no verb moves `C1` to `H2`.
//!
//! [`a_curators_roster_row_outlives_its_holders_assignment`] pins the cost of
//! admission by an explicit roster row, and so the runbook's last step: ending
//! `H2`'s assignment later does NOT cut `C2` off. Its row, then `H2`'s, must
//! be removed, in that order.
#![cfg(feature = "db")]

#[path = "viewer_fixture.rs"]
mod fixture;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_db::{RunTokens, ScopedPool, SessionGucMode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

const ROLE: &str = "role:test-handover-curator";
const PRIVATE_WF: &str = "handover-curator-private";
const PUBLIC_WF: &str = "handover-curator-public";
const WRITE_SCOPES: &[&str] = &["claims:read", "claims:write", "edges:write"];

// ─────────────────────────────────────────────────────────────────────────────
// Production-shaped servers
// ─────────────────────────────────────────────────────────────────────────────

async fn app_scoped(pool: &PgPool) -> ScopedPool {
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(pool)
            .await
            .expect("read epigraph_app");
    assert!(
        !bypassrls,
        "epigraph_app holds BYPASSRLS: every step is vacuous"
    );
    let url = fixture::database_url_for(pool).await;
    ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
        .await
        .expect("app-role ScopedPool")
}

/// An app-role MCP server whose own (stdio) agent is keyed by `seed`.
async fn mcp_server(pool: &PgPool, seed: u8) -> epigraph_mcp::server::EpiGraphMcpFull {
    let scoped = app_scoped(pool).await;
    let plain = fixture::downgraded_pool(pool, "epigraph_app").await;
    let signer = epigraph_crypto::AgentSigner::from_bytes(&[seed; 32]).expect("signer");
    let embedder = epigraph_mcp::embed::McpEmbedder::new(plain.clone(), None)
        .with_scoped_pool(scoped.clone())
        .with_generator(std::sync::Arc::new(|_text: &str| Ok(vec![0.5_f32; 1536])));
    epigraph_mcp::server::EpiGraphMcpFull::new(plain, signer, embedder, false)
        .with_scoped_pool(scoped)
        .with_run_tokens(RunTokens::On)
}

/// The stdio server's own agent, created by its first viewer resolution.
async fn stdio_agent(
    pool: &PgPool,
    server: &epigraph_mcp::server::EpiGraphMcpFull,
    seed: u8,
) -> Uuid {
    epigraph_mcp::tools::viewer::request_viewer(server, None)
        .await
        .expect("the stdio viewer");
    let key = epigraph_crypto::AgentSigner::from_bytes(&[seed; 32])
        .expect("signer")
        .public_key();
    sqlx::query_scalar("SELECT id FROM agents WHERE public_key = $1")
        .bind(key.as_slice())
        .fetch_one(pool)
        .await
        .expect("the stdio server's agent row")
}

fn rest_token(state: &AppState, agent: Uuid) -> String {
    state
        .jwt_config
        .issue_access_token(
            Uuid::new_v4(),
            WRITE_SCOPES.iter().map(|s| (*s).to_string()).collect(),
            "agent",
            None,
            Some(agent),
            chrono::Duration::minutes(15),
            epigraph_auth::AccessTokenBinding::NONE,
        )
        .expect("mint")
        .0
}

fn tool_json(out: &rmcp::model::CallToolResult) -> Result<Value, String> {
    if out.is_error == Some(true) {
        return Err(format!("the tool reported an error: {out:?}"));
    }
    let text = out
        .content
        .first()
        .and_then(|c| c.as_text())
        .map(|t| t.text.clone())
        .ok_or_else(|| "no text result".to_string())?;
    serde_json::from_str(&text).map_err(|e| format!("not JSON: {e}: {text}"))
}

// ─────────────────────────────────────────────────────────────────────────────
// Payloads and reads
// ─────────────────────────────────────────────────────────────────────────────

fn extraction(name: &str, generation: u32) -> Value {
    let steps: Vec<Value> = (0..2)
        .map(|i| {
            json!({"compound": format!("{name} gen {generation} step {i}"),
                   "rationale": "ordered",
                   "operations": [format!("{name} gen {generation} operation {i}")],
                   "generality": [], "confidence": 0.8})
        })
        .collect();
    json!({
        "source": {"canonical_name": name,
                   "goal": format!("workflow goal for {name}"),
                   "generation": generation, "metadata": {}},
        "thesis_derivation": "TopDown",
        "phases": [{"title": "Body", "summary": format!("{name} phase"), "steps": steps}],
        "relationships": []
    })
}

/// `(visibility, owner group, recorded submitter)` of generation `generation`
/// of `name`, if it exists.
async fn workflow_gen(
    pool: &PgPool,
    name: &str,
    generation: i32,
) -> Option<(String, Uuid, Option<String>)> {
    sqlx::query_as(
        "SELECT visibility::text, owner_group_id, metadata->>'epigraph_submitted_by' \
           FROM workflows WHERE canonical_name = $1 AND generation = $2",
    )
    .bind(name)
    .bind(generation)
    .fetch_optional(pool)
    .await
    .expect("workflow row")
}

/// One claim's `(author, owner group)`.
async fn claim_owner(pool: &PgPool, id: Uuid) -> (Uuid, Uuid) {
    sqlx::query_as("SELECT agent_id, owner_group_id FROM claims WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("claim row")
}

async fn writes(pool: &PgPool, agent: Uuid, group: Uuid) -> bool {
    epigraph_db::visibility::Viewer::resolve(pool, agent)
        .await
        .expect("resolve")
        .writable_groups()
        .contains(&group)
}

// ─────────────────────────────────────────────────────────────────────────────
// Maintenance verbs, as the operator CLI calls them
// ─────────────────────────────────────────────────────────────────────────────

async fn maintenance<T>(
    pool: &PgPool,
    what: &'static str,
    sql: &'static str,
    binds: Vec<String>,
) -> T
where
    T: for<'r> sqlx::Decode<'r, sqlx::Postgres>
        + sqlx::Type<sqlx::Postgres>
        + Send
        + Unpin
        + 'static,
{
    fixture::as_role(pool, "epigraph_maintenance", move |mut conn| async move {
        let mut q = sqlx::query_scalar::<_, T>(sql);
        for b in binds {
            q = q.bind(b);
        }
        let out = q
            .fetch_one(&mut *conn)
            .await
            .unwrap_or_else(|e| panic!("{what}: {e}"));
        (conn, out)
    })
    .await
}

/// Define `ROLE` and bind it to `group` at `writer`, attached agents only
/// (179's mode-taking overload of 165's verb).
async fn bind_attached(pool: &PgPool, group: Uuid) -> Uuid {
    maintenance(
        pool,
        "define the role, bound in attached_agents mode",
        "SELECT public.epigraph_define_group_role($1, $2, $3::uuid, $4, $5::text, $6)",
        vec![
            ROLE.into(),
            "synthetic curated role".into(),
            group.to_string(),
            "writer".into(),
            "attached_agents".into(),
            "role handover test".into(),
        ],
    )
    .await
}

/// Grant `ROLE` to `holder`, live from a few seconds ago (123's verb).
async fn grant(pool: &PgPool, holder: Uuid) -> Uuid {
    maintenance(
        pool,
        "grant the role",
        "SELECT public.epigraph_grant_role($1, $2::uuid, now() - interval '5 seconds', NULL, \
                NULL, 'role handover test')",
        vec![ROLE.into(), holder.to_string()],
    )
    .await
}

async fn end_assignment(pool: &PgPool, assignment: Uuid) {
    let ended: bool = maintenance(
        pool,
        "end the assignment",
        "SELECT public.epigraph_end_role_assignment($1::uuid, 'role handover test')",
        vec![assignment.to_string()],
    )
    .await;
    assert!(ended, "PREMISE: the assignment was live");
}

async fn link(pool: &PgPool, agent: Uuid, operator: Uuid) {
    fixture::as_role(pool, "epigraph_maintenance", move |mut conn| async move {
        sqlx::query("SELECT * FROM public.epigraph_link_operator($1, $2)")
            .bind(agent)
            .bind(operator)
            .execute(&mut *conn)
            .await
            .unwrap_or_else(|e| panic!("link {agent} to {operator}: {e}"));
        (conn, ())
    })
    .await;
}

/// [`link`], answering the refusal's SQLSTATE instead of panicking.
async fn try_link(pool: &PgPool, agent: Uuid, operator: Uuid) -> Result<(), String> {
    maintenance_try(
        pool,
        "SELECT * FROM public.epigraph_link_operator($1, $2)",
        vec![agent, operator],
        None,
    )
    .await
}

/// 164's add verb at `writer` (`epigraph-operator group-member add`).
async fn try_add_writer(pool: &PgPool, group: Uuid, agent: Uuid) -> Result<(), String> {
    maintenance_try(
        pool,
        "SELECT * FROM public.epigraph_team_group_add_member($1, $2, 'writer', $3)",
        vec![group, agent],
        Some("role handover test"),
    )
    .await
}

/// 164's remove verb (`epigraph-operator group-member remove`).
async fn try_remove(pool: &PgPool, group: Uuid, agent: Uuid) -> Result<(), String> {
    maintenance_try(
        pool,
        "SELECT * FROM public.epigraph_team_group_remove_member($1, $2, $3)",
        vec![group, agent],
        Some("role handover test"),
    )
    .await
}

/// Run a verb on a maintenance session: `Err(SQLSTATE)` when it refuses.
async fn maintenance_try(
    pool: &PgPool,
    sql: &'static str,
    ids: Vec<Uuid>,
    reason: Option<&'static str>,
) -> Result<(), String> {
    fixture::as_role(pool, "epigraph_maintenance", move |mut conn| async move {
        let mut q = sqlx::query(sql);
        for id in ids {
            q = q.bind(id);
        }
        if let Some(reason) = reason {
            q = q.bind(reason);
        }
        let r = match q.execute(&mut *conn).await {
            Ok(_) => Ok(()),
            Err(e) => Err(e
                .as_database_error()
                .and_then(|d| d.code())
                .map_or_else(|| e.to_string(), |c| c.into_owned())),
        };
        (conn, r)
    })
    .await
}

/// 166's attach verb, live from a few seconds ago, open-ended.
async fn attach(pool: &PgPool, agent: Uuid) -> Uuid {
    maintenance(
        pool,
        "attach the curator to the role",
        "SELECT public.epigraph_attach_agent_to_role($1, $2::uuid, now() - interval '5 seconds', \
                NULL, 'role handover test')",
        vec![ROLE.into(), agent.to_string()],
    )
    .await
}

/// 166's detach verb.
async fn detach(pool: &PgPool, agent: Uuid) {
    let rows: i32 = maintenance(
        pool,
        "detach the curator from the role",
        "SELECT public.epigraph_detach_agent_from_role($1, $2::uuid, 'role handover test')",
        vec![ROLE.into(), agent.to_string()],
    )
    .await;
    assert_eq!(rows, 1, "PREMISE: the attachment was live");
}

async fn arm(pool: &PgPool) {
    let armed: bool = maintenance(
        pool,
        "arm the operator binding",
        "SELECT armed_now FROM public.epigraph_arm_operator_binding()",
        Vec::new(),
    )
    .await;
    assert!(armed, "the database arms");
}

// ─────────────────────────────────────────────────────────────────────────────
// The acts
// ─────────────────────────────────────────────────────────────────────────────

/// `curator` publishes generation `generation` of `name` over MCP stdio.
async fn publish(
    curator: &epigraph_mcp::server::EpiGraphMcpFull,
    name: &str,
    generation: u32,
    tenancy: Value,
) -> Result<Value, String> {
    let viewer = epigraph_mcp::tools::viewer::request_viewer(curator, None)
        .await
        .map_err(|e| format!("the curator's stdio viewer: {}", e.message))?;
    let params = serde_json::from_value(json!({
        "extraction": extraction(name, generation),
        "tenancy": tenancy,
    }))
    .expect("ingest params");
    let out = epigraph_mcp::tools::workflow_ingest::ingest_workflow(curator, &viewer, params, None)
        .await
        .map_err(|e| e.message.to_string())?;
    tool_json(&out)
}

/// The id of a step `name`'s latest generation executes.
async fn head_step(pool: &PgPool, name: &str) -> Uuid {
    sqlx::query_scalar(
        "SELECT c.id FROM claims c JOIN edges e ON e.target_id = c.id \
           JOIN workflows w ON w.id = e.source_id \
          WHERE w.canonical_name = $1 AND e.relationship = 'executes' \
            AND e.valid_to IS NULL AND c.step_lineage_id IS NOT NULL \
          ORDER BY w.generation DESC, c.id LIMIT 1",
    )
    .bind(name)
    .fetch_one(pool)
    .await
    .expect("a step of the head")
}

/// `add_step` over MCP stdio, as the server's own agent: the new step.
async fn stdio_add_step(
    curator: &epigraph_mcp::server::EpiGraphMcpFull,
    name: &str,
    text: &str,
) -> Result<Uuid, String> {
    let viewer = epigraph_mcp::tools::viewer::request_viewer(curator, None)
        .await
        .map_err(|e| format!("the curator's stdio viewer: {}", e.message))?;
    let params = serde_json::from_value(json!({"canonical_name": name, "step_text": text}))
        .expect("add_step params");
    let out = epigraph_mcp::tools::step_ops::add_step(curator, &viewer, params, None)
        .await
        .map_err(|e| e.message.to_string())?;
    claim_id(&tool_json(&out)?, "step_claim_id")
}

/// `evolve_step` (a `revises` branch of `parent`) over MCP stdio, as the
/// server's own agent: the new step.
async fn stdio_evolve_step(
    curator: &epigraph_mcp::server::EpiGraphMcpFull,
    parent: Uuid,
    text: &str,
) -> Result<Uuid, String> {
    let viewer = epigraph_mcp::tools::viewer::request_viewer(curator, None)
        .await
        .map_err(|e| format!("the curator's stdio viewer: {}", e.message))?;
    let params = serde_json::from_value(json!({
        "parent_id": parent, "content": text, "edge_type": "revises",
        "rationale": "role handover test", "level": 2,
    }))
    .expect("evolve_step params");
    let out = epigraph_mcp::tools::evolve_step::evolve_step(curator, &viewer, params, None)
        .await
        .map_err(|e| e.message.to_string())?;
    claim_id(&tool_json(&out)?, "claim_id")
}

fn claim_id(body: &Value, key: &str) -> Result<Uuid, String> {
    body[key]
        .as_str()
        .and_then(|s| Uuid::parse_str(s).ok())
        .ok_or_else(|| format!("no {key}: {body}"))
}

/// `POST /api/v1/workflows/steps` as `agent`: the new step's claim id.
async fn add_step(
    router: &axum::Router,
    token: &str,
    name: &str,
    text: &str,
) -> Result<Uuid, String> {
    let req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/workflows/steps")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({"canonical_name": name, "step_text": text}).to_string(),
        ))
        .expect("request");
    let resp = router.clone().oneshot(req).await.expect("router");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let body: Value = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
    if status != StatusCode::OK {
        return Err(format!("{status}: {body}"));
    }
    body["step_claim_id"]
        .as_str()
        .and_then(|s| Uuid::parse_str(s).ok())
        .ok_or_else(|| format!("no step_claim_id: {body}"))
}

// ─────────────────────────────────────────────────────────────────────────────
// The handover
// ─────────────────────────────────────────────────────────────────────────────

/// One curator: its stdio server and the agent that server writes as.
struct Curator {
    server: epigraph_mcp::server::EpiGraphMcpFull,
    id: Uuid,
}

async fn curator(pool: &PgPool, seed: u8, operator: Uuid) -> Curator {
    let server = mcp_server(pool, seed).await;
    let id = stdio_agent(pool, &server, seed).await;
    link(pool, id, operator).await;
    Curator { server, id }
}

struct World {
    g: Uuid,
    h1: Uuid,
    h2: Uuid,
    c1: Curator,
    c2: Curator,
    /// `H1`'s assignment of the role.
    a1: Uuid,
    state: AppState,
}

/// The tenancy each workflow declares, both owned by `g`.
fn plans(g: Uuid) -> [(&'static str, Value, &'static str); 2] {
    [
        (
            PRIVATE_WF,
            json!({"visibility": "group", "owner_group_id": g}),
            "group",
        ),
        (
            PUBLIC_WF,
            json!({"visibility": "public", "owner_group_id": g}),
            "public",
        ),
    ]
}

/// The module doc's world, before the handover: `C1` has published generation 0
/// of both workflows, and neither `H2` nor `C2` writes `G`.
async fn world(pool: &PgPool) -> World {
    let (h1, _) = fixture::seed_human_operator(pool, "handover-h1").await;
    let (h2, _) = fixture::seed_human_operator(pool, "handover-h2").await;
    let (admin, _) = fixture::seed_human_operator(pool, "handover-group-admin").await;
    let g = fixture::verb_team_group(pool, "Synthetic Curated Team", admin).await;
    bind_attached(pool, g).await;
    let c1 = curator(pool, 0xC1, h1).await;
    attach(pool, c1.id).await;
    let a1 = grant(pool, h1).await;
    let c2 = curator(pool, 0xC2, h2).await;
    arm(pool).await;
    let state = AppState::with_scoped_pool(app_scoped(pool).await, ApiConfig::default())
        .with_dev_jwt_fallback()
        .with_run_tokens(RunTokens::On);
    state
        .load_entity_type_cache()
        .await
        .expect("load the entity-type cache");

    for (who, agent, expected) in [
        ("H1", h1, true),
        ("C1", c1.id, true),
        ("H2", h2, false),
        ("C2", c2.id, false),
    ] {
        assert_eq!(
            writes(pool, agent, g).await,
            expected,
            "PREMISE: whether {who} writes G before the handover"
        );
    }
    for (name, tenancy, visibility) in plans(g) {
        publish(&c1.server, name, 0, tenancy)
            .await
            .unwrap_or_else(|e| panic!("PREMISE: C1 publishes {name}: {e}"));
        assert_eq!(
            workflow_gen(pool, name, 0).await,
            Some((visibility.to_string(), g, Some(c1.id.to_string()))),
            "PREMISE: {name} is G's, submitted by C1"
        );
    }
    World {
        g,
        h1,
        h2,
        c1,
        c2,
        a1,
        state,
    }
}

/// The runbook's steps before the old side ends: `H2` takes the role and a
/// writer row in `G`, then `C2` takes a writer row. Returns `H2`'s assignment.
async fn seat_the_new_side(pool: &PgPool, w: &World) -> Uuid {
    let a2 = grant(pool, w.h2).await;
    assert!(
        writes(pool, w.h2, w.g).await,
        "H2 writes G through the role"
    );
    assert!(
        !writes(pool, w.c2.id, w.g).await,
        "the role alone does not admit C2, which is not attached to it"
    );
    assert_eq!(
        try_add_writer(pool, w.g, w.c2.id).await,
        Err("GRP03".to_string()),
        "a curator joins only where its human holds an EXPLICIT writer row: the role H2 \
         holds is not enough, so the runbook adds H2 first"
    );
    try_add_writer(pool, w.g, w.h2)
        .await
        .expect("add H2 as a writer of G");
    try_add_writer(pool, w.g, w.c2.id)
        .await
        .expect("add C2 as a writer of G");
    a2
}

/// `(claims, edges, workflows)`: what a refused act must leave as it was.
async fn rows(pool: &PgPool) -> (i64, i64, i64) {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM claims), (SELECT count(*) FROM edges), \
                (SELECT count(*) FROM workflows)",
    )
    .fetch_one(pool)
    .await
    .expect("row counts")
}

/// `c` carries `name` from generation `generation - 1` to `generation`: it adds
/// a step to the head, evolves a step of the head and publishes the next
/// generation, each authored by `c` and owned by `G`.
async fn carries(pool: &PgPool, w: &World, c: &Curator, name: &str, generation: u32) {
    let added = stdio_add_step(
        &c.server,
        name,
        &format!("{name}: added before {generation}"),
    )
    .await
    .unwrap_or_else(|e| panic!("add_step on {name}: {e}"));
    let evolved = stdio_evolve_step(
        &c.server,
        head_step(pool, name).await,
        &format!("{name}: evolved before {generation}"),
    )
    .await
    .unwrap_or_else(|e| panic!("evolve_step on {name}: {e}"));
    for (what, id) in [("added", added), ("evolved", evolved)] {
        assert_eq!(
            claim_owner(pool, id).await,
            (c.id, w.g),
            "the {what} step of {name} is written by the curator and owned by the team"
        );
    }
    let (_, tenancy, visibility) = plans(w.g)
        .into_iter()
        .find(|(n, _, _)| *n == name)
        .expect("a known plan");
    publish(&c.server, name, generation, tenancy)
        .await
        .unwrap_or_else(|e| panic!("generation {generation} of {name}: {e}"));
    // The recorded submitter is inherited, provenance only: it is still C1.
    assert_eq!(
        workflow_gen(pool, name, generation as i32).await,
        Some((visibility.to_string(), w.g, Some(w.c1.id.to_string()))),
        "generation {generation} of {name}"
    );
}

/// `c` is refused every edit of both workflows, by the owner-group rule, and
/// nothing is written.
async fn is_refused_every_edit(pool: &PgPool, w: &World, c: &Curator, generation: u32) {
    const UNKNOWN: &str = "handover-curator-unknown";
    let unknown_step = Uuid::new_v4();
    let before = rows(pool).await;
    for (name, tenancy, visibility) in plans(w.g) {
        let step = head_step(pool, name).await;
        let add = stdio_add_step(&c.server, name, &format!("{name}: refused"))
            .await
            .expect_err("add_step is refused");
        let evolve = stdio_evolve_step(&c.server, step, &format!("{name}: refused"))
            .await
            .expect_err("evolve_step is refused");
        if visibility == "public" {
            // It reads the plan, so the workflow gate itself refuses it. An
            // undeclared generation meets that gate too; a generation declared
            // into G (below) is refused earlier, by the tenancy declaration.
            let undeclared = publish(&c.server, name, generation, Value::Null)
                .await
                .expect_err("an undeclared next generation is refused");
            for (tool, refusal) in [
                ("add_step", &add),
                ("evolve_step", &evolve),
                ("the next generation", &undeclared),
            ] {
                assert!(
                    refusal.contains("of the workflow's owner group"),
                    "{tool} on {name} is refused by the owner-group rule: {refusal}"
                );
            }
        } else {
            // It no longer reads the plan: each answer is an unknown id's.
            let unknown = stdio_add_step(&c.server, UNKNOWN, "refused")
                .await
                .expect_err("an unknown workflow");
            assert_eq!(add, unknown.replace(UNKNOWN, name), "add_step on {name}");
            let unknown = stdio_evolve_step(&c.server, unknown_step, "refused")
                .await
                .expect_err("an unknown step");
            assert_eq!(
                evolve,
                unknown.replace(&unknown_step.to_string(), &step.to_string()),
                "evolve_step on {name}"
            );
        }
        let next = publish(&c.server, name, generation, tenancy)
            .await
            .expect_err("the next generation is refused");
        assert!(
            next.contains("holds no live writer or admin membership of group"),
            "generation {generation} of {name}: {next}"
        );
    }
    assert_eq!(rows(pool).await, before, "a refused edit writes nothing");
}

/// `epigraph_role_agent_may_run(agent)` on an application session stamped as
/// `agent` (since 248 it answers a session about its own principal only):
/// `(may_run, reason)`.
async fn may_run(pool: &PgPool, agent: Uuid) -> (bool, String) {
    fixture::as_role(pool, "epigraph_app", move |mut conn| async move {
        sqlx::query("SELECT set_config('epigraph.principal_id', $1, false)")
            .bind(agent.to_string())
            .execute(&mut *conn)
            .await
            .expect("stamp the principal");
        let r: (bool, String) =
            sqlx::query_as("SELECT may_run, reason FROM public.epigraph_role_agent_may_run($1)")
                .bind(agent)
                .fetch_one(&mut *conn)
                .await
                .expect("may_run");
        sqlx::query("SELECT set_config('epigraph.principal_id', '', false)")
            .execute(&mut *conn)
            .await
            .expect("unstamp");
        (conn, r)
    })
    .await
}

/// The ruled handover, end to end on the application role: the new holder's
/// curator carries both lineages on, and the old curator, still their recorded
/// submitter, is refused once its own holder leaves.
///
/// Verified to fail: without `C2`'s writer row its first `add_step` is refused;
/// with `H1`'s assignment left live, `C1` is still admitted; with an
/// operator-of-the-submitter arm restored in the REST gate, `H1`'s refusal
/// comes from the database's later check and not from the owner-group rule.
#[sqlx::test(migrations = "../../migrations")]
async fn the_new_holders_curator_carries_the_lineages_and_the_old_one_is_refused(pool: PgPool) {
    let w = world(&pool).await;
    seat_the_new_side(&pool, &w).await;

    // Verify before ending anything: C2 works, and C1 still does, so the
    // lineages are never without a curator.
    for (name, _, _) in plans(w.g) {
        carries(&pool, &w, &w.c2, name, 1).await;
        stdio_add_step(&w.c1.server, name, &format!("{name}: C1 in the overlap"))
            .await
            .unwrap_or_else(|e| panic!("C1 still edits {name} during the overlap: {e}"));
    }

    // CONTROL for H1's refusals below: the same REST route admits it, on both
    // workflows, while it holds the role.
    let router = epigraph_api::routes::create_router(w.state.clone());
    let h1_token = rest_token(&w.state, w.h1);
    for (name, _, _) in plans(w.g) {
        add_step(&router, &h1_token, name, &format!("{name}: H1 in office"))
            .await
            .unwrap_or_else(|e| panic!("CONTROL: H1 edits {name} while it holds R: {e}"));
    }

    end_assignment(&pool, w.a1).await;

    for (name, _, _) in plans(w.g) {
        carries(&pool, &w, &w.c2, name, 2).await;
    }
    is_refused_every_edit(&pool, &w, &w.c1, 3).await;

    // The humans: H1 is refused on both workflows, though it is still the
    // recorded submitter's operator, and H2 is admitted. The route's own gate
    // must be what refuses H1: a gate that admitted it as the submitter's
    // operator would still answer 403, from the database's later check.
    let h2_token = rest_token(&w.state, w.h2);
    let before = rows(&pool).await;
    let public = add_step(&router, &h1_token, PUBLIC_WF, "H1 step")
        .await
        .expect_err("H1 is refused on the public workflow");
    assert!(
        public.starts_with("403") && public.contains("of the workflow's owner group"),
        "H1 is refused on {PUBLIC_WF} by the owner-group rule: {public}"
    );
    // It no longer reads the private one: the answer is an unknown name's.
    const UNKNOWN: &str = "handover-curator-unknown";
    let private = add_step(&router, &h1_token, PRIVATE_WF, "H1 step")
        .await
        .expect_err("H1 is refused on the private workflow");
    let unknown = add_step(&router, &h1_token, UNKNOWN, "H1 step")
        .await
        .expect_err("an unknown workflow");
    assert!(private.starts_with("404"), "{private}");
    assert_eq!(private, unknown.replace(UNKNOWN, PRIVATE_WF));
    assert_eq!(
        rows(&pool).await,
        before,
        "H1's refused steps wrote nothing"
    );
    add_step(&router, &h2_token, PRIVATE_WF, "H2 step")
        .await
        .expect("H2 adds a step to the private workflow");

    // WHY the design brings a new curator: the old one does NOT follow the
    // role. R has a live holder, C1 is still attached to R, and C1 neither
    // derives G nor may write anything; and no verb re-links it to H2.
    let attached: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM role_agents \
                         WHERE agent_id = $1 AND role = $2 AND detached_at IS NULL)",
    )
    .bind(w.c1.id)
    .bind(ROLE)
    .fetch_one(&pool)
    .await
    .expect("C1's attachment");
    assert!(
        attached,
        "PREMISE: the handover left C1 attached to the role"
    );
    assert!(
        !writes(&pool, w.c1.id, w.g).await,
        "the old curator does not follow the role to its new holder"
    );
    let (may, reason) = may_run(&pool, w.c1.id).await;
    assert_eq!(
        (may, reason.as_str()),
        (false, "not_holder"),
        "ROL01 holds for the old curator, because its human does not hold R"
    );
    const PROBE: &str = "handover-curator-probe";
    let fresh = publish(&w.c1.server, PROBE, 0, Value::Null).await;
    assert!(
        fresh.is_err(),
        "the old curator publishes nothing, not even into its own group: {fresh:?}"
    );
    assert_eq!(workflow_gen(&pool, PROBE, 0).await, None);
    assert_eq!(
        try_link(&pool, w.c1.id, w.h2).await,
        Err("55000".to_string()),
        "an agent is linked to one operator, ever"
    );

    // CONTROL: the attachment is what silenced it. Detached, the same publish
    // succeeds, into its own group; the team's lineages stay closed to it.
    detach(&pool, w.c1.id).await;
    publish(&w.c1.server, PROBE, 0, Value::Null)
        .await
        .expect("detached, the old curator publishes a workflow of its own");
    let (_, owner, _) = workflow_gen(&pool, PROBE, 0).await.expect("the probe");
    assert_ne!(
        owner, w.g,
        "a detached curator's own workflow is not the team's"
    );
    is_refused_every_edit(&pool, &w, &w.c1, 3).await;
}

/// The NEXT handover. `C2` was admitted by an explicit roster row, which no
/// role assignment ends, so ending `H2`'s assignment alone leaves `H2` and
/// `C2` writing `G`. The runbook removes both rows, the curator's first: the
/// human's is refused while an agent it operates is a member.
///
/// Verified to fail: without the two removals `C2` is still admitted.
#[sqlx::test(migrations = "../../migrations")]
async fn a_curators_roster_row_outlives_its_holders_assignment(pool: PgPool) {
    let w = world(&pool).await;
    let a2 = seat_the_new_side(&pool, &w).await;
    end_assignment(&pool, w.a1).await;

    end_assignment(&pool, a2).await;
    assert!(
        writes(&pool, w.h2, w.g).await && writes(&pool, w.c2.id, w.g).await,
        "the roster rows outlive H2's assignment"
    );
    carries(&pool, &w, &w.c2, PUBLIC_WF, 1).await;

    assert_eq!(
        try_remove(&pool, w.g, w.h2).await,
        Err("GRP03".to_string()),
        "the holder's row cannot go before its curator's"
    );
    try_remove(&pool, w.g, w.c2.id).await.expect("remove C2");
    try_remove(&pool, w.g, w.h2).await.expect("remove H2");
    assert!(
        !writes(&pool, w.h2, w.g).await && !writes(&pool, w.c2.id, w.g).await,
        "neither writes G once its row is removed"
    );
    is_refused_every_edit(&pool, &w, &w.c2, 2).await;
}
