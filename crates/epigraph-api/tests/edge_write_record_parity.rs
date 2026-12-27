//! An HTTP edge write and its MCP equivalent leave the same record (backlog
//! 49efaec1): the caller's `tool.invoked` event, the same domain events with
//! the same actor and payload, and the same `provenance_log` rows.
//!
//! One arm per member of the edge write family (create, patch, delete). Each
//! runs the HTTP handler and the MCP tool with the SAME token over two edges of
//! the same shape, reads back everything each write left, replaces the ids that
//! must differ (the edge's and its endpoints') with names, and compares the
//! rest whole. Before the change an MCP write left no `provenance_log` row and
//! an HTTP write no `tool.invoked` event.
//!
//! # The instrument
//!
//! Every pool is downgraded to `epigraph_app` and the edges touch a claim
//! private to the writer's group, so `provenance_log`'s forced row security
//! (migration 421) decides each append: on a superuser pool, or over public
//! claims, an append from an unstamped session would land too. The reads back
//! use the harness superuser.
//!
//! `EpiGraphMcpFull::call_tool` needs an rmcp `RequestContext`, so the MCP arms
//! call the tool body, and the event dispatch emits through
//! `emit_tool_invoked`, the function dispatch calls.

mod viewer_fixture;

use axum::extract::{Path, State};
use axum::{Extension, Json};
use epigraph_api::middleware::bearer::{AuthContext, ViewerExtractor};
use epigraph_api::middleware::ClientType;
use epigraph_api::routes::edges::{
    create_edge, create_hierarchical_edge, delete_edge, patch_edge, relate_claims,
    CreateEdgeRequest, LinkHierarchicalRequest, PatchEdgeRequest, RelateClaimsRequest,
};
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_mcp::server::ToolCaller;
use epigraph_mcp::tools::batch_link_epistemic::batch_link_epistemic;
use epigraph_mcp::tools::edge_mutation::{do_delete_edge, do_patch_edge};
use epigraph_mcp::tools::link_epistemic::do_link_epistemic;
use epigraph_mcp::types::{DeleteEdgeParams, LinkEpistemicParams, PatchEdgeParams};
use epigraph_mcp::EpiGraphMcpFull;
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;
use viewer_fixture::{
    database_url_for, downgraded_pool, seed_agent_with_group, seed_group_claim, seed_public_claim,
};

async fn oauth_client(pool: &PgPool) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO oauth_clients (id, client_id, client_name, client_type, allowed_scopes, \
                                    granted_scopes, status, created_at, updated_at) \
         VALUES ($1, $2, 'write-record-parity', 'human', ARRAY['edges:write'], \
                 ARRAY['edges:write'], 'active', now(), now())",
    )
    .bind(id)
    .bind(id.to_string())
    .execute(pool)
    .await
    .expect("an oauth client");
    id
}

/// Both front ends over one database, on the application role, and one caller.
struct World {
    pool: PgPool,
    api: AppState,
    mcp: EpiGraphMcpFull,
    viewer: Viewer,
    auth: AuthContext,
    /// Two (group-private source, public target) pairs: HTTP's and MCP's.
    http: (Uuid, Uuid),
    over_mcp: (Uuid, Uuid),
}

async fn world(pool: &PgPool) -> World {
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(pool)
            .await
            .expect("read epigraph_app");
    assert!(!bypassrls, "epigraph_app holds BYPASSRLS: vacuous");

    let (writer, group) = seed_agent_with_group(pool, "write-record-writer").await;
    let http = (
        seed_group_claim(pool, writer, group, "parity http source").await,
        seed_public_claim(pool, writer, "parity http target").await,
    );
    let over_mcp = (
        seed_group_claim(pool, writer, group, "parity mcp source").await,
        seed_public_claim(pool, writer, "parity mcp target").await,
    );
    // The principal is the client's OWNER, so a row that recorded the client
    // twice would differ from one that did not.
    let auth = AuthContext {
        client_id: oauth_client(pool).await,
        agent_id: Some(writer),
        owner_id: Some(oauth_client(pool).await),
        client_type: ClientType::Service,
        scopes: vec!["edges:write".to_string(), "claims:write".to_string()],
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    };

    let url = database_url_for(pool).await;
    let scoped = || async {
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool")
    };
    let mut api = AppState::with_db(
        downgraded_pool(pool, "epigraph_app").await,
        ApiConfig::default(),
    );
    api.scoped = Some(scoped().await);
    api.load_entity_type_cache().await.expect("entity types");

    let raw = downgraded_pool(pool, "epigraph_app").await;
    let signer = epigraph_crypto::AgentSigner::from_bytes(&[0x49u8; 32]).expect("signer");
    let embedder = epigraph_mcp::embed::McpEmbedder::new(raw.clone(), None);
    let mcp = EpiGraphMcpFull::new(raw, signer, embedder, false).with_scoped_pool(scoped().await);
    mcp.server_agent_id().await.expect("the server's own agent");

    World {
        pool: pool.clone(),
        api,
        mcp,
        viewer: Viewer::resolve(pool, writer).await.expect("viewer"),
        auth,
        http,
        over_mcp,
    }
}

impl World {
    /// The extractor takes a `Viewer` by value, which is deliberately not `Clone`.
    async fn viewer(&self) -> ViewerExtractor {
        let writer = self.auth.agent_id.expect("the writer");
        ViewerExtractor(Viewer::resolve(&self.pool, writer).await.expect("viewer"))
    }

    fn state(&self) -> State<AppState> {
        State(self.api.clone())
    }

    fn auth(&self) -> Option<Extension<AuthContext>> {
        Some(Extension(self.auth.clone()))
    }

    async fn http_create(&self) -> Uuid {
        self.http_create_as(self.auth()).await
    }

    async fn http_create_as(&self, auth: Option<Extension<AuthContext>>) -> Uuid {
        let request = CreateEdgeRequest {
            source_id: self.http.0,
            target_id: self.http.1,
            source_type: "claim".to_string(),
            target_type: "claim".to_string(),
            relationship: "supports".to_string(),
            properties: None,
            labels: None,
            valid_from: None,
            valid_to: None,
            if_not_exists: true,
        };
        let created = create_edge(self.viewer().await, self.state(), auth, Json(request))
            .await
            .expect("POST /edges");
        created.1 .0.edge.id
    }

    async fn mcp_create(&self, auth: Option<&AuthContext>) -> Uuid {
        let answer = do_link_epistemic(
            &self.mcp,
            &self.viewer,
            LinkEpistemicParams {
                source_claim_id: self.over_mcp.0.to_string(),
                target_claim_id: self.over_mcp.1.to_string(),
                relationship: "supports".to_string(),
                properties: None,
            },
            auth,
        )
        .await
        .expect("link_epistemic");
        let text = &answer.content[0].as_text().expect("text").text;
        let answer: Value = serde_json::from_str(text).expect("json");
        answer["edge_id"].as_str().unwrap().parse().expect("uuid")
    }

    /// Every domain event and `provenance_log` row the writes of `edge` left,
    /// oldest first, with the ids of `edge` and its `ends` named.
    async fn record(&self, edge: Uuid, ends: (Uuid, Uuid)) -> Value {
        let events: Vec<Value> = sqlx::query_scalar(
            "SELECT jsonb_build_object('type', event_type, 'actor', actor_id, \
                                       'payload', payload) \
               FROM events WHERE payload->>'edge_id' = $1 ORDER BY graph_version",
        )
        .bind(edge.to_string())
        .fetch_all(&self.pool)
        .await
        .expect("events");
        let rows: Vec<Value> = sqlx::query_scalar(
            "SELECT to_jsonb(p) - 'id' - 'created_at' - 'content_hash' \
               FROM provenance_log p WHERE record_id = $1 ORDER BY created_at",
        )
        .bind(edge)
        .fetch_all(&self.pool)
        .await
        .expect("provenance_log");
        let named = json!({ "events": events, "provenance_log": rows })
            .to_string()
            .replace(&edge.to_string(), "EDGE")
            .replace(&ends.0.to_string(), "SOURCE")
            .replace(&ends.1.to_string(), "TARGET");
        serde_json::from_str(&named).expect("json")
    }

    async fn content_hashes(&self, edge: Uuid, action: &str) -> Vec<Vec<u8>> {
        sqlx::query_scalar(
            "SELECT content_hash FROM provenance_log WHERE record_id = $1 AND action = $2",
        )
        .bind(edge)
        .bind(action)
        .fetch_all(&self.pool)
        .await
        .expect("content_hash")
    }

    /// `(tool, actor, client_id, transport, read_only)` of each call, in order.
    async fn calls(&self) -> Vec<Value> {
        sqlx::query_scalar(
            "SELECT payload || jsonb_build_object('actor', actor_id) \
               FROM events WHERE event_type = 'tool.invoked' ORDER BY graph_version",
        )
        .fetch_all(&self.pool)
        .await
        .expect("tool.invoked")
    }

    /// The row every write of this token leaves, for `action`.
    fn expected_row(&self, action: &str, group: Value, patch: Value) -> Value {
        json!({
            "record_type": "edge",
            "record_id": "EDGE",
            "action": action,
            "submitted_by": self.auth.client_id,
            "principal_id": self.auth.owner_id,
            "authorization_chain": [epigraph_db::repos::provenance::AUTO_POLICY_AUTHORIZER_ID],
            "authorization_type": "auto_policy",
            "provenance_sig": "\\x",
            "token_jti": self.auth.jti,
            "scopes_used": self.auth.scopes,
            "patch_payload": patch,
            "owner_group_id": group,
            "visibility": "group",
            "co_owner_group_id": null,
            "tenancy_basis": "record",
        })
    }

    async fn owner_group(&self, edge: Uuid) -> Value {
        let group: Uuid = sqlx::query_scalar("SELECT owner_group_id FROM edges WHERE id = $1")
            .bind(edge)
            .fetch_one(&self.pool)
            .await
            .expect("the edge");
        json!(group)
    }
}

fn types(record: &Value) -> Vec<&str> {
    let events = record["events"].as_array().expect("events");
    events.iter().map(|e| e["type"].as_str().unwrap()).collect()
}

#[sqlx::test(migrations = "../../migrations")]
async fn edge_create_leaves_the_same_record(pool: PgPool) {
    let w = world(&pool).await;
    let http = w.http_create().await;
    let mcp = w.mcp_create(Some(&w.auth)).await;

    let over_http = w.record(http, w.http).await;
    assert_eq!(over_http, w.record(mcp, w.over_mcp).await);
    assert_eq!(types(&over_http), ["edge.added"]);
    assert_eq!(over_http["events"][0]["actor"], json!(w.auth.agent_id));
    let group = w.owner_group(http).await;
    assert_eq!(
        over_http["provenance_log"],
        json!([w.expected_row("create", group, Value::Null)])
    );
    for (edge, ends) in [(http, w.http), (mcp, w.over_mcp)] {
        let hashed = format!("{}:supports:{}", ends.0, ends.1);
        assert_eq!(
            w.content_hashes(edge, "create").await,
            [blake3::hash(hashed.as_bytes()).as_bytes().to_vec()]
        );
    }

    // Asserted again, neither channel records a second creation.
    assert_eq!(w.http_create().await, http);
    assert_eq!(w.mcp_create(Some(&w.auth)).await, mcp);
    assert_eq!(w.record(http, w.http).await, over_http);
    assert_eq!(w.record(mcp, w.over_mcp).await, over_http);
}

#[sqlx::test(migrations = "../../migrations")]
async fn edge_patch_leaves_the_same_record(pool: PgPool) {
    let w = world(&pool).await;
    let http = w.http_create().await;
    let mcp = w.mcp_create(Some(&w.auth)).await;

    let until = "2031-02-03T04:05:06Z";
    for (properties, valid_to) in [(Some(json!({"note": "n"})), None), (None, Some(until))] {
        let request = PatchEdgeRequest {
            valid_to: valid_to.map(|t| t.parse().expect("rfc3339")),
            properties: properties.clone(),
        };
        let _ = patch_edge(
            w.viewer().await,
            w.state(),
            w.auth(),
            Path(http),
            Json(request),
        )
        .await
        .expect("PATCH /edges/:id");
        let params = PatchEdgeParams {
            edge_id: mcp.to_string(),
            valid_to: valid_to.map(str::to_string),
            properties,
        };
        do_patch_edge(&w.mcp, &w.viewer, params, Some(&w.auth))
            .await
            .expect("patch_edge");
    }

    let over_http = w.record(http, w.http).await;
    assert_eq!(over_http, w.record(mcp, w.over_mcp).await);
    assert_eq!(
        types(&over_http),
        ["edge.added", "edge.updated", "edge.updated", "edge.retired"]
    );
    let group = w.owner_group(http).await;
    assert_eq!(
        over_http["provenance_log"].as_array().unwrap()[1..],
        [
            w.expected_row(
                "patch",
                group.clone(),
                json!({"valid_to": null, "properties": {"note": "n"}})
            ),
            w.expected_row(
                "patch",
                group,
                json!({"valid_to": until, "properties": null})
            ),
        ]
    );
    // The hash covers the diff, so it too is the same on both channels.
    let hashes = w.content_hashes(http, "patch").await;
    assert_eq!(hashes, w.content_hashes(mcp, "patch").await);
    assert_ne!(hashes[0], hashes[1]);
}

#[sqlx::test(migrations = "../../migrations")]
async fn edge_delete_leaves_the_same_record(pool: PgPool) {
    let w = world(&pool).await;
    let http = w.http_create().await;
    let mcp = w.mcp_create(Some(&w.auth)).await;

    delete_edge(w.viewer().await, w.state(), w.auth(), Path(http))
        .await
        .expect("DELETE /edges/:id");
    let params = DeleteEdgeParams {
        edge_id: mcp.to_string(),
    };
    do_delete_edge(&w.mcp, &w.viewer, params, Some(&w.auth))
        .await
        .expect("delete_edge");

    let over_http = w.record(http, w.http).await;
    assert_eq!(over_http, w.record(mcp, w.over_mcp).await);
    assert_eq!(types(&over_http), ["edge.added", "edge.deleted"]);
    let group = w.owner_group(http).await;
    assert_eq!(
        over_http["provenance_log"][1],
        w.expected_row("delete", group, Value::Null)
    );
    for edge in [http, mcp] {
        assert_eq!(
            w.content_hashes(edge, "delete").await,
            [blake3::hash(edge.as_bytes()).as_bytes().to_vec()]
        );
    }
}

/// The batch link tool records each edge it creates, and a dry run, which
/// rolls its transaction back, leaves nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn the_batch_link_tool_records_as_the_single_one(pool: PgPool) {
    let w = world(&pool).await;
    let batch = |dry_run: bool| {
        let params = serde_json::from_value(json!({
            "edges": [{
                "source_claim_id": w.over_mcp.0,
                "target_claim_id": w.over_mcp.1,
                "relationship": "supports",
            }],
            "dry_run": dry_run,
        }))
        .expect("params");
        batch_link_epistemic(&w.mcp, &w.viewer, params, Some(&w.auth))
    };
    let http = w.http_create().await;
    let left = || async {
        sqlx::query_as::<_, (i64, i64)>(
            "SELECT (SELECT count(*) FROM provenance_log), \
                    (SELECT count(*) FROM events WHERE event_type = 'edge.added')",
        )
        .fetch_one(&w.pool)
        .await
        .expect("counts")
    };
    assert_eq!(left().await, (1, 1), "the HTTP edge's own");

    batch(true).await.expect("dry run");
    assert_eq!(left().await, (1, 1), "a dry run leaves no record");

    batch(false).await.expect("batch_link_epistemic");
    let mcp: Uuid = sqlx::query_scalar("SELECT id FROM edges WHERE source_id = $1")
        .bind(w.over_mcp.0)
        .fetch_one(&w.pool)
        .await
        .expect("the batch's edge");
    assert_eq!(
        w.record(mcp, w.over_mcp).await,
        w.record(http, w.http).await
    );
}

/// Every HTTP edge write route leaves its caller's `tool.invoked` event, with
/// the payload keys, actor and client an MCP call's has; a call whose write is
/// then refused leaves it too, as over MCP.
#[sqlx::test(migrations = "../../migrations")]
async fn every_http_edge_write_records_its_caller(pool: PgPool) {
    let w = world(&pool).await;
    let edge = w.http_create().await;
    let request = PatchEdgeRequest {
        valid_to: None,
        properties: Some(json!({"note": "n"})),
    };
    let _ = patch_edge(
        w.viewer().await,
        w.state(),
        w.auth(),
        Path(edge),
        Json(request),
    )
    .await
    .expect("PATCH");
    delete_edge(w.viewer().await, w.state(), w.auth(), Path(edge))
        .await
        .expect("DELETE");
    let request = LinkHierarchicalRequest {
        source_claim_id: w.http.0,
        // The writer's own claim: one attaches a child only where one writes.
        target_claim_id: w.over_mcp.0,
        relationship: "decomposes_to".to_string(),
        properties: None,
    };
    let _ = create_hierarchical_edge(w.viewer().await, w.state(), w.auth(), Json(request))
        .await
        .expect("POST /edges/hierarchical");
    let request = RelateClaimsRequest {
        target_claim_id: w.http.1,
        properties: None,
    };
    let related = relate_claims(
        w.viewer().await,
        w.state(),
        w.auth(),
        Path(w.http.0),
        Json(request),
    )
    .await
    .expect("POST /claims/:id/relate");
    delete_edge(w.viewer().await, w.state(), w.auth(), Path(Uuid::new_v4()))
        .await
        .expect_err("an unknown edge");
    w.mcp
        .emit_tool_invoked("delete_edge", ToolCaller::Http(Some(&w.auth)))
        .await;

    let call = |tool: &str, transport: &str| {
        json!({
            "tool": tool,
            "transport": transport,
            "read_only": false,
            "client_id": w.auth.client_id,
            "actor": w.auth.agent_id,
        })
    };
    assert_eq!(
        w.calls().await,
        [
            call("create_edge", "rest"),
            call("patch_edge", "rest"),
            call("delete_edge", "rest"),
            call("create_hierarchical_edge", "rest"),
            call("relate_claims", "rest"),
            call("delete_edge", "rest"),
            call("delete_edge", "http"),
        ]
    );

    // `relate_claims` records each of its two edges as a creation, in the
    // orientation it is stored in.
    let ids = related.1 .0["edge_ids"].as_array().expect("ids").clone();
    for (id, ends) in ids.iter().zip([w.http, (w.http.1, w.http.0)]) {
        let id: Uuid = id.as_str().unwrap().parse().expect("uuid");
        let record = w.record(id, ends).await;
        assert_eq!(types(&record), ["edge.added"]);
        assert_eq!(record["events"][0]["payload"]["source_id"], "SOURCE");
        assert_eq!(record["events"][0]["payload"]["target_id"], "TARGET");
        assert_eq!(record["provenance_log"].as_array().unwrap().len(), 1);
    }
}

/// A call refused for its scope is not recorded: `check_scopes` comes before the
/// `tool.invoked` event in every edge write handler, and nothing else is left.
#[sqlx::test(migrations = "../../migrations")]
async fn a_call_refused_for_its_scope_leaves_no_event(pool: PgPool) {
    let w = world(&pool).await;
    let edge = w.http_create().await;
    let left = || async {
        let counts: (i64, i64, i64) = sqlx::query_as(
            "SELECT (SELECT count(*) FROM events), (SELECT count(*) FROM provenance_log), \
                    (SELECT count(*) FROM edges)",
        )
        .fetch_one(&w.pool)
        .await
        .expect("counts");
        counts
    };
    let before = left().await;
    assert_eq!(
        w.calls().await.len(),
        1,
        "CALIBRATION: the scoped call is recorded"
    );

    let mut weak = w.auth.clone();
    weak.scopes = vec!["edges:read".to_string(), "claims:write".to_string()];
    let weak = || Some(Extension(weak.clone()));
    let create = CreateEdgeRequest {
        source_id: w.over_mcp.0,
        target_id: w.over_mcp.1,
        source_type: "claim".to_string(),
        target_type: "claim".to_string(),
        relationship: "supports".to_string(),
        properties: None,
        labels: None,
        valid_from: None,
        valid_to: None,
        if_not_exists: true,
    };
    let patch = PatchEdgeRequest {
        valid_to: None,
        properties: Some(json!({"note": "n"})),
    };
    let link = LinkHierarchicalRequest {
        source_claim_id: w.http.0,
        target_claim_id: w.over_mcp.0,
        relationship: "decomposes_to".to_string(),
        properties: None,
    };
    let relate = RelateClaimsRequest {
        target_claim_id: w.http.1,
        properties: None,
    };
    let refusals = [
        create_edge(w.viewer().await, w.state(), weak(), Json(create))
            .await
            .err(),
        patch_edge(w.viewer().await, w.state(), weak(), Path(edge), Json(patch))
            .await
            .err(),
        delete_edge(w.viewer().await, w.state(), weak(), Path(edge))
            .await
            .err(),
        create_hierarchical_edge(w.viewer().await, w.state(), weak(), Json(link))
            .await
            .err(),
        relate_claims(
            w.viewer().await,
            w.state(),
            weak(),
            Path(w.http.0),
            Json(relate),
        )
        .await
        .err(),
    ];
    for refusal in refusals {
        let refusal = format!("{:?}", refusal.expect("refused"));
        assert!(refusal.contains("edges:write"), "by its scope: {refusal}");
    }
    assert_eq!(left().await, before, "(events, provenance rows, edges)");
}

/// Collects what a `tracing` subscriber writes.
#[derive(Clone, Default)]
struct Captured(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The span of each provenance append names the record and the action, and
/// neither the patch's content nor the ids and scopes of the caller's token.
#[sqlx::test(migrations = "../../migrations")]
async fn a_provenance_append_logs_no_patch_content_or_token(pool: PgPool) {
    use epigraph_db::ProvenanceRepository;
    use tracing_subscriber::fmt::format::FmtSpan;

    let (client, principal) = (oauth_client(&pool).await, oauth_client(&pool).await);
    let (writer, _) = seed_agent_with_group(&pool, "append-span").await;
    let claim = seed_public_claim(&pool, writer, "append span").await;
    let jti = Uuid::new_v4();
    let scopes = ["scope-sentinel".to_string()];
    let chain = [epigraph_db::repos::provenance::AUTO_POLICY_AUTHORIZER_ID];
    let patch = json!({"note": "patch-sentinel"});
    let mut conn = pool.acquire().await.expect("a connection");

    let captured = Captured::default();
    let writer = captured.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .with_span_events(FmtSpan::NEW)
        .with_writer(move || writer.clone())
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    ProvenanceRepository::append(
        &pool,
        "claim",
        claim,
        "patch",
        client,
        principal,
        &chain,
        "auto_policy",
        &[7; 32],
        &[],
        jti,
        &scopes,
        Some(&patch),
    )
    .await
    .expect("append");
    ProvenanceRepository::append_conn(
        &mut conn,
        "claim",
        claim,
        "patch",
        client,
        principal,
        &chain,
        "auto_policy",
        &[7; 32],
        &[],
        jti,
        &scopes,
        Some(&patch),
    )
    .await
    .expect("append_conn");
    drop(guard);

    let log = String::from_utf8(captured.0.lock().unwrap().clone()).expect("utf-8");
    for span in ["append{", "append_conn{"] {
        assert!(
            log.lines()
                .any(|l| l.contains(span) && l.contains(&claim.to_string())),
            "CALIBRATION: the {span} span is captured with its record: {log}"
        );
    }
    for absent in [
        "patch-sentinel",
        "scope-sentinel",
        &jti.to_string(),
        &client.to_string(),
        &principal.to_string(),
    ] {
        assert!(!log.contains(absent), "{absent} was logged: {log}");
    }
}

/// A `provenance_log` row the database refuses costs neither channel its edge
/// or the edge's event, and a call with no token (stdio) leaves the event only.
#[sqlx::test(migrations = "../../migrations")]
async fn a_refused_or_absent_provenance_row_keeps_the_write(pool: PgPool) {
    let w = world(&pool).await;
    // `submitted_by` references `oauth_clients`, where this client is not.
    let mut ghost = w.auth.clone();
    ghost.client_id = Uuid::new_v4();
    let http = w.http_create_as(Some(Extension(ghost.clone()))).await;
    let mcp = w.mcp_create(Some(&ghost)).await;
    for (edge, ends) in [(http, w.http), (mcp, w.over_mcp)] {
        let record = w.record(edge, ends).await;
        assert_eq!(types(&record), ["edge.added"], "{record}");
        assert_eq!(record["provenance_log"], json!([]));
        assert_ne!(w.owner_group(edge).await, Value::Null, "the edge landed");
    }

    // stdio: the server's own agent, between two claims it can read.
    let own = w.mcp.server_agent_id().await.expect("agent");
    let viewer = Viewer::resolve(&w.pool, own).await.expect("viewer");
    let answer = do_link_epistemic(
        &w.mcp,
        &viewer,
        LinkEpistemicParams {
            source_claim_id: w.http.1.to_string(),
            target_claim_id: w.over_mcp.1.to_string(),
            relationship: "supports".to_string(),
            properties: None,
        },
        None,
    )
    .await
    .expect("link_epistemic over stdio");
    let answer: Value =
        serde_json::from_str(&answer.content[0].as_text().expect("text").text).expect("json");
    let edge = answer["edge_id"].as_str().unwrap().parse().expect("uuid");
    let record = w.record(edge, (w.http.1, w.over_mcp.1)).await;
    assert_eq!(types(&record), ["edge.added"]);
    assert_eq!(record["events"][0]["actor"], json!(own));
    assert_eq!(record["provenance_log"], json!([]));
}

impl World {
    /// `PATCH /edges/:id` setting `properties.note`, as `auth`.
    async fn http_patch_note(&self, edge: Uuid, auth: &AuthContext) -> Result<(), String> {
        let request = PatchEdgeRequest {
            valid_to: None,
            properties: Some(json!({"note": "n"})),
        };
        patch_edge(
            self.viewer().await,
            self.state(),
            Some(Extension(auth.clone())),
            Path(edge),
            Json(request),
        )
        .await
        .map(|_| ())
        .map_err(|e| format!("{e:?}"))
    }

    /// The edge's `properties.note`, and its `patch` rows in `provenance_log`.
    async fn patched(&self, edge: Uuid) -> (Option<String>, i64) {
        sqlx::query_as(
            "SELECT e.properties->>'note', \
                    (SELECT count(*) FROM provenance_log p \
                      WHERE p.record_id = e.id AND p.action = 'patch') \
               FROM edges e WHERE e.id = $1",
        )
        .bind(edge)
        .fetch_one(&self.pool)
        .await
        .expect("the edge")
    }
}

/// A patch does not depend on its `provenance_log` row: one the database
/// refuses costs neither channel the patch or its event.
#[sqlx::test(migrations = "../../migrations")]
async fn a_refused_provenance_row_keeps_the_patch(pool: PgPool) {
    let w = world(&pool).await;
    let http = w.http_create().await;
    let mcp = w.mcp_create(Some(&w.auth)).await;
    // `submitted_by` references `oauth_clients`, where this client is not.
    let mut ghost = w.auth.clone();
    ghost.client_id = Uuid::new_v4();

    w.http_patch_note(http, &ghost)
        .await
        .expect("PATCH /edges/:id");
    let params = PatchEdgeParams {
        edge_id: mcp.to_string(),
        valid_to: None,
        properties: Some(json!({"note": "n"})),
    };
    do_patch_edge(&w.mcp, &w.viewer, params, Some(&ghost))
        .await
        .expect("patch_edge");
    for (edge, ends) in [(http, w.http), (mcp, w.over_mcp)] {
        assert_eq!(w.patched(edge).await, (Some("n".to_string()), 0));
        let record = w.record(edge, ends).await;
        assert_eq!(types(&record), ["edge.added", "edge.updated"], "{record}");
    }
}

/// The patch's `provenance_log` row is written on the patch's transaction: a
/// patch whose COMMIT fails leaves no row for it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_patch_that_does_not_commit_leaves_no_provenance_row(pool: PgPool) {
    let w = world(&pool).await;
    let edge = w.http_create().await;
    sqlx::raw_sql(
        "CREATE FUNCTION test_fail_commit() RETURNS trigger LANGUAGE plpgsql AS $$ \
         BEGIN RAISE EXCEPTION 'test: the commit fails'; END $$; \
         CREATE CONSTRAINT TRIGGER test_fail_commit AFTER UPDATE ON edges \
         DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION test_fail_commit();",
    )
    .execute(&pool)
    .await
    .expect("install the failing commit");
    let failed = w
        .http_patch_note(edge, &w.auth)
        .await
        .expect_err("the commit fails");
    assert!(failed.contains("Failed to commit the patch"), "{failed}");
    assert_eq!(w.patched(edge).await, (None, 0));

    sqlx::raw_sql("DROP TRIGGER test_fail_commit ON edges")
        .execute(&pool)
        .await
        .expect("drop the failing commit");
    w.http_patch_note(edge, &w.auth)
        .await
        .expect("control: the same patch commits");
    assert_eq!(w.patched(edge).await, (Some("n".to_string()), 1));
}
