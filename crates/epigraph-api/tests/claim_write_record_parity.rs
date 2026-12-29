//! An HTTP claim write and its MCP equivalent leave the same record (backlog
//! 49efaec1): the caller's `tool.invoked` event, the same `claim.created` or
//! `claim.updated` event, and the same `provenance_log` row.
//!
//! The claim half of `edge_write_record_parity.rs`, on the same instrument:
//! every pool is downgraded to `epigraph_app`, the claims are private to the
//! writer's group unless an arm says otherwise, both front ends act with the
//! SAME token, and the reads back use the harness superuser.
//!
//! The one difference is asserted here too: a row the database refuses costs
//! `PATCH /api/v1/claims/:id` its patch, and MCP `patch_claim` only the row.

mod viewer_fixture;

use axum::extract::{Path, State};
use axum::response::IntoResponse;
use axum::{Extension, Json};
use epigraph_api::errors::ApiError;
use epigraph_api::middleware::bearer::{AuthContext, RequireScopeWrite, ViewerExtractor};
use epigraph_api::middleware::ClientType;
use epigraph_api::routes::claims::{create_claim, patch_claim, update_claim, update_labels};
use epigraph_api::routes::submit::submit_packet;
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_db::visibility::Viewer;
use epigraph_db::{EventRepository, ScopedPool, SessionGucMode};
use epigraph_mcp::server::ToolCaller;
use epigraph_mcp::tools::{batch, claims as mcp_claims, memory};
use epigraph_mcp::EpiGraphMcpFull;
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;
use viewer_fixture::{
    database_url_for, downgraded_pool, seed_agent_with_group, seed_group_claim, seed_public_claim,
    seed_reasoning_trace,
};

const CONFIDENCE: f64 = 0.8;

/// An active client bound to `agent`, granted `claims:admin` (which only the
/// admin arm's token carries).
async fn oauth_client(pool: &PgPool, agent: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO oauth_clients (id, client_id, client_name, client_type, allowed_scopes, \
                                    granted_scopes, status, agent_id) \
         VALUES ($1, $2, 'claim-record-parity', 'human', ARRAY['claims:write', 'claims:admin'], \
                 ARRAY['claims:write', 'claims:admin'], 'active', $3)",
    )
    .bind(id)
    .bind(id.to_string())
    .bind(agent)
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
    writer: Uuid,
    group: Uuid,
    viewer: Viewer,
    auth: AuthContext,
}

async fn world(pool: &PgPool) -> World {
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(pool)
            .await
            .expect("read epigraph_app");
    assert!(!bypassrls, "epigraph_app holds BYPASSRLS: vacuous");

    let (writer, group) = seed_agent_with_group(pool, "claim-record-writer").await;
    // The principal is the client's OWNER, so a row that recorded the client
    // twice would differ from one that did not.
    let (owner, _) = seed_agent_with_group(pool, "claim-record-owner").await;
    let auth = AuthContext {
        client_id: oauth_client(pool, writer).await,
        agent_id: Some(writer),
        owner_id: Some(oauth_client(pool, owner).await),
        client_type: ClientType::Human,
        scopes: vec!["claims:write".to_string()],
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
    let signer = epigraph_crypto::AgentSigner::from_bytes(&[0x4au8; 32]).expect("signer");
    let embedder = epigraph_mcp::embed::McpEmbedder::new(raw.clone(), None);
    let mcp = EpiGraphMcpFull::new(raw, signer, embedder, false).with_scoped_pool(scoped().await);
    mcp.server_agent_id().await.expect("the server's own agent");

    World {
        pool: pool.clone(),
        api,
        mcp,
        writer,
        group,
        viewer: Viewer::resolve(pool, writer).await.expect("viewer"),
        auth,
    }
}

fn from<T: DeserializeOwned>(value: Value) -> T {
    serde_json::from_value(value).expect("a well-formed request")
}

/// New evidence each time: `submit_claim` refuses a repeat of the evidence, and
/// the arms that submit twice want the dedup hit.
fn submission(content: &str) -> Value {
    json!({
        "content": content,
        "methodology": "direct_observation",
        "evidence_data": format!("evidence {} for {content}", Uuid::new_v4()),
        "evidence_type": "empirical",
        "confidence": CONFIDENCE,
        "visibility": "private",
    })
}

fn packet(author: Uuid, content: &str, key: Option<&str>) -> Value {
    let evidence = format!("evidence for {content}");
    json!({
        "claim": {
            "content": content, "initial_truth": 0.7, "agent_id": author, "idempotency_key": key,
        },
        "evidence": [{
            "content_hash": blake3::hash(evidence.as_bytes()).to_hex().to_string(),
            "evidence_type": {
                "type": "observation", "observed_at": chrono::Utc::now(),
                "method": "test", "location": null,
            },
            "raw_content": evidence,
            "signature": null,
        }],
        "reasoning_trace": {
            "methodology": "deductive",
            "inputs": [{"type": "evidence", "index": 0}],
            "confidence": 0.7,
            "explanation": "test",
            "signature": null,
        },
        "signature": "0".repeat(128),
    })
}

fn answer(result: &rmcp::model::CallToolResult) -> Value {
    serde_json::from_str(&result.content[0].as_text().expect("text").text).expect("json")
}

fn id_of(value: &Value) -> Uuid {
    value.as_str().expect("an id").parse().expect("uuid")
}

impl World {
    /// The extractor takes a `Viewer` by value, which is deliberately not `Clone`.
    async fn viewer(&self) -> ViewerExtractor {
        ViewerExtractor(
            Viewer::resolve(&self.pool, self.writer)
                .await
                .expect("viewer"),
        )
    }

    fn state(&self) -> State<AppState> {
        State(self.api.clone())
    }

    /// `POST /api/v1/claims`, private, at the truth MCP stores for
    /// [`CONFIDENCE`]: `claim.created` carries it.
    async fn http_create(&self, auth: &AuthContext, content: &str) -> Uuid {
        let truth = CONFIDENCE * epigraph_engine::calibration::agent_assessment_weight();
        let request = json!({
            "content": content,
            "agent_id": self.writer,
            "initial_truth": truth,
            "visibility": "private",
            "if_not_exists": true,
        });
        create_claim(
            self.viewer().await,
            self.state(),
            Some(Extension(auth.clone())),
            Json(from(request)),
        )
        .await
        .expect("POST /claims")
        .0
        .id
    }

    async fn mcp_create(&self, auth: Option<&AuthContext>, content: &str) -> Uuid {
        let result =
            mcp_claims::submit_claim(&self.mcp, &self.viewer, from(submission(content)), auth)
                .await
                .expect("submit_claim");
        id_of(&answer(&result)["claim_id"])
    }

    async fn http_patch(
        &self,
        auth: &AuthContext,
        claim: Uuid,
        patch: &Value,
    ) -> Result<(), ApiError> {
        patch_claim(
            self.viewer().await,
            self.state(),
            Some(Extension(auth.clone())),
            Path(claim),
            Json(from(patch.clone())),
        )
        .await
        .map(|_| ())
    }

    async fn mcp_patch(&self, auth: &AuthContext, claim: Uuid, patch: &Value) -> Value {
        let mut params = patch.clone();
        params["claim_id"] = json!(claim);
        let result = mcp_claims::patch_claim(&self.mcp, &self.viewer, from(params), Some(auth))
            .await
            .expect("patch_claim");
        answer(&result)
    }

    /// `POST /api/v1/submit/packet`, answering the claim's id.
    async fn submit_packet(&self, content: &str, key: Option<&str>) -> Uuid {
        let response = submit_packet(
            RequireScopeWrite(self.auth.clone()),
            self.viewer().await,
            self.state(),
            Ok(Json(from(packet(self.writer, content, key)))),
        )
        .await
        .into_response();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        assert!(
            status.is_success(),
            "{status}: {}",
            String::from_utf8_lossy(&body)
        );
        id_of(&serde_json::from_slice::<Value>(&body).expect("json")["claim_id"])
    }

    /// Every event naming `claim`, oldest first, with its id replaced.
    async fn events(&self, claim: Uuid) -> Vec<Value> {
        let events: Vec<Value> = sqlx::query_scalar(
            "SELECT jsonb_build_object('type', event_type, 'actor', actor_id, \
                                       'payload', payload) \
               FROM events WHERE payload->>'claim_id' = $1 ORDER BY graph_version",
        )
        .bind(claim.to_string())
        .fetch_all(&self.pool)
        .await
        .expect("events");
        let named = json!(events)
            .to_string()
            .replace(&claim.to_string(), "CLAIM");
        serde_json::from_str(&named).expect("json")
    }

    /// The `provenance_log` rows of `claim`, oldest first, whole but for the
    /// row's own id and time.
    async fn rows(&self, claim: Uuid) -> Vec<Value> {
        sqlx::query_scalar(
            "SELECT to_jsonb(p) - 'id' - 'created_at' \
               FROM provenance_log p WHERE record_id = $1 ORDER BY created_at",
        )
        .bind(claim)
        .fetch_all(&self.pool)
        .await
        .expect("provenance_log")
    }

    /// The row a write of `auth`'s leaves for `claim`: the claim's own tenancy,
    /// and the hash of `hashed`.
    async fn row(
        &self,
        auth: &AuthContext,
        claim: Uuid,
        action: &str,
        hashed: &[u8],
        patch: Value,
    ) -> Value {
        let (group, visibility): (Uuid, String) =
            sqlx::query_as("SELECT owner_group_id, visibility::text FROM claims WHERE id = $1")
                .bind(claim)
                .fetch_one(&self.pool)
                .await
                .expect("the claim");
        json!({
            "record_type": "claim",
            "record_id": claim,
            "action": action,
            "submitted_by": auth.client_id,
            "principal_id": auth.owner_id,
            "authorization_chain": [epigraph_db::repos::provenance::AUTO_POLICY_AUTHORIZER_ID],
            "authorization_type": "auto_policy",
            "content_hash": format!("\\x{}", blake3::hash(hashed).to_hex()),
            "provenance_sig": "\\x",
            "token_jti": auth.jti,
            "scopes_used": auth.scopes,
            "patch_payload": patch,
            "owner_group_id": group,
            "visibility": visibility,
            "co_owner_group_id": null,
            "tenancy_basis": "record",
        })
    }

    /// The one row a creation leaves: over the claim's stored content.
    async fn create_row(&self, claim: Uuid) -> Value {
        let content: String = sqlx::query_scalar("SELECT content FROM claims WHERE id = $1")
            .bind(claim)
            .fetch_one(&self.pool)
            .await
            .expect("the claim");
        self.row(&self.auth, claim, "create", content.as_bytes(), Value::Null)
            .await
    }

    async fn patch_row(&self, auth: &AuthContext, claim: Uuid, changed: Value) -> Value {
        let hashed = serde_json::to_vec(&changed).expect("bytes");
        self.row(auth, claim, "patch", &hashed, changed).await
    }

    /// Each `tool.invoked` payload, with its actor, in order.
    async fn calls(&self) -> Vec<Value> {
        sqlx::query_scalar(
            "SELECT payload || jsonb_build_object('actor', actor_id) \
               FROM events WHERE event_type = 'tool.invoked' ORDER BY graph_version",
        )
        .fetch_all(&self.pool)
        .await
        .expect("tool.invoked")
    }

    async fn properties(&self, claim: Uuid) -> Value {
        sqlx::query_scalar("SELECT properties FROM claims WHERE id = $1")
            .bind(claim)
            .fetch_one(&self.pool)
            .await
            .expect("the claim")
    }
}

fn types(events: &[Value]) -> Vec<&str> {
    events.iter().map(|e| e["type"].as_str().unwrap()).collect()
}

/// The event of a patch by `actor` that changed `fields`, as [`World::events`]
/// gives it.
fn updated(actor: Uuid, fields: &[&str]) -> Value {
    json!({
        "type": "claim.updated",
        "actor": actor,
        "payload": {"claim_id": "CLAIM", "changed": fields},
    })
}

#[sqlx::test(migrations = "../../migrations")]
async fn claim_create_leaves_the_same_record(pool: PgPool) {
    let w = world(&pool).await;
    let http = w.http_create(&w.auth, "parity over http").await;
    let mcp = w.mcp_create(Some(&w.auth), "parity over mcp").await;

    let (over_http, over_mcp) = (w.events(http).await, w.events(mcp).await);
    assert_eq!(types(&over_http), ["claim.created"]);
    assert_eq!(over_http[0]["actor"], json!(w.writer));
    assert_eq!(over_http, over_mcp);
    // Nor does either leave a domain event that does not name its claim.
    let left: Vec<String> = sqlx::query_scalar(
        "SELECT event_type FROM events \
          WHERE event_type NOT IN ('tool.invoked', 'agent.registered') ORDER BY graph_version",
    )
    .fetch_all(&pool)
    .await
    .expect("events");
    assert_eq!(left, ["claim.created", "claim.created"]);

    for claim in [http, mcp] {
        let row = w.create_row(claim).await;
        assert_eq!(row["owner_group_id"], json!(w.group), "CALIBRATION");
        assert_eq!(row["visibility"], "group", "CALIBRATION");
        assert_eq!(w.rows(claim).await, [row]);
    }

    // Asserted again, neither front end records a second creation.
    assert_eq!(w.http_create(&w.auth, "parity over http").await, http);
    assert_eq!(w.mcp_create(Some(&w.auth), "parity over mcp").await, mcp);
    for claim in [http, mcp] {
        assert_eq!(w.rows(claim).await.len(), 1);
        assert_eq!(w.events(claim).await, over_http);
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn claim_patch_leaves_the_same_record(pool: PgPool) {
    let w = world(&pool).await;
    let http = seed_group_claim(&pool, w.writer, w.group, "patched over http").await;
    let mcp = seed_group_claim(&pool, w.writer, w.group, "patched over mcp").await;
    // The fixture points its claim at the trace, so it is given a third one.
    let traced = seed_group_claim(&pool, w.writer, w.group, "traced").await;
    let trace = seed_reasoning_trace(&pool, traced, "deductive").await;
    assert_eq!(w.properties(http).await, json!({}), "CALIBRATION");

    // `(the patch, the changes its row lists)`.
    let patches = [
        (
            json!({"properties": {"note": "n"}}),
            json!([{"field": "properties", "before": {}, "after": {"note": "n"}}]),
        ),
        (
            json!({"add_labels": ["b", "a"]}),
            json!([{"field": "labels", "before": [], "after": ["a", "b"]}]),
        ),
        // Nothing changes: the call still leaves its row, with no change in it.
        (json!({"add_labels": ["b"]}), json!([])),
        (
            json!({"trace_id": trace, "properties": {"more": 1}, "remove_labels": ["a"]}),
            json!([
                {"field": "trace_id", "before": null, "after": trace},
                {"field": "properties", "before": {"note": "n"}, "after": {"note": "n", "more": 1}},
                {"field": "labels", "before": ["a", "b"], "after": ["b"]},
            ]),
        ),
    ];
    for (patch, _) in &patches {
        w.http_patch(&w.auth, http, patch).await.expect("PATCH");
        let answer = w.mcp_patch(&w.auth, mcp, patch).await;
        assert_eq!(answer["admin_path"], json!(false));
    }

    for claim in [http, mcp] {
        let mut expected = Vec::new();
        for (_, changed) in &patches {
            expected.push(w.patch_row(&w.auth, claim, changed.clone()).await);
        }
        assert_eq!(w.rows(claim).await, expected);
        // The names of the changed fields and none of their values; no event
        // for the third patch, which changed nothing.
        assert_eq!(
            w.events(claim).await,
            [
                updated(w.writer, &["properties"]),
                updated(w.writer, &["labels"]),
                updated(w.writer, &["trace_id", "properties", "labels"]),
            ]
        );
    }

    // Both claims are their group's: a reader outside it sees no such event.
    let (stranger, _) = seed_agent_with_group(&pool, "claim-record-stranger").await;
    for (reader, seen) in [(w.writer, 6), (stranger, 0)] {
        let viewer = Viewer::resolve(&pool, reader).await.expect("viewer");
        let events = EventRepository::list(&pool, &viewer, Some("claim.updated"), None, None, 50)
            .await
            .expect("list");
        assert_eq!(events.len(), seen, "{reader}");
    }
}

/// A patch by `claims:admin` of a claim in a group it cannot write runs through
/// the audited definer on both front ends, and leaves the same row there too.
#[sqlx::test(migrations = "../../migrations")]
async fn an_admin_patch_leaves_the_same_record(pool: PgPool) {
    let w = world(&pool).await;
    let mut admin = w.auth.clone();
    admin.scopes.push("claims:admin".to_string());
    let (author, foreign) = seed_agent_with_group(&pool, "claim-record-foreign").await;
    let mut claims = Vec::new();
    for content in ["foreign over http", "foreign over mcp"] {
        let claim = seed_public_claim(&pool, author, content).await;
        sqlx::query("UPDATE claims SET owner_group_id = $2 WHERE id = $1")
            .bind(claim)
            .bind(foreign)
            .execute(&pool)
            .await
            .expect("own it by its author's group");
        claims.push(claim);
    }

    let patch = json!({"properties": {"reviewed": true}, "add_labels": ["seen"]});
    w.http_patch(&admin, claims[0], &patch)
        .await
        .expect("PATCH");
    let answer = w.mcp_patch(&admin, claims[1], &patch).await;
    assert_eq!(answer["admin_path"], json!(true));

    let changed = json!([
        {"field": "properties", "before": {}, "after": {"reviewed": true}},
        {"field": "labels", "before": [], "after": ["seen"]},
    ]);
    for claim in claims {
        let row = w.patch_row(&admin, claim, changed.clone()).await;
        assert_eq!(w.rows(claim).await, [row]);
        assert_eq!(
            w.events(claim).await,
            [updated(w.writer, &["properties", "labels"])]
        );
    }
    let audited: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM security_events WHERE event_type = 'claims.admin_write'",
    )
    .fetch_one(&pool)
    .await
    .expect("audit");
    assert_eq!(audited, 2, "CALIBRATION: both took the audited path");
}

/// The other claim creators of this family leave the row `submit_claim` does,
/// one per claim, and none when they create nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn every_covered_creator_leaves_one_create_row(pool: PgPool) {
    let w = world(&pool).await;
    let auth = Some(&w.auth);

    for _ in 0..2 {
        let entries = json!({"claims": [submission("batch one"), submission("batch two")]});
        batch::batch_submit_claims(&w.mcp, &w.viewer, from(entries), auth)
            .await
            .expect("batch_submit_claims");
        let memory = json!({"content": "a memory", "visibility": "private"});
        memory::memorize(&w.mcp, &w.viewer, from(memory), auth)
            .await
            .expect("memorize");
    }

    let item = seed_group_claim(&pool, w.writer, w.group, "a backlog item").await;
    let resolve = json!({"original_id": item, "resolution_content": "done"});
    mcp_claims::resolve_backlog_item(&w.mcp, &w.viewer, from(resolve), auth)
        .await
        .expect("resolve_backlog_item");
    assert_eq!(w.rows(item).await, Vec::<Value>::new());

    // A packet, its replay under the same key, and the same claim again.
    let sent = w.submit_packet("a packet", Some("key-1")).await;
    assert_eq!(w.submit_packet("a packet", Some("key-1")).await, sent);
    assert_eq!(w.submit_packet("a packet", None).await, sent);

    let resolution = format!("Resolves {item}: done");
    for content in [
        "batch one",
        "batch two",
        "a memory",
        &resolution,
        "a packet",
    ] {
        let created: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM claims WHERE content = $1")
            .bind(content)
            .fetch_all(&pool)
            .await
            .expect("claims");
        assert_eq!(created.len(), 1, "{content}");
        assert_eq!(
            w.rows(created[0]).await,
            [w.create_row(created[0]).await],
            "{content}"
        );
    }
}

/// The create row is written in the claim's own transaction. `claim.created` is
/// published where the claim is inserted, and both rows take their `created_at`
/// from `now()`, the time their transaction began: equal means one transaction.
/// A create refused after its INSERT leaves neither.
#[sqlx::test(migrations = "../../migrations")]
async fn a_create_row_shares_the_claims_transaction(pool: PgPool) {
    let w = world(&pool).await;
    let strict = |content: &str, hashed: &str| {
        json!({
            "content": content,
            "agent_id": w.writer,
            "visibility": "private",
            "content_hash": blake3::hash(hashed.as_bytes()).to_hex().to_string(),
        })
    };
    let create = |request: Value| async {
        create_claim(
            w.viewer().await,
            w.state(),
            Some(Extension(w.auth.clone())),
            Json(from(request)),
        )
        .await
    };
    let claims = [
        w.http_create(&w.auth, "one transaction").await,
        create(strict("strict", "strict")).await.expect("POST").0.id,
        w.mcp_create(Some(&w.auth), "one transaction over mcp")
            .await,
        w.submit_packet("one transaction by packet", None).await,
    ];
    for claim in claims {
        let together: Vec<bool> = sqlx::query_scalar(
            "SELECT p.created_at = e.created_at \
               FROM provenance_log p \
               JOIN events e ON e.payload->>'claim_id' = p.record_id::text \
              WHERE p.record_id = $1 AND e.event_type = 'claim.created'",
        )
        .bind(claim)
        .fetch_all(&pool)
        .await
        .expect("the row and the event");
        assert_eq!(together, [true], "{claim}");
    }

    let left = || async {
        sqlx::query_as::<_, (i64, i64, i64)>(
            "SELECT (SELECT count(*) FROM claims), (SELECT count(*) FROM provenance_log), \
                    (SELECT count(*) FROM events WHERE event_type = 'claim.created')",
        )
        .fetch_one(&pool)
        .await
        .expect("counts")
    };
    let before = left().await;
    let refused = create(strict("rolled back", "another text")).await;
    let refused = format!("{:?}", refused.expect_err("a wrong content_hash"));
    assert!(refused.contains("content_hash"), "{refused}");
    assert_eq!(left().await, before, "(claims, provenance rows, events)");
}

/// A resolution that already exists is not recorded as created again: neither
/// by the same call made twice, which is refused, nor by a first call that
/// finds its text already submitted.
#[sqlx::test(migrations = "../../migrations")]
async fn a_repeated_resolution_leaves_no_second_row(pool: PgPool) {
    let w = world(&pool).await;
    let resolve = |item: Uuid| {
        let params = json!({"original_id": item, "resolution_content": "done"});
        mcp_claims::resolve_backlog_item(&w.mcp, &w.viewer, from(params), Some(&w.auth))
    };

    let twice = seed_group_claim(&pool, w.writer, w.group, "resolved twice").await;
    let first = answer(&resolve(twice).await.expect("the first call"));
    let resolution = id_of(&first["resolution_claim_id"]);
    let refused = resolve(twice).await.expect_err("the same call again");
    assert!(refused.message.contains("already"), "{refused:?}");
    assert_eq!(w.rows(resolution).await, [w.create_row(resolution).await]);

    let item = seed_group_claim(&pool, w.writer, w.group, "resolved in advance").await;
    let submitted = w
        .mcp_create(Some(&w.auth), &format!("Resolves {item}: done"))
        .await;
    let resolved = answer(&resolve(item).await.expect("the text is there already"));
    assert_eq!(id_of(&resolved["resolution_claim_id"]), submitted);
    assert_eq!(w.rows(submitted).await, [w.create_row(submitted).await]);
}

/// Every HTTP claim write of this family leaves its caller's `tool.invoked`
/// event, with the payload an MCP call's has; one whose write is then refused
/// leaves it too, and one refused for its scope leaves nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn every_http_claim_write_records_its_caller(pool: PgPool) {
    let w = world(&pool).await;
    let auth = || Some(Extension(w.auth.clone()));
    let labels = json!({"add": ["l"]});
    let truth = json!({"truth_value": 0.6});
    let note = json!({"properties": {"note": "n"}});

    let claim = w.http_create(&w.auth, "called over http").await;
    w.http_patch(&w.auth, claim, &note).await.expect("PATCH");
    let _ = update_claim(
        w.viewer().await,
        w.state(),
        auth(),
        Path(claim),
        Json(from(truth.clone())),
    )
    .await
    .expect("PUT");
    let _ = update_labels(
        w.viewer().await,
        w.state(),
        auth(),
        Path(claim),
        Json(from(labels.clone())),
    )
    .await
    .expect("PATCH labels");
    w.submit_packet("a recorded packet", None).await;
    w.http_patch(&w.auth, Uuid::new_v4(), &note)
        .await
        .expect_err("an unknown claim");
    w.mcp
        .emit_tool_invoked("patch_claim", ToolCaller::Http(Some(&w.auth)))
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
    let expected = [
        call("create_claim", "rest"),
        call("patch_claim", "rest"),
        call("update_claim", "rest"),
        call("update_labels", "rest"),
        call("submit_packet", "rest"),
        call("patch_claim", "rest"),
        call("patch_claim", "http"),
    ];
    assert_eq!(w.calls().await, expected);

    // `submit_packet` takes its scope as an extractor, so the handler does not
    // run without it.
    let mut weak = w.auth.clone();
    weak.scopes = vec!["claims:read".to_string()];
    let create = json!({"content": "refused", "agent_id": w.writer});
    let weak_ext = || Some(Extension(weak.clone()));
    let refusals = [
        create_claim(w.viewer().await, w.state(), weak_ext(), Json(from(create)))
            .await
            .err(),
        w.http_patch(&weak, claim, &note).await.err(),
        update_claim(
            w.viewer().await,
            w.state(),
            weak_ext(),
            Path(claim),
            Json(from(truth)),
        )
        .await
        .err(),
        update_labels(
            w.viewer().await,
            w.state(),
            weak_ext(),
            Path(claim),
            Json(from(labels)),
        )
        .await
        .err(),
    ];
    for refusal in refusals {
        let refusal = format!("{:?}", refusal.expect("refused"));
        assert!(refusal.contains("claims:write"), "by its scope: {refusal}");
    }
    assert_eq!(w.calls().await, expected, "no event for a refused scope");
}

/// A `provenance_log` row the database refuses costs neither front end its
/// creation, nor MCP its patch; `PATCH /api/v1/claims/:id` fails whole, as it
/// did, and leaves no event. A call with no token (stdio) leaves the events only.
#[sqlx::test(migrations = "../../migrations")]
async fn a_refused_or_absent_provenance_row(pool: PgPool) {
    let w = world(&pool).await;
    // `submitted_by` references `oauth_clients`, where this client is not.
    let mut ghost = w.auth.clone();
    ghost.client_id = Uuid::new_v4();
    let http = w.http_create(&ghost, "ghost over http").await;
    let mcp = w.mcp_create(Some(&ghost), "ghost over mcp").await;
    for claim in [http, mcp] {
        assert_eq!(types(&w.events(claim).await), ["claim.created"]);
        assert_eq!(w.rows(claim).await, Vec::<Value>::new());
    }

    let note = json!({"properties": {"note": "n"}});
    let before = w.properties(http).await;
    let refused = w
        .http_patch(&ghost, http, &note)
        .await
        .expect_err("refused");
    assert!(
        format!("{refused:?}").contains("Failed to record provenance"),
        "{refused:?}"
    );
    assert_eq!(w.properties(http).await, before);
    assert_eq!(types(&w.events(http).await), ["claim.created"]);
    w.mcp_patch(&ghost, mcp, &note).await;
    assert_eq!(w.properties(mcp).await["note"], "n");
    assert_eq!(w.rows(mcp).await, Vec::<Value>::new());
    assert_eq!(
        types(&w.events(mcp).await),
        ["claim.created", "claim.updated"]
    );

    // stdio: the server's own agent.
    let own = w.mcp.server_agent_id().await.expect("agent");
    let viewer = Viewer::resolve(&w.pool, own).await.expect("viewer");
    let result = mcp_claims::submit_claim(&w.mcp, &viewer, from(submission("over stdio")), None)
        .await
        .expect("submit_claim over stdio");
    let claim = id_of(&answer(&result)["claim_id"]);
    let mut patch = note.clone();
    patch["claim_id"] = json!(claim);
    mcp_claims::patch_claim(&w.mcp, &viewer, from(patch), None)
        .await
        .expect("patch_claim over stdio");
    assert_eq!(w.properties(claim).await["note"], "n");
    let events = w.events(claim).await;
    assert_eq!(types(&events), ["claim.created", "claim.updated"]);
    assert_eq!(events[0]["actor"], json!(own));
    assert_eq!(events[1], updated(own, &["properties"]));
    assert_eq!(w.rows(claim).await, Vec::<Value>::new());
}
