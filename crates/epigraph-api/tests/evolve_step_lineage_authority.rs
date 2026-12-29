//! `POST /api/v1/workflows/steps/:id/evolve` is gated on authority over EVERY
//! workflow that executes the step's lineage (the REST half; the MCP half is
//! `epigraph-mcp/tests/evolve_step_lineage_authority.rs`).
//!
//! `add_step` requires a live writer of the workflow's owner group, or the
//! audited `claims:admin` path; `evolve_step` requires the same over each
//! workflow with an `executes` edge into ANY member of the parent's
//! `step_lineage_id`. The recorded submitter grants nothing (ownership P1), so:
//!
//! * a READER of the group (it reads the plan, it does not write the group)
//!   is refused by the gate, with nothing written;
//! * a writer of the workflow's owner group is admitted, whoever submitted the
//!   workflow, each write recorded as a `workflows.caller_write` row naming its
//!   arm; the submitter's operator is refused until it is such a writer;
//! * an agent bound to the submitting human gains nothing through the binding
//!   (the operator ruling of 2026-10-13: the shared host credential gains no
//!   edit rights over a human's workflows through it); only a membership of
//!   its own would admit it;
//! * an already-evolved head that no workflow executes directly (the
//!   `executes` edge stays on the frozen step) is still gated, because the
//!   gate reads the whole lineage, not the parent's own edges;
//! * a step two workflows execute needs authority over both;
//! * a RETRACTED `executes` edge still counts: any writer of the group can
//!   retract one, so a gate that skipped retracted edges would let it lift the
//!   gate for everyone else;
//! * a workflow with no recorded submitter admits a writer of its owner group
//!   or the audited admin path, whose write records a `workflows.admin_write`
//!   row;
//! * a claim no workflow executes is unaffected.
//!
//! Every arm runs on the production pool shape: the router's connections are
//! `epigraph_app` (no BYPASSRLS), every request carries a real JWT through
//! `create_router`, and the harness superuser only seeds and inspects. The
//! plan is ingested public (the explicit public tenancy) and made
//! group-private the way an administrative restriction does it
//! (`PrivatizationRepository::restrict_claims_conn`); the refused callers read
//! the group, so every refusal asserted here is the workflow gate's (its own
//! text, which comes before row security), never a not-found.
#![cfg(feature = "db")]

#[allow(dead_code)]
mod common;

#[path = "viewer_fixture.rs"]
mod fixture;

use std::sync::Arc;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_db::repos::privatization::PrivatizationRepository;
use epigraph_db::{AgentRepository, GroupRepository, ScopedPool, SessionGucMode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

const WRITE_SCOPES: &[&str] = &["claims:read", "claims:write", "edges:write"];
const CALLER_WRITE: &str = "workflows.caller_write";
const ADMIN_WRITE: &str = "workflows.admin_write";
const GATE_TEXT: &str = "of the workflow's owner group";
const NOTHING_WRITTEN: &str = "Nothing was written";

// ─────────────────────────────────────────────────────────────────────────────
// The production-shaped API
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Clone)]
struct Api {
    router: axum::Router,
}

impl Api {
    /// The router over an `epigraph_app` `ScopedPool`, whose inner pool is also
    /// the router's raw `db_pool` (`AppState::with_scoped_pool`, as
    /// `bin/server.rs` builds it).
    async fn prod_shaped(pool: &PgPool) -> Self {
        let bypassrls: bool =
            sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
                .fetch_one(pool)
                .await
                .expect("read epigraph_app");
        assert!(
            !bypassrls,
            "epigraph_app holds BYPASSRLS: every arm here is vacuous"
        );
        let url = fixture::database_url_for(pool).await;
        let scoped =
            ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
                .await
                .expect("app-role ScopedPool");
        let state =
            AppState::with_scoped_pool(scoped, ApiConfig::default()).with_dev_jwt_fallback();
        state
            .load_entity_type_cache()
            .await
            .expect("load the entity-type cache");
        Self {
            router: epigraph_api::routes::create_router(state),
        }
    }

    async fn call(
        &self,
        method: Method,
        uri: &str,
        token: &str,
        body: Option<&Value>,
    ) -> (StatusCode, Value) {
        let mut req = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {token}"));
        let body = match body {
            Some(b) => {
                req = req.header(header::CONTENT_TYPE, "application/json");
                Body::from(b.to_string())
            }
            None => Body::empty(),
        };
        let resp = self
            .router
            .clone()
            .oneshot(req.body(body).expect("request"))
            .await
            .expect("router");
        let status = resp.status();
        let bytes = resp.into_body().collect().await.expect("body").to_bytes();
        let value = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes)
                .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()))
        };
        (status, value)
    }

    /// `POST /api/v1/workflows/ingest`, insisting on 200.
    async fn ingest(&self, token: &str, extraction: &Value) -> Uuid {
        let (status, body) = self
            .call(
                Method::POST,
                "/api/v1/workflows/ingest",
                token,
                Some(extraction),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "ingest: {body}");
        uuid_of(&body["workflow_id"])
    }

    /// `POST /api/v1/workflows/steps/:parent/evolve`.
    async fn evolve(
        &self,
        token: &str,
        parent: Uuid,
        content: &str,
        edge_type: &str,
    ) -> (StatusCode, Value) {
        self.call(
            Method::POST,
            &format!("/api/v1/workflows/steps/{parent}/evolve"),
            token,
            Some(&json!({"parent_id": parent, "content": content, "edge_type": edge_type})),
        )
        .await
    }
}

fn uuid_of(v: &Value) -> Uuid {
    v.as_str()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("not a uuid: {v}"))
}

fn token(agent: Uuid) -> String {
    common::mint_token_with_agent(WRITE_SCOPES, agent)
}

/// A JWT whose `sub` is the OAuth client row `client` (as `/oauth/token`
/// mints it), naming `agent` as its principal.
fn token_for_client(client: Uuid, agent: Uuid, scopes: &[&str]) -> String {
    let secret = std::env::var("EPIGRAPH_JWT_SECRET")
        .unwrap_or_else(|_| "epigraph-dev-secret-change-in-production!!".to_string());
    let cfg = epigraph_api::oauth::JwtConfig::from_secret(secret.as_bytes());
    cfg.issue_access_token(
        client,
        scopes.iter().map(|s| (*s).to_string()).collect(),
        "service",
        None,
        Some(agent),
        chrono::Duration::minutes(60),
        epigraph_auth::AccessTokenBinding::NONE,
    )
    .expect("test JWT")
    .0
}

/// One phase of `steps` level-2 steps, no operations.
fn extraction(canonical_name: &str, steps: usize) -> Value {
    let steps: Vec<Value> = (0..steps)
        .map(|i| {
            json!({"compound": format!("{canonical_name} step {i}"),
                   "rationale": "ordered", "operations": [], "generality": [],
                   "confidence": 0.8})
        })
        .collect();
    json!({
        "source": {"canonical_name": canonical_name,
                   "goal": format!("workflow-plan goal for {canonical_name}"),
                   "generation": 0, "metadata": {}},
        "thesis_derivation": "TopDown",
        "phases": [{"title": "Body", "summary": format!("{canonical_name} phase"),
                    "steps": steps}],
        "relationships": []
    })
}

/// Every claim the workflow executes (harness read).
async fn plan_claims(pool: &PgPool, workflow_id: Uuid) -> Vec<Uuid> {
    sqlx::query_scalar(
        "SELECT target_id FROM edges WHERE source_id = $1 AND relationship = 'executes' \
          ORDER BY (properties->>'plan_index')::int NULLS LAST, created_at",
    )
    .bind(workflow_id)
    .fetch_all(pool)
    .await
    .expect("plan claims")
}

/// The first level-2 step the workflow executes, and its `executes` edge.
async fn first_step(pool: &PgPool, workflow_id: Uuid) -> (Uuid, Uuid) {
    sqlx::query_as(
        "SELECT e.target_id, e.id FROM edges e JOIN claims c ON c.id = e.target_id \
          WHERE e.source_id = $1 AND e.relationship = 'executes' \
            AND (c.properties->>'level')::int = 2 \
          ORDER BY (e.properties->>'plan_index')::int NULLS LAST, e.created_at LIMIT 1",
    )
    .bind(workflow_id)
    .fetch_one(pool)
    .await
    .expect("a level-2 step")
}

/// A `team` group whose creator `admin` holds its `admin` row (harness,
/// standing in for the maintenance session that provisions a role group).
async fn role_group(pool: &PgPool, admin: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    let public_key = blake3::hash(id.as_bytes()).as_bytes().to_vec();
    GroupRepository::create_with_admin(
        pool,
        id,
        Some("workflow-plan role group"),
        &format!("did:epigraph:test:workflow-plan:{id}"),
        &public_key,
        None,
        admin,
    )
    .await
    .expect("the role group");
    id
}

/// Give `agent` a live `writer` row in `g`.
async fn add_writer(pool: &PgPool, g: Uuid, agent: Uuid) {
    add_member(pool, g, agent, "writer").await;
}

/// Give `agent` a live `reader` row in `g`: it reads the plan, it does not
/// write the group.
async fn add_reader(pool: &PgPool, g: Uuid, agent: Uuid) {
    add_member(pool, g, agent, "reader").await;
}

async fn add_member(pool: &PgPool, g: Uuid, agent: Uuid, role: &str) {
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, $3)",
    )
    .bind(g)
    .bind(agent)
    .bind(role)
    .execute(pool)
    .await
    .expect("the membership row");
}

/// The explicit public tenancy, owned by `group`.
fn public_in(extraction: Value, group: Uuid) -> Value {
    let mut body = extraction;
    body["tenancy"] = json!({"visibility": "public", "owner_group_id": group});
    body
}

/// Restrict every claim the workflow executes to `('group', g)`, and check the
/// tenancy trigger took the `executes` edges with them.
async fn restrict_plan(pool: &PgPool, workflow_id: Uuid, g: Uuid) {
    let claims = plan_claims(pool, workflow_id).await;
    assert!(!claims.is_empty(), "the workflow executes nothing");
    let mut conn = pool.acquire().await.expect("acquire");
    let moved = PrivatizationRepository::restrict_claims_conn(&mut conn, &claims, g)
        .await
        .expect("restrict the plan's claims");
    assert_eq!(moved.len(), claims.len(), "every plan claim moved");
    let private_edges: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM edges WHERE source_id = $1 AND relationship = 'executes' \
            AND visibility::text = 'group' AND owner_group_id = $2",
    )
    .bind(workflow_id)
    .bind(g)
    .fetch_one(pool)
    .await
    .expect("edge tenancy");
    assert_eq!(
        private_edges,
        claims.len() as i64,
        "the executes edges follow their claims into ('group', G)"
    );
}

/// Record `agent` as workflow `wf`'s submitter (harness), as the audited
/// backfill of legacy workflows did; `None` removes the record.
async fn set_submitter(pool: &PgPool, wf: Uuid, agent: Option<Uuid>) {
    let q = match agent {
        Some(a) => sqlx::query(
            "UPDATE workflows SET metadata = jsonb_set(COALESCE(metadata, '{}'::jsonb), \
                    '{epigraph_submitted_by}', to_jsonb($2::text)) WHERE id = $1",
        )
        .bind(wf)
        .bind(a.to_string()),
        None => sqlx::query(
            "UPDATE workflows SET metadata = metadata - 'epigraph_submitted_by' WHERE id = $1",
        )
        .bind(wf),
    };
    q.execute(pool).await.expect("record the submitter");
}

async fn claims_with_content(pool: &PgPool, content: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM claims WHERE content = $1")
        .bind(content)
        .fetch_one(pool)
        .await
        .expect("count claims")
}

async fn is_current(pool: &PgPool, claim: Uuid) -> bool {
    sqlx::query_scalar("SELECT COALESCE(is_current, true) FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("is_current")
}

/// Every `event_type` row recording an `evolve_step`, oldest first:
/// `(attributed agent, details)`.
async fn evolve_rows(pool: &PgPool, event_type: &str) -> Vec<(Option<Uuid>, Value)> {
    sqlx::query_as(
        "SELECT agent_id, details FROM security_events \
          WHERE event_type = $1 AND details->>'action' = 'evolve_step' \
          ORDER BY created_at, id",
    )
    .bind(event_type)
    .fetch_all(pool)
    .await
    .expect("read the evolve_step rows")
}

/// A group-private workflow ingested over REST by `curator` (its recorded
/// submitter), public in G, then restricted to G. `writer` created
/// G (its `admin` row) and the curator holds a `writer` row: both write G, so
/// the owner-group writer arm admits both. `reader` holds a `reader` row: it
/// reads the plan and is refused by the gate.
struct Plan {
    api: Api,
    workflow_id: Uuid,
    g: Uuid,
    curator: Uuid,
    /// The curator's own (personal) group.
    curator_own: Uuid,
    writer: Uuid,
    reader: Uuid,
    step: Uuid,
    step_edge: Uuid,
}

async fn private_plan(pool: &PgPool, name: &str) -> Plan {
    let (curator, curator_g) = fixture::seed_agent_with_group(pool, "workflow-plan-curator").await;
    let (writer, _) = fixture::seed_agent_with_group(pool, "workflow-plan-writer").await;
    let (reader, _) = fixture::seed_agent_with_group(pool, "workflow-plan-reader").await;
    let g = role_group(pool, writer).await;
    add_writer(pool, g, curator).await;
    add_reader(pool, g, reader).await;
    let api = Api::prod_shaped(pool).await;
    let workflow_id = api
        .ingest(&token(curator), &public_in(extraction(name, 3), g))
        .await;
    restrict_plan(pool, workflow_id, g).await;
    let (step, step_edge) = first_step(pool, workflow_id).await;
    Plan {
        api,
        workflow_id,
        g,
        curator,
        curator_own: curator_g,
        writer,
        reader,
        step,
        step_edge,
    }
}

/// Send `POST .../steps/:parent/evolve` as `token` and assert the shape of
/// every gate refusal: 403 with the workflow gate's own text naming
/// `workflow`, and nothing written (no claim with `content`, the parent still
/// current, no `workflows.caller_write` or `workflows.admin_write` row).
#[allow(clippy::too_many_arguments)]
async fn assert_gate_refused(
    pool: &PgPool,
    api: &Api,
    token: &str,
    parent: Uuid,
    content: &str,
    edge_type: &str,
    workflow: Uuid,
    expect_text: &str,
) {
    let callers_before = evolve_rows(pool, CALLER_WRITE).await.len();
    let admins_before = evolve_rows(pool, ADMIN_WRITE).await.len();
    let (status, body) = api.evolve(token, parent, content, edge_type).await;
    let text = body.to_string();
    assert_eq!(status, StatusCode::FORBIDDEN, "{text}");
    assert!(
        text.contains(expect_text) && text.contains(NOTHING_WRITTEN),
        "the refusal is the workflow gate's, not row security's: {text}"
    );
    assert!(
        text.contains(&workflow.to_string()),
        "the refusal names workflow {workflow}: {text}"
    );
    assert_eq!(claims_with_content(pool, content).await, 0, "no claim");
    assert!(is_current(pool, parent).await, "the parent is not retired");
    assert_eq!(
        evolve_rows(pool, CALLER_WRITE).await.len(),
        callers_before,
        "no caller_write row"
    );
    assert_eq!(
        evolve_rows(pool, ADMIN_WRITE).await.len(),
        admins_before,
        "no admin_write row"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// The arms
// ─────────────────────────────────────────────────────────────────────────────

/// A reader of G is refused on both edge types; the curator (the recorded
/// submitter, and G's own admin) and a writer of G who did not submit the
/// workflow are each admitted through the owner-group arm; each admitted
/// write is recorded with its arm and control.
#[sqlx::test(migrations = "../../migrations")]
async fn a_group_reader_is_refused_and_a_group_writer_is_admitted(pool: PgPool) {
    let p = private_plan(&pool, "acme-evolve-writer").await;

    for edge_type in ["supersedes", "revises"] {
        let content = format!("the reader's {edge_type} of the step");
        assert_gate_refused(
            &pool,
            &p.api,
            &token(p.reader),
            p.step,
            &content,
            edge_type,
            p.workflow_id,
            GATE_TEXT,
        )
        .await;
    }
    assert!(evolve_rows(&pool, CALLER_WRITE).await.is_empty());

    // CALIBRATION: the submitter evolves the same step, and the write's
    // provenance row lands on the application role.
    let (status, body) = p
        .api
        .evolve(
            &token(p.curator),
            p.step,
            "the curator's revision",
            "supersedes",
        )
        .await;
    assert_eq!(status, StatusCode::OK, "the submitter evolves: {body}");
    let head = uuid_of(&body["claim_id"]);
    let rows = evolve_rows(&pool, CALLER_WRITE).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    let (agent, d) = &rows[0];
    assert_eq!(*agent, Some(p.curator), "attributed to the caller: {d}");
    assert_eq!(d["workflow_id"], p.workflow_id.to_string(), "{d}");
    assert_eq!(d["submitter"], p.curator.to_string(), "{d}");
    assert_eq!(d["arm"], "owner_group_writer", "{d}");
    assert_eq!(d["owner_group"], p.g.to_string(), "{d}");
    assert_eq!(d["acting_agent"], p.curator.to_string(), "{d}");
    assert_eq!(d["write"]["parent_claim_id"], p.step.to_string(), "{d}");
    assert_eq!(d["write"]["claim_id"], head.to_string(), "{d}");
    assert_eq!(d["write"]["edge_type"], "supersedes", "{d}");

    // A writer of the owner group who did not submit the workflow: admitted.
    let (status, body) = p
        .api
        .evolve(&token(p.writer), head, "the writer's revision", "revises")
        .await;
    assert_eq!(status, StatusCode::OK, "a writer of G evolves: {body}");
    let rows = evolve_rows(&pool, CALLER_WRITE).await;
    assert_eq!(rows.len(), 2, "{rows:?}");
    let (agent, d) = &rows[1];
    assert_eq!(*agent, Some(p.writer), "{d}");
    assert_eq!(d["arm"], "owner_group_writer", "{d}");
    assert_eq!(d["owner_group"], p.g.to_string(), "{d}");
    assert_eq!(d["submitter"], p.curator.to_string(), "{d}");
}

/// The submitter's human (its operator) is refused while it only reads G,
/// and so is an agent bound to that human through an allowlisted service
/// client; seated as a writer of G, the human is admitted through the
/// owner-group arm with no operator recorded (ownership P1).
#[sqlx::test(migrations = "../../migrations")]
async fn the_submitters_operator_is_refused_until_it_writes_the_owner_group(pool: PgPool) {
    let p = private_plan(&pool, "acme-evolve-operator").await;
    let (h, _) = fixture::seed_human_operator(&pool, "workflow-plan-human").await;
    let (s, _) = fixture::seed_agent_with_group(&pool, "workflow-plan-operated").await;
    {
        let mut conn = pool.acquire().await.expect("acquire");
        let out = AgentRepository::link_operator(&mut conn, s, h)
            .await
            .expect("link");
        assert!(out.membership_live && out.link_live, "calibration: {out:?}");
    }
    set_submitter(&pool, p.workflow_id, Some(s)).await;

    // An agent bound to H through an allowlisted service client (migration
    // 149, arm (c)), itself a READER of G: the binding to H gives it no
    // authority, and it holds no membership that would.
    let (bound, _) = fixture::seed_agent_with_group(&pool, "workflow-plan-bound").await;
    add_reader(&pool, p.g, bound).await;
    let client: Uuid = sqlx::query_scalar(
        "INSERT INTO oauth_clients (client_id, client_name, client_type, allowed_scopes, \
                                    status, agent_id, legal_entity_name, legal_contact_email) \
         VALUES ($1, 'bound agent', 'service', ARRAY['claims:write'], 'active', $2, \
                 'Fixture Org', 'fixture@example.invalid') RETURNING id",
    )
    .bind(format!("bound-agent-{bound}"))
    .bind(bound)
    .fetch_one(&pool)
    .await
    .expect("the bound agent's client");
    let binding: Option<String> =
        fixture::as_role(&pool, "epigraph_maintenance", |mut c| async move {
            let b = sqlx::query_scalar(
                "SELECT effective_binding \
                   FROM public.epigraph_allow_author_binding_client($1, $2, 'test')",
            )
            .bind(client)
            .bind(h)
            .fetch_one(&mut *c)
            .await
            .expect("allow the bound agent's client");
            (c, b)
        })
        .await;
    assert_eq!(
        binding.as_deref(),
        Some(epigraph_db::CLIENT_ALLOWLIST_BINDING),
        "calibration: the agent is bound to H"
    );

    assert_gate_refused(
        &pool,
        &p.api,
        &token_for_client(client, bound, WRITE_SCOPES),
        p.step,
        "the bound agent's revision",
        "revises",
        p.workflow_id,
        GATE_TEXT,
    )
    .await;

    // The submitter's operator holds no arm of its own. It is seated as a
    // READER of G so that it reads the private plan and meets the gate (a
    // non-reader gets the step route's not-found answer instead).
    add_reader(&pool, p.g, h).await;
    assert_gate_refused(
        &pool,
        &p.api,
        &token(h),
        p.step,
        "the operator's refused revision",
        "revises",
        p.workflow_id,
        GATE_TEXT,
    )
    .await;

    // CALIBRATION: a writer of G, the same human is admitted.
    let promoted = sqlx::query(
        "UPDATE group_memberships SET role = 'writer' \
          WHERE group_id = $1 AND agent_id = $2 AND revoked_at IS NULL",
    )
    .bind(p.g)
    .bind(h)
    .execute(&pool)
    .await
    .expect("promote the operator to writer")
    .rows_affected();
    assert_eq!(promoted, 1, "calibration: one live row promoted");
    let (status, body) = p
        .api
        .evolve(&token(h), p.step, "the operator's revision", "revises")
        .await;
    assert_eq!(status, StatusCode::OK, "a writer of G: {body}");
    let rows = evolve_rows(&pool, CALLER_WRITE).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    let d = &rows[0].1;
    assert_eq!(d["arm"], "owner_group_writer", "{d}");
    assert!(d["operator"].is_null(), "{d}");
    assert_eq!(d["submitter"], s.to_string(), "{d}");
}

/// `executes` stays on the frozen step when the submitter evolves it, so the
/// new head is executed by nothing directly. Evolving THAT head is still
/// gated: the gate reads the whole lineage. The submitter still evolves it,
/// recorded against the workflow, so the gate admits through the lineage
/// rather than freezing executed heads.
#[sqlx::test(migrations = "../../migrations")]
async fn a_second_evolve_of_an_unexecuted_head_is_still_gated(pool: PgPool) {
    let p = private_plan(&pool, "acme-evolve-second").await;
    let (status, body) = p
        .api
        .evolve(
            &token(p.curator),
            p.step,
            "the first revision",
            "supersedes",
        )
        .await;
    assert_eq!(status, StatusCode::OK, "the submitter evolves: {body}");
    let head = uuid_of(&body["claim_id"]);
    let direct: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM edges WHERE target_id = $1 AND relationship = 'executes'",
    )
    .bind(head)
    .fetch_one(&pool)
    .await
    .expect("count");
    assert_eq!(direct, 0, "calibration: no workflow executes the new head");

    for edge_type in ["supersedes", "revises"] {
        let content = format!("the reader's {edge_type} of the head");
        assert_gate_refused(
            &pool,
            &p.api,
            &token(p.reader),
            head,
            &content,
            edge_type,
            p.workflow_id,
            GATE_TEXT,
        )
        .await;
    }

    // CALIBRATION: the gate admits the submitter through the lineage; it does
    // not freeze an executed lineage's head.
    let before = evolve_rows(&pool, CALLER_WRITE).await.len();
    let (status, body) = p
        .api
        .evolve(
            &token(p.curator),
            head,
            "the curator's revision of the head",
            "revises",
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the submitter evolves the head: {body}"
    );
    let rows = evolve_rows(&pool, CALLER_WRITE).await;
    assert_eq!(rows.len(), before + 1, "exactly one new row: {rows:?}");
    let (agent, d) = &rows[before];
    assert_eq!(*agent, Some(p.curator), "{d}");
    assert_eq!(d["workflow_id"], p.workflow_id.to_string(), "{d}");
    assert_eq!(d["arm"], "owner_group_writer", "{d}");
    assert_eq!(d["write"]["parent_claim_id"], head.to_string(), "{d}");
    assert_eq!(
        d["write"]["claim_id"],
        uuid_of(&body["claim_id"]).to_string(),
        "{d}"
    );
}

/// A step two workflows execute: the submitter of only one of them is
/// refused, naming the other. With authority over both it is admitted, and
/// the write is recorded once per workflow.
#[sqlx::test(migrations = "../../migrations")]
async fn a_step_two_workflows_execute_needs_authority_over_both(pool: PgPool) {
    let p = private_plan(&pool, "acme-evolve-shared").await;
    // `other` submits the second workflow, public in its own group (which the
    // curator does not write), and only READS G: neither has authority over
    // the other's workflow.
    let (other, other_g) = fixture::seed_agent_with_group(&pool, "workflow-plan-other").await;
    add_reader(&pool, p.g, other).await;
    let second = p
        .api
        .ingest(
            &token(other),
            &public_in(extraction("acme-evolve-shared-b", 1), other_g),
        )
        .await;
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'workflow', $2, 'claim', 'executes')",
    )
    .bind(second)
    .bind(p.step)
    .execute(&pool)
    .await
    .expect("the second workflow executes the step");

    assert_gate_refused(
        &pool,
        &p.api,
        &token(p.curator),
        p.step,
        "the first curator's revision",
        "revises",
        second,
        GATE_TEXT,
    )
    .await;
    assert_gate_refused(
        &pool,
        &p.api,
        &token(other),
        p.step,
        "the second curator's revision",
        "revises",
        p.workflow_id,
        GATE_TEXT,
    )
    .await;
    assert!(evolve_rows(&pool, CALLER_WRITE).await.is_empty());

    // CALIBRATION: authority over both (the curator writes the second
    // workflow's owner group too).
    add_writer(&pool, other_g, p.curator).await;
    let (status, body) = p
        .api
        .evolve(
            &token(p.curator),
            p.step,
            "a revision both allow",
            "revises",
        )
        .await;
    assert_eq!(status, StatusCode::OK, "authority over both: {body}");
    let mut recorded: Vec<String> = evolve_rows(&pool, CALLER_WRITE)
        .await
        .into_iter()
        .map(|(_, d)| d["workflow_id"].as_str().expect("id").to_string())
        .collect();
    recorded.sort();
    let mut want = vec![p.workflow_id.to_string(), second.to_string()];
    want.sort();
    assert_eq!(recorded, want, "one provenance row per workflow");
}

/// An admin of G can retract an `executes` edge of a G-private plan
/// (`DELETE /api/v1/edges/:id`; a plain writer is refused `WEX02`). Retracting it does not lift the gate for a
/// caller without authority, and does not lock the submitter out either.
#[sqlx::test(migrations = "../../migrations")]
async fn retracting_the_executes_edge_does_not_lift_the_gate(pool: PgPool) {
    let p = private_plan(&pool, "acme-evolve-retracted").await;
    let (status, body) = p
        .api
        .call(
            Method::DELETE,
            &format!("/api/v1/edges/{}", p.step_edge),
            &token(p.writer),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "G's admin retracts: {body}");
    let live: bool = sqlx::query_scalar("SELECT valid_to IS NULL FROM edges WHERE id = $1")
        .bind(p.step_edge)
        .fetch_one(&pool)
        .await
        .expect("edge");
    assert!(!live, "calibration: the executes edge is retracted");

    assert_gate_refused(
        &pool,
        &p.api,
        &token(p.reader),
        p.step,
        "the reader's revision after the retraction",
        "supersedes",
        p.workflow_id,
        GATE_TEXT,
    )
    .await;

    // CALIBRATION: the retraction did not make the step unevolvable; the
    // submitter is still admitted, and the write is recorded against the
    // workflow whose edge was retracted.
    let (status, body) = p
        .api
        .evolve(
            &token(p.curator),
            p.step,
            "the curator's revision after the retraction",
            "supersedes",
        )
        .await;
    assert_eq!(status, StatusCode::OK, "the submitter evolves: {body}");
    let rows = evolve_rows(&pool, CALLER_WRITE).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    let d = &rows[0].1;
    assert_eq!(d["workflow_id"], p.workflow_id.to_string(), "{d}");
    assert_eq!(d["write"]["parent_claim_id"], p.step.to_string(), "{d}");
}

/// A workflow with no recorded submitter, whose ROW is owned by the curator's
/// own group while its plan is private to G (the row is moved back to
/// `('public', curator_own)` by the harness): a reader of G is refused; the
/// curator, a writer of the row's owner group, is admitted through the
/// owner-group writer arm; an admin that writes G (the step's group) but not
/// the row's owner group reaches only the audited admin path, which records a
/// `workflows.admin_write` row on the application role; a `claims:admin`
/// token whose client record grants nothing is refused ADM02.
#[sqlx::test(migrations = "../../migrations")]
async fn an_executed_step_of_a_legacy_workflow_admits_a_group_writer_or_the_admin(pool: PgPool) {
    let p = private_plan(&pool, "acme-evolve-legacy").await;
    set_submitter(&pool, p.workflow_id, None).await;
    sqlx::query("UPDATE workflows SET visibility = 'public', owner_group_id = $2 WHERE id = $1")
        .bind(p.workflow_id)
        .bind(p.curator_own)
        .execute(&pool)
        .await
        .expect("the row in the curator's own group");

    assert_gate_refused(
        &pool,
        &p.api,
        &token(p.reader),
        p.step,
        "the reader's revision of a legacy step",
        "revises",
        p.workflow_id,
        "of the workflow's owner group",
    )
    .await;
    let (status, body) = p
        .api
        .evolve(
            &token(p.curator),
            p.step,
            "the ingester's revision",
            "revises",
        )
        .await;
    assert_eq!(status, StatusCode::OK, "a writer of G: {body}");
    let rows = evolve_rows(&pool, CALLER_WRITE).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].1["arm"], "owner_group_writer", "{rows:?}");
    assert!(rows[0].1["submitter"].is_null(), "{rows:?}");

    // The admin writes G (the step's group) and not the row's owner group, so
    // only the admin arm can admit it.
    let (admin, _) = fixture::seed_agent_with_group(&pool, "workflow-plan-admin").await;
    add_writer(&pool, p.g, admin).await;
    let admin_scopes = &["claims:read", "claims:write", "claims:admin"];
    let grantless = token_for_client(Uuid::new_v4(), admin, admin_scopes);
    assert_gate_refused(
        &pool,
        &p.api,
        &grantless,
        p.step,
        "a grantless admin's revision",
        "revises",
        p.workflow_id,
        "ADM02",
    )
    .await;

    let client = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO oauth_clients (id, client_id, client_name, client_type, allowed_scopes, \
                                    granted_scopes, status, agent_id) \
         VALUES ($1, $2, 'test admin', 'human', ARRAY['claims:admin'], ARRAY['claims:admin'], \
                 'active', $3)",
    )
    .bind(client)
    .bind(format!("test-admin-{client}"))
    .bind(admin)
    .execute(&pool)
    .await
    .expect("the admin's client record");
    let (status, body) = p
        .api
        .evolve(
            &token_for_client(client, admin, admin_scopes),
            p.step,
            "the admin's revision",
            "revises",
        )
        .await;
    assert_eq!(status, StatusCode::OK, "the audited admin path: {body}");
    let rows = evolve_rows(&pool, ADMIN_WRITE).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    let (agent, d) = &rows[0];
    assert_eq!(*agent, Some(admin), "the audit row names the admin: {d}");
    assert_eq!(d["workflow_id"], p.workflow_id.to_string(), "{d}");
    assert!(d["submitter"].is_null(), "{d}");
    assert_eq!(evolve_rows(&pool, CALLER_WRITE).await.len(), 1);
}

/// A G-private claim no workflow executes is evolved exactly as before, by
/// any writer of G, and records nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_no_workflow_executes_is_unaffected(pool: PgPool) {
    let p = private_plan(&pool, "acme-evolve-plain").await;
    let plain = fixture::seed_group_claim(&pool, p.writer, p.g, "a plain group claim").await;
    for edge_type in ["revises", "supersedes"] {
        let (status, body) = p
            .api
            .evolve(
                &token(p.writer),
                plain,
                &format!("the plain claim, {edge_type}"),
                edge_type,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{edge_type}: {body}");
    }
    assert!(evolve_rows(&pool, CALLER_WRITE).await.is_empty());
    assert!(evolve_rows(&pool, ADMIN_WRITE).await.is_empty());
}

// ─────────────────────────────────────────────────────────────────────────────
// An `executes` edge in flight (backlog bf2e9aa6)
// ─────────────────────────────────────────────────────────────────────────────

/// Whether a backend of this test's database is waiting for a lock (the
/// lineage's, or the step's row, which an open link to it holds: 544), polled
/// until one is or `task` finishes (deadline 30 s).
async fn evolve_waits_on_the_lineage_lock<T>(
    pool: &PgPool,
    task: &tokio::task::JoinHandle<T>,
) -> bool {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while std::time::Instant::now() < deadline {
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity \
              WHERE datname = current_database() \
                AND wait_event_type = 'Lock'",
        )
        .fetch_one(pool)
        .await
        .expect("read pg_stat_activity");
        if waiting > 0 {
            return true;
        }
        if task.is_finished() {
            return false;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    false
}

/// An `executes` edge into the step's lineage that a writer has inserted but
/// not yet committed is gated by a concurrent evolve (backlog bf2e9aa6).
///
/// The curator submitted workflow A and may evolve A's step; another agent's
/// workflow B is being attached to that step by a writer (the repository's
/// own `executes` writer, the one the ingest uses) whose transaction is still
/// open. The evolve must wait for that writer (its lineage lock) and then,
/// with B in the set, refuse the curator, who holds no authority over B, with
/// nothing written.
///
/// VERIFIED TO FAIL before the fix: the gate read its set with no lock, did
/// not see B's uncommitted edge, never waited, and the evolve answered 200.
#[sqlx::test(migrations = "../../migrations")]
async fn an_executes_edge_in_flight_is_gated_by_a_concurrent_evolve(pool: PgPool) {
    let (curator, curator_g) = fixture::seed_agent_with_group(&pool, "evolve-race-curator").await;
    let (other, other_g) = fixture::seed_agent_with_group(&pool, "evolve-race-other").await;
    let api = Api::prod_shaped(&pool).await;
    let wf_a = api
        .ingest(
            &token(curator),
            &public_in(extraction("acme-evolve-race-a", 2), curator_g),
        )
        .await;
    let wf_b = api
        .ingest(
            &token(other),
            &public_in(extraction("acme-evolve-race-b", 2), other_g),
        )
        .await;
    let (step, _) = first_step(&pool, wf_a).await;

    // The writer: B executes A's step, inserted and not yet committed.
    let mut writer = pool.begin().await.expect("the writer's transaction");
    let (_, created) =
        epigraph_db::EdgeRepository::create_if_absent_including_retracted_signed_conn(
            &mut writer,
            None,
            wf_b,
            "workflow",
            step,
            "claim",
            "executes",
            Some(json!({"level": 2, "plan_index": 7})),
            None,
            None,
        )
        .await
        .expect("the writer inserts B's executes edge");
    assert!(created, "the edge is new");

    let content = "the curator's revision while an executes edge is in flight";
    let evolver = api.clone();
    let curator_token = token(curator);
    let task = tokio::spawn(async move {
        evolver
            .evolve(&curator_token, step, content, "revises")
            .await
    });
    let waited = evolve_waits_on_the_lineage_lock(&pool, &task).await;
    writer.commit().await.expect("the writer commits");
    let (status, body) = task.await.expect("the evolve task");
    let text = body.to_string();
    assert!(
        waited,
        "the evolve did not wait for the in-flight executes edge (answered {status}: {text})"
    );
    assert_eq!(status, StatusCode::FORBIDDEN, "{text}");
    assert!(
        text.contains(GATE_TEXT) && text.contains(NOTHING_WRITTEN),
        "the workflow gate refuses: {text}"
    );
    assert!(
        text.contains(&wf_b.to_string()),
        "the refusal names workflow B, attached while the evolve waited: {text}"
    );
    assert_eq!(claims_with_content(&pool, content).await, 0, "no claim");
    assert!(is_current(&pool, step).await, "the parent is not retired");
    assert!(
        evolve_rows(&pool, CALLER_WRITE).await.is_empty(),
        "no caller_write row"
    );

    // CALIBRATION: once the curator writes B's owner group too, the same
    // evolve is admitted, so the refusal above was the gate's over B and
    // nothing else.
    add_writer(&pool, other_g, curator).await;
    let (status, body) = api
        .evolve(
            &token(curator),
            step,
            "the curator's revision of both",
            "revises",
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// How many `executes` edges run from `wf` onto `step` (harness read).
async fn executes_onto(pool: &PgPool, wf: Uuid, step: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM edges WHERE source_id = $1 AND target_id = $2 \
            AND relationship = 'executes'",
    )
    .bind(wf)
    .bind(step)
    .fetch_one(pool)
    .await
    .expect("count edges")
}

/// The lineage lock is keyed on what the WRITER's row security shows it
/// (security review of backlog bf2e9aa6), on `epigraph_app`:
///
/// * a writer that cannot read the step is REFUSED, as for a missing claim,
///   and writes nothing. Keyed on the claim id instead, its key would differ
///   from the lineage key an evolve holds and the two would not serialize;
/// * a writer that reads the step (a writer of its group, submitter of its
///   own workflow, over which the curator holds no authority) keys on the
///   lineage: the curator's concurrent evolve waits for its in-flight edge,
///   then refuses naming that writer's workflow, with nothing written.
///
/// MEASURED with the claim-id fallback restored: the helper took a lock on the
/// wrong key and let the INSERT run, and only the database's endpoint check
/// refused it afterwards (`ForeignKeyViolation`), so this arm fails there; it
/// now refuses before any lock is taken, whatever later checks exist.
#[sqlx::test(migrations = "../../migrations")]
async fn an_app_role_executes_writer_keys_on_the_lineage_or_is_refused(pool: PgPool) {
    let p = private_plan(&pool, "acme-evolve-race-app").await;
    let (stranger, stranger_g) =
        fixture::seed_agent_with_group(&pool, "evolve-race-stranger").await;
    let (r, r_g) = fixture::seed_agent_with_group(&pool, "evolve-race-writer").await;
    add_writer(&pool, p.g, r).await;
    let wf_s = p
        .api
        .ingest(
            &token(stranger),
            &public_in(extraction("acme-evolve-race-app-stranger", 1), stranger_g),
        )
        .await;
    let wf_r = p
        .api
        .ingest(
            &token(r),
            &public_in(extraction("acme-evolve-race-app-writer", 1), r_g),
        )
        .await;
    let url = fixture::database_url_for(&pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");

    // The stranger cannot read the group-private step: refused, nothing written.
    let stranger_viewer = epigraph_db::Viewer::resolve(&pool, stranger)
        .await
        .expect("the stranger's viewer");
    let mut tx = scoped
        .begin_as(&stranger_viewer)
        .await
        .expect("the stranger's stamp");
    let err = epigraph_db::EdgeRepository::create_if_absent_including_retracted_signed_conn(
        &mut tx,
        None,
        wf_s,
        "workflow",
        p.step,
        "claim",
        "executes",
        Some(json!({"level": 2, "plan_index": 7})),
        None,
        None,
    )
    .await
    .expect_err("an executes edge onto a claim the writer cannot read is refused");
    assert!(
        matches!(err, epigraph_db::DbError::NotFound { id, .. } if id == p.step),
        "refused as not found: {err:?}"
    );
    drop(tx);
    assert_eq!(
        executes_onto(&pool, wf_s, p.step).await,
        0,
        "nothing written"
    );

    // A writer of the step's group (no authority over the curator's evolve
    // otherwise) keys on the lineage: the evolve waits for it.
    let writer_viewer = epigraph_db::Viewer::resolve(&pool, r)
        .await
        .expect("the writer's viewer");
    let mut writer = scoped
        .begin_as(&writer_viewer)
        .await
        .expect("the writer's stamp");
    epigraph_db::EdgeRepository::create_if_absent_including_retracted_signed_conn(
        &mut writer,
        None,
        wf_r,
        "workflow",
        p.step,
        "claim",
        "executes",
        Some(json!({"level": 2, "plan_index": 7})),
        None,
        None,
    )
    .await
    .expect("the writer inserts its workflow's executes edge");
    let content = "the curator's revision while the writer's edge is in flight";
    let evolver = p.api.clone();
    let curator_token = token(p.curator);
    let step = p.step;
    let task = tokio::spawn(async move {
        evolver
            .evolve(&curator_token, step, content, "revises")
            .await
    });
    let waited = evolve_waits_on_the_lineage_lock(&pool, &task).await;
    writer.commit().await.expect("the writer commits");
    let (status, body) = task.await.expect("the evolve task");
    let text = body.to_string();
    assert!(
        waited,
        "the evolve did not wait for the writer's in-flight executes edge ({status}: {text})"
    );
    assert_eq!(status, StatusCode::FORBIDDEN, "{text}");
    assert!(
        text.contains(&wf_r.to_string()) && text.contains(NOTHING_WRITTEN),
        "the refusal names the writer's workflow: {text}"
    );
    assert_eq!(claims_with_content(&pool, content).await, 0, "no claim");
    assert_eq!(
        executes_onto(&pool, wf_r, p.step).await,
        1,
        "the writer's edge landed"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// The plan lock `add_step` and `delete_step` take
// ─────────────────────────────────────────────────────────────────────────────

/// Whether a backend of this test's database waits for a lock while it runs a
/// statement that contains `statement`, polled until one does or `task`
/// finishes (deadline 30 s).
async fn waits_in<T>(pool: &PgPool, statement: &str, task: &tokio::task::JoinHandle<T>) -> bool {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while std::time::Instant::now() < deadline {
        let waiting: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
              WHERE datname = current_database() AND wait_event_type = 'Lock' \
                AND strpos(query, $1) > 0)",
        )
        .bind(statement)
        .fetch_one(pool)
        .await
        .expect("read pg_stat_activity");
        if waiting {
            return true;
        }
        if task.is_finished() {
            return false;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    false
}

/// The statement that takes the plan's row in
/// `WorkflowRepository::lock_for_plan_edit`.
const PLAN_LOCK: &str = "epigraph_workflow_lock_readable";

/// The one that takes its advisory lock (and the lineage's).
const ADVISORY_LOCK: &str = "pg_advisory_xact_lock(hashtext";

/// The statement that takes the parent's row in
/// `WorkflowRepository::lock_step_lineage_for_evolve`.
const PARENT_LOCK: &str = "COALESCE(c.step_lineage_id, c.id)";

/// Whether no other transaction holds a lock on `table`'s row `id`.
async fn is_free(pool: &PgPool, table: &str, id: Uuid) -> bool {
    let row: Option<i32> = sqlx::query_scalar(&format!(
        "SELECT 1 FROM {table} WHERE id = $1 FOR UPDATE SKIP LOCKED"
    ))
    .bind(id)
    .fetch_optional(pool)
    .await
    .expect("probe the row's lock");
    row.is_some()
}

/// The REST evolve takes the new step's `(content_hash, agent)` dedup lock
/// before the plan and the parent, as `add_step` does (backlog 5ff7a0c9): held
/// up on it, it holds neither row. The MCP twin is
/// `epigraph-mcp/tests/evolve_step_lineage_authority.rs`.
#[sqlx::test(migrations = "../../migrations")]
async fn an_evolve_takes_the_dedup_lock_before_the_plan_and_the_step(pool: PgPool) {
    let (curator, g) = fixture::seed_agent_with_group(&pool, "evolve-dedup-lock").await;
    let api = Api::prod_shaped(&pool).await;
    let wf = api
        .ingest(
            &token(curator),
            &public_in(extraction("acme-evolve-dedup-lock", 2), g),
        )
        .await;
    let (step, _) = first_step(&pool, wf).await;
    let content = "the first step, revised under a held pair";
    let mut hold = pool.begin().await.expect("the holder's transaction");
    epigraph_db::ClaimRepository::lock_content_hash_agent(
        &mut hold,
        &epigraph_crypto::ContentHasher::hash(content.as_bytes()),
        curator,
    )
    .await
    .expect("hold the pair");
    let (evolver, bearer) = (api.clone(), token(curator));
    let task =
        tokio::spawn(async move { evolver.evolve(&bearer, step, content, "supersedes").await });
    let waited = waits_in(&pool, "epigraph.claim_dedup", &task).await;
    let plan_free = is_free(&pool, "workflows", wf).await;
    let step_free = is_free(&pool, "claims", step).await;
    hold.commit().await.expect("release the pair");
    let (status, body) = task.await.expect("the evolve task");
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(waited, "the evolve did not wait on the pair");
    assert!(plan_free, "the evolve locked the plan before the pair");
    assert!(step_free, "the evolve locked the step before the pair");
}

/// The REST evolve takes the plan lock `delete_step` takes, in both orders
/// against a delete of ANOTHER step of the plan on a second connection. The
/// MCP twin is `step_rewire_app_role.rs`.
#[sqlx::test(migrations = "../../migrations")]
async fn an_evolve_and_a_delete_in_one_plan_wait_for_each_other(pool: PgPool) {
    let (curator, g) = fixture::seed_agent_with_group(&pool, "evolve-plan-lock").await;
    let api = Api::prod_shaped(&pool).await;
    let name = "acme-evolve-plan-lock";
    let wf = api
        .ingest(&token(curator), &public_in(extraction(name, 4), g))
        .await;
    let mut conn = pool.acquire().await.expect("conn");
    let steps = epigraph_ingest_executor::workflow_steps::ordered_steps(&mut conn, wf)
        .await
        .expect("order");
    drop(conn);
    assert_eq!(steps.len(), 4);
    let mut lineages = Vec::new();
    for s in &steps {
        let l: Uuid = sqlx::query_scalar("SELECT step_lineage_id FROM claims WHERE id = $1")
            .bind(s)
            .fetch_one(&pool)
            .await
            .expect("the step's lineage");
        lineages.push(l);
    }
    let evolve = |parent: Uuid, content: &'static str| {
        let (api, token) = (api.clone(), token(curator));
        tokio::spawn(async move { api.evolve(&token, parent, content, "supersedes").await })
    };

    // The delete first, not yet committed: the evolve waits on the plan.
    let mut delete = pool.begin().await.expect("the delete's transaction");
    epigraph_ingest_executor::delete_step(&mut delete, None, name, lineages[1])
        .await
        .expect("delete the second step");
    let task = evolve(steps[3], "the last step, revised");
    let waited = waits_in(&pool, PLAN_LOCK, &task).await;
    // It waits there before it takes the step, not on the way back to a plan
    // it had not locked.
    let step_free = is_free(&pool, "claims", steps[3]).await;
    delete.commit().await.expect("commit the delete");
    let (status, body) = task.await.expect("the evolve task");
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(waited, "the evolve did not wait on the plan");
    assert!(step_free, "the evolve locked the step before the plan");

    // The evolve first, stopped at the parent's row by a third connection: it
    // already holds the plan, so the delete waits.
    let mut hold = pool.begin().await.expect("the holder's transaction");
    sqlx::query("SELECT 1 FROM claims WHERE id = $1 FOR UPDATE")
        .bind(steps[0])
        .execute(&mut *hold)
        .await
        .expect("hold the parent's row");
    let evolving = evolve(steps[0], "the first step, revised");
    assert!(
        waits_in(&pool, "COALESCE(c.step_lineage_id, c.id)", &evolving).await,
        "the evolve never reached the parent's row"
    );
    let (deleter, lineage) = (pool.clone(), lineages[2]);
    let deleting = tokio::spawn(async move {
        let mut tx = deleter.begin().await.expect("the delete's transaction");
        epigraph_ingest_executor::delete_step(&mut tx, None, name, lineage)
            .await
            .expect("delete the third step");
        tx.commit().await.expect("commit the delete");
    });
    let waited = waits_in(&pool, PLAN_LOCK, &deleting).await;
    hold.commit().await.expect("release the parent's row");
    let (status, body) = evolving.await.expect("the evolve task");
    assert_eq!(status, StatusCode::OK, "{body}");
    deleting.await.expect("the delete task");
    assert!(waited, "the delete did not wait on the plan");

    let mut conn = pool.acquire().await.expect("conn");
    let left = epigraph_ingest_executor::workflow_steps::ordered_steps(&mut conn, wf)
        .await
        .expect("order");
    assert_eq!(left.len(), 2, "both deletes landed: {left:?}");
}

/// A plan that attaches to the lineage after the evolve read the set, and
/// before the evolve holds the lineage, is locked too: the evolve waits for an
/// edit of that plan before it writes.
#[sqlx::test(migrations = "../../migrations")]
async fn an_evolve_also_locks_a_plan_that_attached_while_it_waited(pool: PgPool) {
    let (curator, g) = fixture::seed_agent_with_group(&pool, "evolve-late-plan").await;
    let api = Api::prod_shaped(&pool).await;
    let ingest = |name: &'static str| {
        let (api, token) = (api.clone(), token(curator));
        async move { api.ingest(&token, &public_in(extraction(name, 1), g)).await }
    };
    let wf = ingest("acme-evolve-late-plan-a").await;
    let late = ingest("acme-evolve-late-plan-b").await;
    let (step, _) = first_step(&pool, wf).await;

    // The evolve holds its first plan and is stopped at the parent's row.
    let mut hold = pool.begin().await.expect("the holder's transaction");
    sqlx::query("SELECT 1 FROM claims WHERE id = $1 FOR UPDATE")
        .bind(step)
        .execute(&mut *hold)
        .await
        .expect("hold the parent's row");
    let (evolver, curator_token) = (api.clone(), token(curator));
    let evolving = tokio::spawn(async move {
        evolver
            .evolve(&curator_token, step, "the shared step, revised", "revises")
            .await
    });
    assert!(
        waits_in(&pool, PARENT_LOCK, &evolving).await,
        "the evolve never reached the parent's row"
    );
    // The second plan is being edited, and attaches to the step.
    let mut edit = pool.begin().await.expect("the edit's transaction");
    sqlx::query("SELECT 1 FROM workflows WHERE id = $1 FOR NO KEY UPDATE")
        .bind(late)
        .execute(&mut *edit)
        .await
        .expect("hold the late plan");
    sqlx::query(
        "INSERT INTO edges (id, source_id, source_type, target_id, target_type, relationship, \
                            properties) \
         VALUES (gen_random_uuid(), $1, 'workflow', $2, 'claim', 'executes', \
                 '{\"level\": 2, \"plan_index\": 7}')",
    )
    .bind(late)
    .bind(step)
    .execute(&mut *hold)
    .await
    .expect("attach the late plan");
    hold.commit().await.expect("commit the attachment");

    let waited = waits_in(&pool, PLAN_LOCK, &evolving).await;
    edit.commit().await.expect("end the edit");
    let (status, body) = evolving.await.expect("the evolve task");
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(waited, "the evolve did not wait on the late plan");
    assert_eq!(
        evolve_rows(&pool, CALLER_WRITE).await.len(),
        2,
        "one record per plan"
    );
}

/// The plans are taken in id order, whatever order the ids arrive in: while
/// the smallest is held, a larger one named first is still free.
#[sqlx::test(migrations = "../../migrations")]
async fn an_evolve_takes_its_plans_in_id_order(pool: PgPool) {
    let (curator, g) = fixture::seed_agent_with_group(&pool, "evolve-plan-order").await;
    let api = Api::prod_shaped(&pool).await;
    let mut plans = Vec::new();
    for name in ["acme-evolve-order-a", "acme-evolve-order-b"] {
        plans.push(
            api.ingest(&token(curator), &public_in(extraction(name, 1), g))
                .await,
        );
    }
    plans.sort();
    let (small, large) = (plans[0], plans[1]);

    let mut hold = pool.begin().await.expect("the holder's transaction");
    sqlx::query("SELECT 1 FROM workflows WHERE id = $1 FOR UPDATE")
        .bind(small)
        .execute(&mut *hold)
        .await
        .expect("hold the smaller plan");
    let locker = pool.clone();
    let locking = tokio::spawn(async move {
        let mut tx = locker.begin().await.expect("the locker's transaction");
        epigraph_db::WorkflowRepository::lock_plans_for_evolve(&mut tx, &[large, small])
            .await
            .expect("lock both plans");
        let held = !is_free(&locker, "workflows", large).await;
        tx.commit().await.expect("release both plans");
        held
    });
    let waited = waits_in(&pool, PLAN_LOCK, &locking).await;
    let large_free = is_free(&pool, "workflows", large).await;
    hold.commit().await.expect("release the smaller plan");
    assert!(
        locking.await.expect("the locking task"),
        "CALIBRATION: the larger plan is locked in the end"
    );
    assert!(waited, "nothing waited on the smaller plan");
    assert!(large_free, "the larger plan was taken first");
}

/// Record `client` as an active `claims:admin` client of `agent`, and mint its
/// token.
async fn admin_token(pool: &PgPool, agent: Uuid) -> String {
    let client = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO oauth_clients (id, client_id, client_name, client_type, allowed_scopes, \
                                    granted_scopes, status, agent_id) \
         VALUES ($1, $2, 'test admin', 'human', ARRAY['claims:admin'], ARRAY['claims:admin'], \
                 'active', $3)",
    )
    .bind(client)
    .bind(format!("test-admin-{client}"))
    .bind(agent)
    .execute(pool)
    .await
    .expect("the admin's client record");
    token_for_client(
        client,
        agent,
        &["claims:read", "claims:write", "claims:admin"],
    )
}

/// An admin that writes the step's group evolves a step whose plan is private
/// to a group it does not read. The evolve and an edit of that plan still run
/// one after the other, in both orders, and the answer names no plan.
#[sqlx::test(migrations = "../../migrations")]
async fn an_admins_evolve_and_an_edit_of_a_plan_it_cannot_read_wait_for_each_other(pool: PgPool) {
    let name = "acme-evolve-unread-plan";
    let p = private_plan(&pool, name).await;
    let (_, elsewhere) = fixture::seed_agent_with_group(&pool, "evolve-unread-owner").await;
    sqlx::query("UPDATE workflows SET visibility = 'group', owner_group_id = $2 WHERE id = $1")
        .bind(p.workflow_id)
        .bind(elsewhere)
        .execute(&pool)
        .await
        .expect("the plan in a group the admin is not in");
    let (admin, _) = fixture::seed_agent_with_group(&pool, "evolve-unread-admin").await;
    add_writer(&pool, p.g, admin).await;
    let admin_token = admin_token(&pool, admin).await;
    let scoped = ScopedPool::connect_downgraded_for_tests(
        &fixture::database_url_for(&pool).await,
        SessionGucMode::Session,
        "epigraph_app",
    )
    .await
    .expect("app-role ScopedPool");
    let viewer = epigraph_db::Viewer::resolve(&pool, admin)
        .await
        .expect("the admin's viewer");
    let mut tx = scoped.begin_as(&viewer).await.expect("the admin's stamp");
    let reads: i64 = sqlx::query_scalar("SELECT count(*) FROM workflows WHERE id = $1")
        .bind(p.workflow_id)
        .fetch_one(&mut *tx)
        .await
        .expect("read as the admin");
    drop(tx);
    assert_eq!(reads, 0, "CALIBRATION: the admin does not read the plan");

    let mut conn = pool.acquire().await.expect("conn");
    let steps = epigraph_ingest_executor::workflow_steps::ordered_steps(&mut conn, p.workflow_id)
        .await
        .expect("order");
    drop(conn);
    assert_eq!(steps.len(), 3);
    let mut lineages = Vec::new();
    for s in &steps {
        let l: Uuid = sqlx::query_scalar("SELECT step_lineage_id FROM claims WHERE id = $1")
            .bind(s)
            .fetch_one(&pool)
            .await
            .expect("the step's lineage");
        lineages.push(l);
    }
    let evolve = |content: &'static str| {
        let (api, token, step) = (p.api.clone(), admin_token.clone(), steps[0]);
        tokio::spawn(async move { api.evolve(&token, step, content, "revises").await })
    };
    let names_no_plan = |body: &Value| {
        let text = body.to_string();
        assert!(
            !text.contains(&p.workflow_id.to_string()) && !text.contains(name),
            "the answer names the plan: {text}"
        );
    };

    // The edit first, not yet committed.
    let mut delete = pool.begin().await.expect("the delete's transaction");
    epigraph_ingest_executor::delete_step(&mut delete, None, name, lineages[2])
        .await
        .expect("delete the last step");
    let task = evolve("the first step, revised by the admin");
    let waited = waits_in(&pool, ADVISORY_LOCK, &task).await;
    let step_free = is_free(&pool, "claims", steps[0]).await;
    delete.commit().await.expect("commit the delete");
    let (status, body) = task.await.expect("the evolve task");
    assert_eq!(status, StatusCode::OK, "{body}");
    names_no_plan(&body);
    assert!(waited, "the evolve did not wait on the plan");
    assert!(step_free, "the evolve locked the step before the plan");

    // The evolve first, stopped at the parent's row.
    let mut hold = pool.begin().await.expect("the holder's transaction");
    sqlx::query("SELECT 1 FROM claims WHERE id = $1 FOR UPDATE")
        .bind(steps[0])
        .execute(&mut *hold)
        .await
        .expect("hold the parent's row");
    let evolving = evolve("the first step, revised again");
    assert!(
        waits_in(&pool, PARENT_LOCK, &evolving).await,
        "the evolve never reached the parent's row"
    );
    let (deleter, lineage) = (pool.clone(), lineages[1]);
    let deleting = tokio::spawn(async move {
        let mut tx = deleter.begin().await.expect("the delete's transaction");
        epigraph_ingest_executor::delete_step(&mut tx, None, name, lineage)
            .await
            .expect("delete the second step");
        tx.commit().await.expect("commit the delete");
    });
    let waited = waits_in(&pool, ADVISORY_LOCK, &deleting).await;
    hold.commit().await.expect("release the parent's row");
    let (status, body) = evolving.await.expect("the evolve task");
    assert_eq!(status, StatusCode::OK, "{body}");
    names_no_plan(&body);
    deleting.await.expect("the delete task");
    assert!(waited, "the delete did not wait on the plan");
}

// ─────────────────────────────────────────────────────────────────────────────
// A call PostgreSQL ends because it and another waited for each other
// ─────────────────────────────────────────────────────────────────────────────

/// Make every later session of this test's database look for a deadlock only
/// after 5 s of waiting. [`closes_a_cycle`]'s own session never looks, so the
/// call under test is the one PostgreSQL ends.
async fn slow_deadlock_checks(pool: &PgPool) {
    let db: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(pool)
        .await
        .expect("current_database");
    sqlx::query(&format!(
        "ALTER DATABASE \"{db}\" SET deadlock_timeout = '5s'"
    ))
    .execute(pool)
    .await
    .expect("set deadlock_timeout");
}

/// Hold `table`'s row `held`, start `call`, and once it waits for that row
/// (in `statement`) ask for the plan it already holds. PostgreSQL ends the
/// call; its answer is returned.
async fn closes_a_cycle(
    pool: &PgPool,
    (table, held): (&str, Uuid),
    statement: &str,
    plan: Uuid,
    call: impl std::future::Future<Output = (StatusCode, Value)> + Send + 'static,
) -> (StatusCode, Value) {
    let mut other = pool.begin().await.expect("the other transaction");
    sqlx::query("SET LOCAL deadlock_timeout = '120s'")
        .execute(&mut *other)
        .await
        .expect("the other session never looks for a deadlock");
    sqlx::query(&format!("SELECT 1 FROM {table} WHERE id = $1 FOR UPDATE"))
        .bind(held)
        .execute(&mut *other)
        .await
        .expect("hold the row");
    let task = tokio::spawn(call);
    assert!(
        waits_in(pool, statement, &task).await,
        "the call never reached the held row"
    );
    sqlx::query("SELECT 1 FROM workflows WHERE id = $1 FOR UPDATE")
        .bind(plan)
        .execute(&mut *other)
        .await
        .expect("the other transaction gets the plan when the call gives way");
    other.rollback().await.expect("rollback");
    task.await.expect("the call")
}

/// `evolve_step` and `delete_step` answer a deadlock with a 409 that says to
/// retry, names no row and wrote nothing; the same call then succeeds.
#[sqlx::test(migrations = "../../migrations")]
async fn a_step_write_ended_by_a_deadlock_answers_a_retryable_409(pool: PgPool) {
    slow_deadlock_checks(&pool).await;
    let (curator, g) = fixture::seed_agent_with_group(&pool, "evolve-deadlock").await;
    let api = Api::prod_shaped(&pool).await;
    let name = "acme-evolve-deadlock";
    let wf = api
        .ingest(&token(curator), &public_in(extraction(name, 2), g))
        .await;
    let (step, executes) = first_step(&pool, wf).await;
    let lineage: Uuid = sqlx::query_scalar("SELECT step_lineage_id FROM claims WHERE id = $1")
        .bind(step)
        .fetch_one(&pool)
        .await
        .expect("the step's lineage");
    let retryable = |(status, body): (StatusCode, Value)| {
        let text = body.to_string();
        assert_eq!(status, StatusCode::CONFLICT, "{text}");
        assert!(text.contains(epigraph_db::DEADLOCK_RETRY), "{text}");
        assert!(!text.contains(&wf.to_string()), "names the plan: {text}");
    };

    let content = "the first step, revised after a retry";
    let evolve = || {
        let (api, token) = (api.clone(), token(curator));
        async move { api.evolve(&token, step, content, "revises").await }
    };
    retryable(closes_a_cycle(&pool, ("claims", step), PARENT_LOCK, wf, evolve()).await);
    assert_eq!(claims_with_content(&pool, content).await, 0, "no claim");
    let (status, body) = evolve().await;
    assert_eq!(status, StatusCode::OK, "the retry: {body}");

    let delete = || {
        let (api, token) = (api.clone(), token(curator));
        async move {
            api.call(
                Method::POST,
                "/api/v1/workflows/steps/delete",
                &token,
                Some(&json!({"canonical_name": name, "step_lineage_id": lineage})),
            )
            .await
        }
    };
    retryable(
        closes_a_cycle(
            &pool,
            ("edges", executes),
            "epigraph_retire_plan_members",
            wf,
            delete(),
        )
        .await,
    );
    let (status, body) = delete().await;
    assert_eq!(status, StatusCode::OK, "the retry: {body}");
}

/// While a large ingest of the caller's agent runs, each route that writes one
/// claim answers a 409 with the code and `retryable`, and writes nothing; after
/// the ingest the same call succeeds.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_write_behind_a_large_ingest_answers_a_retryable_409(pool: PgPool) {
    let (curator, g) = fixture::seed_agent_with_group(&pool, "evolve-behind-ingest").await;
    let api = Api::prod_shaped(&pool).await;
    let bearer = token(curator);
    let name = "acme-evolve-behind-ingest";
    let wf = api
        .ingest(&bearer, &public_in(extraction(name, 2), g))
        .await;
    let (step, _) = first_step(&pool, wf).await;
    let evidence = "evidence behind an ingest";
    let evidence_hash = epigraph_crypto::ContentHasher::to_hex(
        &epigraph_crypto::ContentHasher::hash(evidence.as_bytes()),
    );
    let calls = [
        (
            "/api/v1/claims".to_string(),
            "a claim behind an ingest",
            json!({"content": "a claim behind an ingest", "agent_id": curator}),
        ),
        (
            "/api/v1/submit/packet".to_string(),
            "a packet behind an ingest",
            json!({
                "claim": {"content": "a packet behind an ingest", "initial_truth": 0.7,
                          "agent_id": curator},
                "evidence": [{
                    "content_hash": evidence_hash,
                    "evidence_type": {"type": "observation", "observed_at": chrono::Utc::now(),
                                      "method": "probe", "location": null},
                    "raw_content": evidence, "signature": null
                }],
                "reasoning_trace": {
                    "methodology": "deductive", "inputs": [{"type": "evidence", "index": 0}],
                    "confidence": 0.7, "explanation": "probe", "signature": null
                },
                "signature": "0".repeat(128)
            }),
        ),
        (
            "/api/v1/workflows/steps".to_string(),
            "a step behind an ingest",
            json!({"canonical_name": name, "step_text": "a step behind an ingest"}),
        ),
        (
            format!("/api/v1/workflows/steps/{step}/evolve"),
            "a revision behind an ingest",
            json!({"parent_id": step, "content": "a revision behind an ingest",
                   "edge_type": "revises"}),
        ),
    ];

    let mut ingest = pool.begin().await.expect("the ingest's transaction");
    let claims: Vec<_> = (0..=epigraph_db::ClaimRepository::MAX_PAIR_LOCKS_PER_AGENT)
        .map(|i| (None, i.to_be_bytes().to_vec(), curator))
        .collect();
    epigraph_db::ClaimRepository::lock_new_claims(
        &mut ingest,
        &claims,
        epigraph_core::TenancyDecl::Inherited,
    )
    .await
    .expect("the ingest's lock");
    for (uri, content, body) in &calls {
        let (status, answer) = api.call(Method::POST, uri, &bearer, Some(body)).await;
        assert_eq!(status, StatusCode::CONFLICT, "{uri}: {answer}");
        assert_eq!(
            answer["details"],
            json!({"code": "lock_conflict", "retryable": true,
                   "reason": epigraph_db::LOCK_CONFLICT_RETRY}),
            "{uri}: {answer}"
        );
        assert_eq!(claims_with_content(&pool, content).await, 0, "{uri}");
    }
    ingest.commit().await.expect("the ingest commits");
    for (uri, content, body) in &calls {
        let (status, answer) = api.call(Method::POST, uri, &bearer, Some(body)).await;
        assert!(status.is_success(), "{uri}, retried: {status} {answer}");
        assert_eq!(claims_with_content(&pool, content).await, 1, "{uri}");
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// The evolve and the writers of `executes` edges
// ─────────────────────────────────────────────────────────────────────────────

/// A curator's public one-step plan whose step was evolved once, so that the head
/// carries the lineage and the plan's edge is on the frozen step.
async fn plan_with_an_evolved_step(pool: &PgPool, api: &Api, name: &str) -> (Uuid, Uuid, Uuid) {
    let (curator, g) = fixture::seed_agent_with_group(pool, name).await;
    let wf = api
        .ingest(&token(curator), &public_in(extraction(name, 1), g))
        .await;
    let (step, _) = first_step(pool, wf).await;
    let (status, body) = api
        .evolve(
            &token(curator),
            step,
            &format!("{name}, evolved"),
            "revises",
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let head: Uuid = sqlx::query_scalar(
        "SELECT h.id FROM claims h JOIN claims s ON s.step_lineage_id = h.step_lineage_id \
          WHERE s.id = $1 AND h.id <> s.id AND h.is_current",
    )
    .bind(step)
    .fetch_one(pool)
    .await
    .expect("the head of the lineage");
    (curator, wf, head)
}

/// The writer of an `executes` edge: it takes the lineage's key, then the INSERT
/// locks the plan and the step.
async fn write_executes(
    conn: &mut sqlx::PgConnection,
    wf: Uuid,
    step: Uuid,
) -> Result<Uuid, epigraph_db::DbError> {
    epigraph_db::EdgeRepository::create_signed_conn(
        conn,
        None,
        wf,
        "workflow",
        step,
        "claim",
        "executes",
        Some(json!({"level": 2, "plan_index": 7})),
        None,
        None,
    )
    .await
}

/// A writer that holds the lineage's key and has not written its edge yet goes
/// through an evolve that waits for the key, although the evolve holds the plan's
/// row: the plan edit's lock does not stop a writer of links. Mutation: let 237's
/// `epigraph_workflow_lock_readable` lock `FOR UPDATE` again.
#[sqlx::test(migrations = "../../migrations")]
async fn an_executes_writer_goes_through_an_evolve_that_waits_for_it(pool: PgPool) {
    let api = Api::prod_shaped(&pool).await;
    let (curator, wf, head) = plan_with_an_evolved_step(&pool, &api, "acme-evolve-through").await;
    let mut writer = pool.begin().await.expect("the writer's transaction");
    epigraph_db::WorkflowRepository::lock_step_lineage_shared(&mut writer, head)
        .await
        .expect("the lineage's key");
    let (evolver, bearer) = (api.clone(), token(curator));
    let task = tokio::spawn(async move {
        evolver
            .evolve(&bearer, head, "evolved beside a writer", "revises")
            .await
    });
    assert!(
        evolve_waits_on_the_lineage_lock(&pool, &task).await,
        "the evolve waits for the key"
    );
    // The writer would be the one to find the circle.
    sqlx::query("SET LOCAL deadlock_timeout = '100ms'")
        .execute(&mut *writer)
        .await
        .expect("deadlock_timeout");
    write_executes(&mut writer, wf, head)
        .await
        .expect("the edge is written while the evolve waits");
    writer.commit().await.expect("commit the edge");
    let (status, body) = task.await.expect("the evolve task");
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// Evolves of one step and writers of `executes` edges onto it, all through the calls
/// the product makes: none is ended by a deadlock or refused.
#[sqlx::test(migrations = "../../migrations")]
async fn evolves_and_executes_writers_of_one_plan_never_deadlock(pool: PgPool) {
    const EVOLVES: usize = 40;
    let api = Api::prod_shaped(&pool).await;
    let (curator, wf, head) = plan_with_an_evolved_step(&pool, &api, "acme-evolve-crowd").await;
    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut writers = Vec::new();
    for _ in 0..4 {
        let (pool, done) = (pool.clone(), done.clone());
        writers.push(tokio::spawn(async move {
            let (mut wrote, mut refused) = (0, Vec::new());
            while !done.load(std::sync::atomic::Ordering::SeqCst) {
                let mut tx = pool.begin().await.expect("begin");
                match write_executes(&mut tx, wf, head).await {
                    Ok(_) => {
                        tx.rollback().await.expect("end");
                        wrote += 1;
                    }
                    Err(e) => refused.push(e.to_string()),
                }
            }
            (wrote, refused)
        }));
    }
    let mut evolvers = Vec::new();
    for who in 0..2 {
        let (api, bearer) = (api.clone(), token(curator));
        evolvers.push(tokio::spawn(async move {
            let mut refused = Vec::new();
            for n in 0..EVOLVES {
                let text = format!("a crowded revision {who} {n}");
                let (status, body) = api.evolve(&bearer, head, &text, "revises").await;
                if status != StatusCode::OK {
                    refused.push(format!("{status}: {body}"));
                }
            }
            refused
        }));
    }
    let mut refused = Vec::new();
    for e in evolvers {
        refused.extend(e.await.expect("an evolver"));
    }
    done.store(true, std::sync::atomic::Ordering::SeqCst);
    let mut wrote = 0;
    for w in writers {
        let (n, bad) = w.await.expect("a writer");
        wrote += n;
        refused.extend(bad);
    }
    println!("evolve crowd: {wrote} edges beside {} evolves", 2 * EVOLVES);
    assert_eq!(refused, Vec::<String>::new());
    assert!(
        wrote >= EVOLVES,
        "PREMISE: the writers ran beside them: {wrote}"
    );
}
