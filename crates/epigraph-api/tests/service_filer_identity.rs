#![cfg(feature = "db")]
//! A non-interactive SERVICE FILER, end to end over kernel REST (backlog
//! d654d46c; the path `docs/tenancy.md` "Non-interactive service filer"
//! describes).
//!
//! The filer is an unlinked `service` OAuth client. Its agent is put on the
//! migration-149 author-binding allowlist for a named registered human H and
//! holds a writer membership of one team G. It never holds an operator link,
//! because a link makes an agent stdio-only (107, `operated_agent_token.rs`).
//! Everything runs on the APPLICATION ROLE, with the operator binding ARMED,
//! through the full router, with the token the client really mints:
//!
//! * the first `client_credentials` mint materializes the client's agent
//!   (that is how the agent comes to exist, and why an allowance needs one
//!   mint first);
//! * CONTROL: before the allowance the filer is unbound: its packet is refused
//!   `OPL01` with nothing written, and the team verb will not add it to G
//!   (`GRP04`, no row written);
//! * after it, the team verb still refuses a team H does not write (`GRP03`);
//! * `POST /api/v1/submit/packet` (a claim with one evidence row) with
//!   `group_id = G` lands in G, authored by the filer's agent, and
//!   `GET /api/v1/claims/:id` names that agent and H in `authored_by`;
//! * `POST /api/v1/evidence` (outside a packet) on that G claim is written:
//!   the writer membership of G admits it;
//! * `POST /api/v1/workflows/ingest` stores a G-private workflow for it, and
//!   `POST /api/v1/workflows/hierarchical/:id/outcome` records its run: each
//!   step row is on the step it names, the report is the filer's own and
//!   counts as one by a writer of the workflow's group, and a retry with the
//!   same `idempotency_key` writes nothing;
//! * a team the filer is a writer of but H does not write is refused `OPL02`,
//!   and H's personal group is refused 403 (a personal group is never a team);
//! * the token exchanges for the `episcience` audience, for the same
//!   principal and scopes, and the exchanged token is refused on the kernel;
//! * revoking the allowance unbinds the filer at once (`OPL01`), with the same
//!   token and the membership still in place; its next evidence write on the
//!   G claim is refused too, as a missing claim (404), because a verb-made
//!   team's membership stops counting once the agent has no live human (236),
//!   and so is its next outcome report on the G workflow, with nothing written.
//!
//! PINNED AS OBSERVED, not defended: a team H writes that the filer is NOT a
//! member of (G2) ADMITS the filer's claim. Migration 206's
//! `epigraph_writable_teams` gives an agent every team its live human writes
//! (`via = 'operator'`, owner decision D-V3), and `epigraph_human_of` returns
//! H for an allowlisted agent (149), so the packet route stamps G2 into the
//! write. The writer membership of G therefore does NOT confine the filer's
//! CLAIMS: 149 scopes them to "groups its operator writes". It bounds the
//! non-claim writes the binding does not gate (149's door gap): evidence
//! outside a packet on the G2 claim is refused 403, so a claim filed into G2
//! is stranded for later evidence. Whether D-V3 should exclude allowlisted
//! agents is an open operator question; if it is narrowed, the G2 arm flips
//! to a refusal and this pin must change with it.
//!
//! Verified to fail: without the allowance the team verb refuses S (`GRP04`);
//! with 235's `GRP04` refusal disabled, the unbound control fails (the verb
//! adds S); with `authored_by`'s filer human dropped (`authored_by.rs`), the
//! read-back names no human; without S's writer row in G, the G packet is
//! still admitted (D-V3) but the evidence write on the G claim is refused.

mod viewer_fixture;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use epigraph_api::create_router;
use epigraph_api::oauth::token_exchange::TokenExchangeAudiences;
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_db::{ScopedPool, SessionGucMode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;
use viewer_fixture::{as_role, database_url_for, downgraded_pool};

/// The one extension audience this server exchanges for.
const EXT: &str = "episcience";
/// The filer's scopes: read back, write claims, evidence and edges. No admin
/// scope, no extension scope.
const FILER_SCOPES: &[&str] = &[
    "claims:read",
    "claims:write",
    "evidence:write",
    "edges:write",
];

/// Both pools the application role; the router exchanges for [`EXT`] only.
async fn app_role_state(pool: &PgPool) -> AppState {
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(pool)
            .await
            .expect("read epigraph_app");
    assert!(
        !bypassrls,
        "epigraph_app holds BYPASSRLS: every arm here is vacuous"
    );
    let url = database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let raw = downgraded_pool(pool, "epigraph_app").await;
    let mut state = AppState::with_db(raw, ApiConfig::default())
        .with_dev_jwt_fallback()
        .with_token_exchange_audiences(TokenExchangeAudiences::parse(Some(EXT)));
    state.scoped = Some(scoped);
    state
        .load_entity_type_cache()
        .await
        .expect("load the entity-type cache");
    state
}

/// `req` through the full router of `state`: `(status, body)`.
async fn send(state: &AppState, req: Request<Body>) -> (StatusCode, Value) {
    let resp = create_router(state.clone())
        .oneshot(req)
        .await
        .expect("response");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let body = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
    (status, body)
}

/// A claim with one observation as its evidence, authored by `author`, for
/// team `group`.
fn packet(author: Uuid, group: Uuid, content: &str) -> Value {
    let evidence = format!("evidence for {content}");
    let evidence_hash = epigraph_crypto::ContentHasher::to_hex(
        &epigraph_crypto::ContentHasher::hash(evidence.as_bytes()),
    );
    json!({
        "claim": { "content": content, "initial_truth": 0.7, "agent_id": author },
        "evidence": [{
            "content_hash": evidence_hash,
            "evidence_type": {
                "type": "observation",
                "observed_at": chrono::Utc::now(),
                "method": "instrument run",
                "location": null
            },
            "raw_content": evidence,
            "signature": null
        }],
        "reasoning_trace": {
            "methodology": "deductive",
            "inputs": [{"type": "evidence", "index": 0}],
            "confidence": 0.7,
            "explanation": "filed from the run's result file",
            "signature": null
        },
        "signature": "0".repeat(128),
        "group_id": group,
    })
}

/// `POST /api/v1/submit/packet` with `bearer`, a fresh claim of `label` by
/// `author` for `group`: `(status, body, content)`.
async fn file(
    state: &AppState,
    bearer: &str,
    author: Uuid,
    group: Uuid,
    label: &str,
) -> (StatusCode, Value, String) {
    let content = format!("service filer: {label} {}", Uuid::new_v4());
    let (status, body) = send(
        state,
        Request::builder()
            .method(Method::POST)
            .uri("/api/v1/submit/packet")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
            .body(Body::from(packet(author, group, &content).to_string()))
            .expect("request"),
    )
    .await;
    (status, body, content)
}

/// `(agent_id, owner_group_id)` of every claim with `content`, read on the
/// harness (superuser) pool, so a row the caller could not see is counted.
async fn claims_with_content(pool: &PgPool, content: &str) -> Vec<(Uuid, Uuid)> {
    let hash = epigraph_crypto::ContentHasher::hash(content.as_bytes());
    sqlx::query_as("SELECT agent_id, owner_group_id FROM claims WHERE content_hash = $1")
        .bind(hash.as_slice())
        .fetch_all(pool)
        .await
        .expect("read back")
}

/// A refusal that names `code` and leaves nothing written.
async fn assert_refused(
    pool: &PgPool,
    (status, body, content): (StatusCode, Value, String),
    want: StatusCode,
    code: &str,
    arm: &str,
) {
    assert_eq!(status, want, "{arm}: {body}");
    assert!(
        body.to_string().contains(code),
        "{arm} names {code}: {body}"
    );
    assert!(
        claims_with_content(pool, &content).await.is_empty(),
        "{arm}: nothing written"
    );
}

/// `POST /api/v1/evidence` with `bearer`: one fresh observation by `author`
/// on `claim`, outside any packet: `(status, body, raw_content)`.
async fn attach(
    state: &AppState,
    bearer: &str,
    author: Uuid,
    claim: Uuid,
    label: &str,
) -> (StatusCode, Value, String) {
    let raw = format!("attached evidence: {label} {}", Uuid::new_v4());
    let (status, body) = send(
        state,
        Request::builder()
            .method(Method::POST)
            .uri("/api/v1/evidence")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
            .body(Body::from(
                json!({
                    "agent_id": author,
                    "claim_id": claim,
                    "raw_content": raw,
                    "evidence_type": {
                        "type": "observation",
                        "observed_at": chrono::Utc::now(),
                        "method": "instrument run",
                        "location": null
                    }
                })
                .to_string(),
            ))
            .expect("request"),
    )
    .await;
    (status, body, raw)
}

/// The claim of every evidence row whose body is `raw`, read on the harness
/// (superuser) pool.
async fn evidence_with_body(pool: &PgPool, raw: &str) -> Vec<Uuid> {
    sqlx::query_scalar("SELECT claim_id FROM evidence WHERE content_hash = $1")
        .bind(blake3::hash(raw.as_bytes()).as_bytes().as_slice())
        .fetch_all(pool)
        .await
        .expect("read back evidence")
}

/// An evidence write refused with `want` that leaves nothing written.
async fn assert_attach_refused(
    pool: &PgPool,
    (status, body, raw): (StatusCode, Value, String),
    want: StatusCode,
    arm: &str,
) {
    assert_eq!(status, want, "{arm}: {body}");
    assert!(
        evidence_with_body(pool, &raw).await.is_empty(),
        "{arm}: nothing written"
    );
}

/// `POST uri` with `bearer` and a JSON `payload`: `(status, body)`.
async fn post(state: &AppState, bearer: &str, uri: &str, payload: Value) -> (StatusCode, Value) {
    send(
        state,
        Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
            .body(Body::from(payload.to_string()))
            .expect("request"),
    )
    .await
}

/// `POST /api/v1/workflows/hierarchical/:id/outcome` with `bearer`: a
/// successful run of steps 0 and 1 of `workflow`, reported under `key`.
async fn report(state: &AppState, bearer: &str, workflow: Uuid, key: &str) -> (StatusCode, Value) {
    let step = |i: usize| {
        json!({"step_index": i, "planned": format!("planned {i}"), "actual": "done",
               "deviated": false})
    };
    post(
        state,
        bearer,
        &format!("/api/v1/workflows/hierarchical/{workflow}/outcome"),
        json!({"success": true, "outcome_details": "the run finished", "quality": 0.9,
               "idempotency_key": key, "step_executions": [step(0), step(1)]}),
    )
    .await
}

/// What `workflow`'s outcome reports have left behind, read on the harness
/// (superuser) pool.
#[derive(Debug, PartialEq)]
struct Outcomes {
    use_count: Option<i64>,
    /// `(reporter_id, reporter_owned, counts_for_promotion)` of each report.
    reports: Vec<(Uuid, bool, bool)>,
    /// `(planned text, step_claim_id)` of each step row.
    steps: Vec<(String, Option<Uuid>)>,
}

async fn outcomes(pool: &PgPool, workflow: Uuid) -> Outcomes {
    Outcomes {
        use_count: sqlx::query_scalar(
            "SELECT (metadata->>'use_count')::bigint FROM workflows WHERE id = $1",
        )
        .bind(workflow)
        .fetch_one(pool)
        .await
        .expect("the counters"),
        reports: sqlx::query_as(
            "SELECT reporter_id, reporter_owned, counts_for_promotion \
               FROM workflow_outcome_reports WHERE workflow_id = $1",
        )
        .bind(workflow)
        .fetch_all(pool)
        .await
        .expect("the reports"),
        steps: sqlx::query_as(
            "SELECT tool_pattern[1], step_claim_id FROM behavioral_executions \
              WHERE workflow_id = $1 ORDER BY 1",
        )
        .bind(workflow)
        .fetch_all(pool)
        .await
        .expect("the step rows"),
    }
}

/// The SQLSTATE of the team verb's refusal to add `agent` to `group` as a
/// writer, run on the maintenance role; `None` if it added the row.
async fn verb_add_refusal(pool: &PgPool, group: Uuid, agent: Uuid) -> Option<String> {
    as_role(pool, "epigraph_maintenance", |mut conn| async move {
        let r = sqlx::query("SELECT * FROM public.epigraph_team_group_add_member($1, $2, $3, $4)")
            .bind(group)
            .bind(agent)
            .bind("writer")
            .bind("service filer control")
            .fetch_all(&mut *conn)
            .await;
        let code = r.err().map(|e| {
            e.as_database_error()
                .and_then(|d| d.code())
                .map(|c| c.into_owned())
                .unwrap_or_else(|| format!("not a database error: {e}"))
        });
        (conn, code)
    })
    .await
}

/// One row's first column of `sql`, run with `binds` on a session downgraded
/// to `epigraph_maintenance` (the operator CLI's role).
async fn maintenance<T>(pool: &PgPool, sql: &'static str, binds: &[Uuid]) -> T
where
    T: for<'r> sqlx::Decode<'r, sqlx::Postgres> + sqlx::Type<sqlx::Postgres> + Send + Unpin,
    T: 'static,
{
    let binds = binds.to_vec();
    as_role(pool, "epigraph_maintenance", |mut conn| async move {
        let mut q = sqlx::query_scalar::<_, T>(sql);
        for b in binds {
            q = q.bind(b);
        }
        let v = q.fetch_one(&mut *conn).await.expect(sql);
        (conn, v)
    })
    .await
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_allowlisted_service_filer_writes_its_team_over_rest_as_its_own_agent(pool: PgPool) {
    // H, a registered human; G and G2, teams H administers; G3, a team of
    // another human that H does not write.
    let (h, h_personal) = viewer_fixture::seed_human_operator(&pool, "filer-operator").await;
    let (h2, _) = viewer_fixture::seed_human_operator(&pool, "other-operator").await;
    let g = viewer_fixture::verb_team_group(&pool, "filer target", h).await;
    let g2 = viewer_fixture::verb_team_group(&pool, "operator's other team", h).await;
    let g3 = viewer_fixture::verb_team_group(&pool, "another human's team", h2).await;

    // The filer: a `service` client with a known secret and NO agent yet.
    let secret_bytes: [u8; 32] = *blake3::hash(b"service filer identity").as_bytes();
    let secret = hex::encode(secret_bytes);
    let client_id = format!("epigraph_{}", hex::encode(&secret_bytes[..16]));
    let scopes: Vec<String> = FILER_SCOPES.iter().map(|s| (*s).to_string()).collect();
    let client: Uuid = sqlx::query_scalar(
        "INSERT INTO oauth_clients (client_id, client_secret_hash, client_name, client_type, \
                                    allowed_scopes, granted_scopes, status, \
                                    legal_entity_name, legal_contact_email) \
         VALUES ($1, $2, 'service filer', 'service', $3, $3, 'active', 'Fixture Org', \
                 'fixture@example.invalid') RETURNING id",
    )
    .bind(&client_id)
    .bind(blake3::hash(&secret_bytes).as_bytes().as_slice())
    .bind(&scopes)
    .fetch_one(&pool)
    .await
    .expect("the service client");
    let armed: bool = maintenance::<bool>(
        &pool,
        "SELECT armed_now FROM public.epigraph_arm_operator_binding()",
        &[],
    )
    .await;
    assert!(armed, "CALIBRATION: this call armed the binding");
    let state = app_role_state(&pool).await;

    // The mint materializes the client's agent S; the token carries exactly
    // the filer's scopes.
    let (status, body) = send(
        &state,
        Request::builder()
            .method(Method::POST)
            .uri("/oauth/token")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({"grant_type": "client_credentials", "client_id": client_id,
                       "client_secret": secret})
                .to_string(),
            ))
            .expect("request"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "client_credentials: {body}");
    assert_eq!(body["scope"], json!(FILER_SCOPES.join(" ")), "{body}");
    let bearer = body["access_token"]
        .as_str()
        .expect("access token")
        .to_string();
    let s: Uuid = sqlx::query_scalar("SELECT agent_id FROM oauth_clients WHERE id = $1")
        .bind(client)
        .fetch_one(&pool)
        .await
        .expect("the first mint pins the client's agent");
    assert!(
        !viewer_fixture::has_unrevoked_row(&pool, g, s).await,
        "CALIBRATION"
    );
    // A writer row of S in G3, a team H does not write. The team verb refuses
    // to add one (GRP04 while S is unbound, GRP03 after), so it is written
    // directly: it stands for a FOREIGN-WRITE row the allowance lists and an
    // operator left in place.
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'writer')",
    )
    .bind(g3)
    .bind(s)
    .execute(&pool)
    .await
    .expect("S writes in G3");

    // CONTROL: no allowance, so S is unbound and armed refuses it.
    assert_refused(
        &pool,
        file(&state, &bearer, s, g3, "before the allowance").await,
        StatusCode::FORBIDDEN,
        "OPL01",
        "unbound",
    )
    .await;
    // CONTROL: nor will the team verb add it to G: it belongs to no human.
    assert_eq!(
        verb_add_refusal(&pool, g, s).await.as_deref(),
        Some("GRP04"),
        "the team verb refuses an unbound agent"
    );
    assert!(
        !viewer_fixture::has_unrevoked_row(&pool, g, s).await,
        "GRP04: nothing written"
    );

    // The allowance, on the maintenance role (`epigraph-operator
    // allow-author-binding-client`'s definer).
    let binding: String = maintenance::<String>(
        &pool,
        "SELECT effective_binding \
           FROM public.epigraph_allow_author_binding_client($1, $2, 'service filer')",
        &[client, h],
    )
    .await;
    assert_eq!(binding, "client_allowlist", "the allowance binds S");
    // The verb still refuses a team H does not write (GRP03 is checked before
    // the "already a member" refusal, so S's direct G3 row does not mask it).
    assert_eq!(
        verb_add_refusal(&pool, g3, s).await.as_deref(),
        Some("GRP03"),
        "the team verb refuses a team the operator does not write"
    );
    // Only now may the team verb add S to G: it needs S's live human, and
    // that H writes G.
    viewer_fixture::verb_team_group_add(&pool, g, s, "writer").await;

    // Into G: written, one evidence row, authored by S, owned by G.
    let (status, body, content) = file(&state, &bearer, s, g, "team G").await;
    assert_eq!(status, StatusCode::CREATED, "G: {body}");
    assert_eq!(body["owner_group_id"], json!(g), "{body}");
    assert_eq!(body["visibility"], json!("team"), "{body}");
    assert_eq!(claims_with_content(&pool, &content).await, vec![(s, g)]);
    let claim: Uuid = serde_json::from_value(body["claim_id"].clone()).expect("claim_id");
    let evidence = body["evidence_ids"].as_array().expect("evidence_ids");
    assert_eq!(evidence.len(), 1, "{body}");
    let evidence_claim: Uuid = sqlx::query_scalar("SELECT claim_id FROM evidence WHERE id = $1")
        .bind(Uuid::parse_str(evidence[0].as_str().expect("an id")).expect("uuid"))
        .fetch_one(&pool)
        .await
        .expect("the evidence row");
    assert_eq!(evidence_claim, claim, "the evidence is the claim's");

    // Read back with the filer's own token: S filed it, for H.
    let (status, body) = send(
        &state,
        Request::builder()
            .method(Method::GET)
            .uri(format!("/api/v1/claims/{claim}"))
            .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
            .body(Body::empty())
            .expect("request"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "read back: {body}");
    let authored = &body["authored_by"];
    assert_eq!(authored["source"], json!("agent"), "{authored}");
    assert_eq!(authored["agent"]["id"], json!(s), "{authored}");
    assert_eq!(authored["human"]["id"], json!(h), "{authored}");

    // Evidence outside a packet, on the G claim: the membership admits it.
    let (status, body, raw) = attach(&state, &bearer, s, claim, "on the G claim").await;
    assert_eq!(status, StatusCode::CREATED, "evidence on G: {body}");
    assert_eq!(evidence_with_body(&pool, &raw).await, vec![claim]);

    // A workflow of G, stored by the filer, and the outcome of its run.
    let step = |text: &str| {
        json!({"compound": text, "rationale": "", "operations": [], "generality": [],
               "confidence": 0.8})
    };
    let (status, body) = post(
        &state,
        &bearer,
        "/api/v1/workflows/ingest",
        json!({
            "source": {"canonical_name": "service-filer-run", "goal": "File one run's results",
                       "generation": 0, "metadata": {}},
            "thesis_derivation": "TopDown",
            "phases": [{"title": "Run", "summary": "The filer's run",
                        "steps": [step("Read the result file"), step("File the result")]}],
            "relationships": [],
            "tenancy": {"visibility": "group", "owner_group_id": g},
        }),
    )
    .await;
    assert!(status.is_success(), "ingest into G: {status} {body}");
    let workflow: Uuid = serde_json::from_value(body["workflow_id"].clone()).expect("workflow_id");
    let plan: Vec<(Uuid, String, Uuid)> = sqlx::query_as(
        "SELECT c.id, c.content, c.owner_group_id FROM edges e JOIN claims c ON c.id = e.target_id \
          WHERE e.source_id = $1 AND e.relationship = 'executes' \
            AND c.properties->>'level' = '2' AND c.visibility = 'group' \
          ORDER BY (e.properties->>'plan_index')::int",
    )
    .bind(workflow)
    .fetch_all(&pool)
    .await
    .expect("the plan's steps");
    let texts: Vec<(&str, Uuid)> = plan.iter().map(|(_, t, o)| (t.as_str(), *o)).collect();
    assert_eq!(
        texts,
        [("Read the result file", g), ("File the result", g)],
        "CALIBRATION: two private steps of G"
    );
    let (status, body) = report(&state, &bearer, workflow, "run-1").await;
    assert_eq!(status, StatusCode::OK, "outcome on G: {body}");
    assert_eq!(body["unresolved_step_indices"], json!([]), "{body}");
    assert_eq!(body["idempotent_replay"], json!(false), "{body}");
    let reported = Outcomes {
        use_count: Some(1),
        // The filer writes in G, so the report is the workflow's, not only
        // the reporter's, and counts.
        reports: vec![(s, false, true)],
        steps: vec![
            ("planned 0".to_string(), Some(plan[0].0)),
            ("planned 1".to_string(), Some(plan[1].0)),
        ],
    };
    assert_eq!(outcomes(&pool, workflow).await, reported);
    // A retry of the same report is answered, not recorded again.
    let (status, body) = report(&state, &bearer, workflow, "run-1").await;
    assert_eq!(status, StatusCode::OK, "retry: {body}");
    assert_eq!(body["idempotent_replay"], json!(true), "{body}");
    assert_eq!(outcomes(&pool, workflow).await, reported, "retry");

    // Outside what H writes: refused by the binding, nothing written.
    assert_refused(
        &pool,
        file(&state, &bearer, s, g3, "a team H does not write").await,
        StatusCode::FORBIDDEN,
        "OPL02",
        "G3",
    )
    .await;
    // H's personal group is never a team.
    assert_refused(
        &pool,
        file(&state, &bearer, s, h_personal, "H's personal group").await,
        StatusCode::FORBIDDEN,
        "is not a team you may write",
        "H personal",
    )
    .await;

    // PINNED AS OBSERVED (see the module doc): a team H writes, S not a
    // member, admits the claim through H (D-V3).
    assert!(
        !viewer_fixture::has_unrevoked_row(&pool, g2, s).await,
        "CALIBRATION: S holds no row in G2"
    );
    let (status, body, content) = file(&state, &bearer, s, g2, "H's other team").await;
    assert_eq!(status, StatusCode::CREATED, "G2: {body}");
    assert_eq!(claims_with_content(&pool, &content).await, vec![(s, g2)]);
    // ...but evidence outside a packet on that G2 claim is refused: for
    // non-claim writes the membership, which S lacks in G2, is the limit. A
    // claim filed into G2 is stranded for later evidence and edges.
    let g2_claim: Uuid = serde_json::from_value(body["claim_id"].clone()).expect("claim_id");
    assert_attach_refused(
        &pool,
        attach(&state, &bearer, s, g2_claim, "on the G2 claim").await,
        StatusCode::FORBIDDEN,
        "evidence on G2",
    )
    .await;

    // The token exchange for the extension: same principal, same scopes, at
    // most five minutes, and refused on the kernel.
    let pairs = [
        (
            "grant_type",
            "urn:ietf:params:oauth:grant-type:token-exchange",
        ),
        ("subject_token", bearer.as_str()),
        (
            "subject_token_type",
            "urn:ietf:params:oauth:token-type:access_token",
        ),
        (
            "requested_token_type",
            "urn:ietf:params:oauth:token-type:access_token",
        ),
        ("audience", EXT),
    ];
    let (status, body) = send(
        &state,
        Request::builder()
            .method(Method::POST)
            .uri("/oauth/token")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(
                serde_urlencoded::to_string(pairs).expect("form"),
            ))
            .expect("request"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "exchange: {body}");
    let exchanged = body["access_token"].as_str().expect("access_token");
    let subject = state.jwt_config.validate_token(&bearer).expect("subject");
    let got = state
        .jwt_config
        .validate_token_for_audience(exchanged, EXT)
        .expect("the extension admits it");
    assert_eq!(got.aud, EXT);
    assert_eq!((got.sub, got.agent_id), (client, Some(s)));
    assert_eq!(got.scopes, subject.scopes);
    assert!(
        (1..=300).contains(&body["expires_in"].as_i64().expect("expires_in")),
        "{body}"
    );
    let (status, body, content) = file(&state, exchanged, s, g, "with the exchanged token").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "kernel refuses: {body}");
    assert!(claims_with_content(&pool, &content).await.is_empty());

    // Incident response: revoking the allowance unbinds S at once.
    let revoked: bool = maintenance::<bool>(
        &pool,
        "SELECT revoked_now \
           FROM public.epigraph_revoke_author_binding_client($1, 'incident drill')",
        &[client],
    )
    .await;
    assert!(revoked, "CALIBRATION: the allowance is revoked");
    assert!(viewer_fixture::has_unrevoked_row(&pool, g, s).await);
    assert_refused(
        &pool,
        file(&state, &bearer, s, g, "after the revoke").await,
        StatusCode::FORBIDDEN,
        "OPL01",
        "revoked",
    )
    .await;
    // Evidence outside a packet is not gated by the binding; it fails because
    // the G membership (a verb-made team) stops counting once S has no live
    // human (236), so the G claim reads as missing to S.
    assert_attach_refused(
        &pool,
        attach(&state, &bearer, s, claim, "after the revoke").await,
        StatusCode::NOT_FOUND,
        "evidence after the revoke",
    )
    .await;
    // The same for the G workflow: a new report finds no such workflow.
    let (status, body) = report(&state, &bearer, workflow, "run-2").await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "outcome after the revoke: {body}"
    );
    assert_eq!(
        outcomes(&pool, workflow).await,
        reported,
        "after the revoke"
    );
}
