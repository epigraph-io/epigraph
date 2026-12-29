#![cfg(feature = "db")]
//! A sealed claim is not edited in place over HTTP, on the APPLICATION ROLE:
//! `PATCH /api/v1/claims/:id`, `PUT /api/v1/claims/:id` with properties,
//! `PATCH /api/v1/claims/:id/labels`, the audited admin form of both patches,
//! and the counters of `POST /api/v1/workflows/:id/outcome` each answer 409
//! with `details.code` `claim_sealed` and write nothing. The same caller makes
//! the same call on an open claim, so no refusal here is about authority.
//!
//! `POST /api/v1/frames/:id/evidence` and `POST /api/v1/claims/:id/assess` file a
//! belief input on a sealed claim, with an `evidence_type` from the
//! calibration's list only: any other is the same 409. Sent again, neither
//! moves a sealed claim's belief, nor an open one's.
//!
//! `POST /api/v1/mass-functions/:id/retract` and `/unretract` take one fixed
//! reason on a sealed claim; any other is the same 409.
//!
//! `POST /api/v1/claims/:id/challenge`, and a conflict decided against a sealed
//! claim, are for a member who can open it; anyone else is the same 409.
//!
//! The link routes write a link to a sealed claim, and patch one, without the
//! words of its properties, and the answer says so.
//!
//! `POST /api/v1/claims/:id/dedup` and `/retract` stand on a sealed claim; the
//! text of their reason is then kept in no table and no log line, and the
//! answer says so.
//!
//! # Verified to fail
//!
//! With `not_sealed_sql` answering `(true)` and `refuse_sealed_edit_conn`
//! answering `Ok(())` (`epigraph-db/src/repos/claim/sealed.rs`), each
//! test of a refusal fails at its first refusal. With `either_sealed_conn`
//! answering `Ok(false)` the reason test fails. With
//! `refuse_unlisted_words_on_sealed_claim` answering `Ok(())`
//! (`epigraph-engine/src/sealed_bba.rs`) the belief-input test fails. With
//! `refuse_challenge_of_unopened_conn` answering `Ok(())` the challenge test
//! fails. With `withhold_link_words_conn` answering `Ok(false)` the link test
//! fails.

mod viewer_fixture;

use axum::body::Body;
use axum::http::Request;
use axum::routing::{patch, post};
use epigraph_api::middleware::bearer::AuthContext;
use epigraph_api::middleware::ClientType;
use epigraph_api::routes::{
    assess, bba_retract, belief, challenge, claims, conflicts, edges, versioning, workflows,
};
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_db::repos::mass_function::SEALED_RETRACT_REASON;
use epigraph_db::repos::privatization::{
    seal_content_sentinel, PrivatizationRepository, SealCommitItem,
};
use epigraph_db::{ScopedPool, SessionGucMode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;
use viewer_fixture::{database_url_for, downgraded_pool, seed_agent_with_group, seed_group_claim};

/// A word only the edits carry.
const WORD: &str = "tribromide";

async fn app(pool: &PgPool) -> axum::Router {
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(pool)
            .await
            .expect("read epigraph_app");
    assert!(
        !bypassrls,
        "epigraph_app holds BYPASSRLS: every arm is vacuous"
    );
    let url = database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let raw = downgraded_pool(pool, "epigraph_app").await;
    let mut state = AppState::with_db(raw, ApiConfig::default());
    state.scoped = Some(scoped);
    axum::Router::new()
        .route(
            "/api/v1/claims/:id",
            patch(claims::patch_claim).put(claims::update_claim),
        )
        .route("/api/v1/claims/:id/labels", patch(claims::update_labels))
        .route("/api/v1/claims/:id/assess", post(assess::assess_claim))
        .route("/api/v1/frames/:id/evidence", post(belief::submit_evidence))
        .route("/api/v1/claims/:id/dedup", post(versioning::mark_duplicate))
        .route(
            "/api/v1/claims/:id/retract",
            post(versioning::retract_claim),
        )
        .route(
            "/api/v1/claims/:id/challenge",
            post(challenge::submit_challenge),
        )
        .route(
            "/api/v1/conflicts/:a/:b/resolve",
            post(conflicts::resolve_conflict),
        )
        .route(
            "/api/v1/mass-functions/:id/retract",
            post(bba_retract::retract_bba),
        )
        .route(
            "/api/v1/mass-functions/:id/unretract",
            post(bba_retract::unretract_bba),
        )
        .route("/api/v1/edges", post(edges::create_edge))
        .route(
            "/api/v1/edges/hierarchical",
            post(edges::create_hierarchical_edge),
        )
        .route("/api/v1/edges/:id", patch(edges::patch_edge))
        .route(
            "/api/v1/candidates/edges",
            post(edges::stage_candidate_edge),
        )
        .route("/api/v1/claims/:id/relate", post(edges::relate_claims))
        .route(
            "/api/v1/workflows/:id/outcome",
            post(workflows::report_outcome),
        )
        .with_state(state)
}

fn token(agent: Uuid, client: Uuid, scopes: &[&str]) -> AuthContext {
    AuthContext {
        client_id: client,
        agent_id: Some(agent),
        owner_id: Some(agent),
        client_type: ClientType::Human,
        scopes: scopes.iter().map(|s| (*s).to_string()).collect(),
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    }
}

/// `agent`'s OAuth client under the agent's own id: a ledger row names both the
/// token's client and its owner, and each is a foreign key to `oauth_clients`.
async fn oauth_client(pool: &PgPool, agent: Uuid, scopes: &[&str]) {
    let scopes: Vec<String> = scopes.iter().map(|s| (*s).to_string()).collect();
    sqlx::query(
        "INSERT INTO oauth_clients (id, client_id, client_name, client_type, allowed_scopes, \
                                    granted_scopes, status, agent_id) \
         VALUES ($1, $1::text, 'sealed edit caller', 'human', $2, $2, 'active', $1)",
    )
    .bind(agent)
    .bind(&scopes)
    .execute(pool)
    .await
    .expect("seed the caller's client");
}

async fn send(
    app: &axum::Router,
    auth: &AuthContext,
    method: &str,
    uri: &str,
    body: &Value,
) -> (u16, Value) {
    let req = Request::builder()
        .uri(uri)
        .method(method)
        .header("content-type", "application/json")
        .extension(auth.clone())
        .body(Body::from(body.to_string()))
        .expect("request");
    let resp = app.clone().oneshot(req).await.expect("response");
    let status = resp.status().as_u16();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// Seal `claim` as a plan does.
async fn seal(pool: &PgPool, claim: Uuid, group: Uuid) {
    key_epoch(pool, group).await;
    let item = SealCommitItem {
        claim_id: claim,
        content_ct: vec![0xAA; 48],
        labels_ct: vec![0xAB; 48],
        properties_ct: vec![0xAC; 48],
        content_hash: claim.as_bytes().repeat(2),
        versions: vec![],
        evidence: vec![],
    };
    let mut tx = pool.begin().await.expect("begin");
    let sealed = PrivatizationRepository::seal_claims_conn(&mut tx, group, 0, &[item], None)
        .await
        .expect("seal");
    assert_eq!(sealed, vec![claim]);
    tx.commit().await.expect("commit");
}

async fn key_epoch(pool: &PgPool, group: Uuid) {
    sqlx::query(
        "INSERT INTO group_key_epochs (group_id, epoch, status) VALUES ($1, 0, 'active') \
         ON CONFLICT DO NOTHING",
    )
    .bind(group)
    .execute(pool)
    .await
    .expect("key epoch");
}

type Row = (String, Vec<String>, Value, f64);

async fn row(pool: &PgPool, claim: Uuid) -> Row {
    sqlx::query_as("SELECT content, labels, properties, truth_value FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("the claim")
}

/// 409 `claim_sealed` naming the claim, the row as it was, and neither the
/// ledger nor the admin audit carries anything of the edit.
async fn assert_refused(
    pool: &PgPool,
    claim: Uuid,
    before: &Row,
    (status, body): (u16, Value),
    what: &str,
) {
    assert_eq!(status, 409, "{what}: {body}");
    assert_eq!(body["details"]["code"], "claim_sealed", "{what}: {body}");
    assert!(
        body["details"].get("retryable").is_none(),
        "{what}: the same call is refused again: {body}"
    );
    let reason = body["details"]["reason"].as_str().unwrap_or_default();
    assert!(reason.contains(&claim.to_string()), "{what}: {body}");
    assert_eq!(&row(pool, claim).await, before, "{what}: the row changed");
    let ledger: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM provenance_log p WHERE to_jsonb(p)::text LIKE '%' || $1 || '%'",
    )
    .bind(WORD)
    .fetch_one(pool)
    .await
    .expect("read the ledger");
    assert_eq!(ledger, 0, "{what}: the ledger carries the edit");
    let audited: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM security_events WHERE event_type = 'claims.admin_write'",
    )
    .fetch_one(pool)
    .await
    .expect("read the audit");
    assert_eq!(audited, 0, "{what}: an admin audit row stayed");
}

/// `(what, method, path suffix, body)` of every in-place edit.
fn edits() -> Vec<(&'static str, &'static str, &'static str, Value)> {
    vec![
        ("PATCH labels", "PATCH", "", json!({"add_labels": [WORD]})),
        (
            "PATCH label removal",
            "PATCH",
            "",
            json!({"remove_labels": [WORD]}),
        ),
        (
            "PATCH properties",
            "PATCH",
            "",
            json!({"properties": {"note": WORD}}),
        ),
        (
            "PATCH both",
            "PATCH",
            "",
            json!({"add_labels": [WORD], "properties": {"note": WORD}}),
        ),
        ("/labels", "PATCH", "/labels", json!({"add": [WORD]})),
    ]
}

/// A writer of the owning group is refused on every route, and lands the same
/// edits on an open claim of that group. A PUT that also names a truth value
/// is refused whole.
#[sqlx::test(migrations = "../../migrations")]
async fn a_writers_edit_of_a_sealed_claim_is_409_claim_sealed(pool: PgPool) {
    let app = app(&pool).await;
    let (agent, group) = seed_agent_with_group(&pool, "sealed-edit-writer").await;
    let sealed = seed_group_claim(&pool, agent, group, "to be sealed").await;
    let open = seed_group_claim(&pool, agent, group, "an open claim").await;
    seal(&pool, sealed, group).await;
    oauth_client(&pool, agent, &["claims:write"]).await;
    let auth = token(agent, agent, &["claims:read", "claims:write"]);
    let before = row(&pool, sealed).await;
    assert_eq!(before.0, seal_content_sentinel(sealed), "PREMISE: sealed");

    let mut all = edits();
    all.push((
        "PUT properties and truth",
        "PUT",
        "",
        json!({"properties": {"note": WORD}, "truth_value": 0.9}),
    ));
    for (what, method, suffix, body) in &all {
        let uri = format!("/api/v1/claims/{sealed}{suffix}");
        let out = send(&app, &auth, method, &uri, body).await;
        assert_refused(&pool, sealed, &before, out, what).await;
    }
    for (what, method, suffix, body) in &all {
        let uri = format!("/api/v1/claims/{open}{suffix}");
        let (status, answer) = send(&app, &auth, method, &uri, body).await;
        assert_eq!(status, 200, "CONTROL {what} on an open claim: {answer}");
    }
    assert_eq!(row(&pool, open).await.2["note"], WORD, "CONTROL: it landed");
}

/// A `claims:admin` caller outside the owning group goes through the audited
/// path: refused alike on a sealed claim, with no audit row left behind, and
/// admitted and audited on an open one.
#[sqlx::test(migrations = "../../migrations")]
async fn an_admins_edit_of_a_sealed_claim_is_409_claim_sealed(pool: PgPool) {
    let app = app(&pool).await;
    let (author, group) = seed_agent_with_group(&pool, "sealed-edit-author").await;
    let (admin, _) = seed_agent_with_group(&pool, "sealed-edit-admin").await;
    oauth_client(&pool, admin, &["claims:admin"]).await;
    let sealed = seed_group_claim(&pool, author, group, "to be sealed").await;
    let open = seed_group_claim(&pool, author, group, "an open claim").await;
    seal(&pool, sealed, group).await;
    // The admin reads the group and does not write it: a claim it cannot read is
    // answered as missing before any write.
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'reader')",
    )
    .bind(group)
    .bind(admin)
    .execute(&pool)
    .await
    .expect("readable by the admin");
    let auth = token(
        admin,
        admin,
        &["claims:read", "claims:write", "claims:admin"],
    );
    let before = row(&pool, sealed).await;

    for (what, method, suffix, body) in edits() {
        let uri = format!("/api/v1/claims/{sealed}{suffix}");
        let out = send(&app, &auth, method, &uri, &body).await;
        assert_refused(&pool, sealed, &before, out, &format!("admin {what}")).await;
    }
    let edits = edits();
    for (what, method, suffix, body) in &edits {
        let uri = format!("/api/v1/claims/{open}{suffix}");
        let (status, answer) = send(&app, &auth, method, &uri, body).await;
        assert_eq!(status, 200, "CONTROL admin {what}: {answer}");
    }
    let audited: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM security_events WHERE event_type = 'claims.admin_write'",
    )
    .fetch_one(&pool)
    .await
    .expect("read the audit");
    assert_eq!(
        audited,
        i64::try_from(edits.len()).expect("a small count"),
        "CONTROL: the admin's edits took the audited path"
    );
}

/// A belief input's `evidence_type` is readable beside the claim, so on a sealed
/// claim it is a listed value; an open claim keeps any key.
#[sqlx::test(migrations = "../../migrations")]
async fn a_belief_input_on_a_sealed_claim_carries_no_word(pool: PgPool) {
    let app = app(&pool).await;
    let (agent, group) = seed_agent_with_group(&pool, "sealed-belief-input").await;
    let sealed = seed_group_claim(&pool, agent, group, "to be sealed").await;
    let open = seed_group_claim(&pool, agent, group, "an open claim").await;
    seal(&pool, sealed, group).await;
    oauth_client(&pool, agent, &["claims:write", "evidence:write"]).await;
    let auth = token(
        agent,
        agent,
        &["claims:read", "claims:write", "evidence:write"],
    );
    let frame: Uuid = sqlx::query_scalar(
        "INSERT INTO frames (name, hypotheses) VALUES ('sealed belief input', \
                                                       ARRAY['h0','h1']::text[]) RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .expect("seed frame");
    let call = |route: &str, claim: Uuid, kind: &str| match route {
        "evidence" => (
            format!("/api/v1/frames/{frame}/evidence"),
            json!({ "claim_id": claim, "agent_id": agent, "evidence_type": kind,
                    "masses": { "0": 0.6, "0,1": 0.4 } }),
        ),
        _ => (
            format!("/api/v1/claims/{claim}/assess"),
            json!({ "evidence_type": kind, "methodology": "instrumental", "confidence": 0.9,
                    "supports": true }),
        ),
    };
    let stored = |claim: Uuid| {
        sqlx::query_scalar::<_, Option<String>>(
            "SELECT evidence_type FROM mass_functions WHERE claim_id = $1",
        )
        .bind(claim)
        .fetch_all(&pool)
    };
    let before = row(&pool, sealed).await;
    for route in ["evidence", "assess"] {
        let (uri, body) = call(route, sealed, WORD);
        let out = send(&app, &auth, "POST", &uri, &body).await;
        assert!(!out.1.to_string().contains(WORD), "{route}: {}", out.1);
        assert_refused(&pool, sealed, &before, out, route).await;
        assert_eq!(stored(sealed).await.expect("BBAs"), vec![], "{route}");
    }
    for route in ["evidence", "assess"] {
        for (claim, kind) in [(sealed, "empirical"), (open, WORD)] {
            let (uri, body) = call(route, claim, kind);
            let (status, answer) = send(&app, &auth, "POST", &uri, &body).await;
            assert!(
                (200..300).contains(&status),
                "CONTROL {route} {kind}: {status} {answer}"
            );
        }
    }
    let kinds = |kind: &str| vec![Some(kind.to_string()); 2];
    assert_eq!(stored(sealed).await.expect("BBAs"), kinds("empirical"));
    assert_eq!(stored(open).await.expect("BBAs"), kinds(WORD));
}

/// `POST /api/v1/mass-functions/:id/retract` and `/unretract` take one fixed
/// reason on a sealed claim: any other is the same 409, and the BBA stays as it
/// was. An open claim keeps any reason.
#[sqlx::test(migrations = "../../migrations")]
async fn a_retraction_on_a_sealed_claim_keeps_no_word(pool: PgPool) {
    let app = app(&pool).await;
    let (agent, group) = seed_agent_with_group(&pool, "sealed-retraction").await;
    let sealed = seed_group_claim(&pool, agent, group, "to be sealed").await;
    let open = seed_group_claim(&pool, agent, group, "an open claim").await;
    seal(&pool, sealed, group).await;
    oauth_client(&pool, agent, &["claims:write", "evidence:write"]).await;
    let auth = token(
        agent,
        agent,
        &["claims:read", "claims:write", "evidence:write"],
    );
    let before = row(&pool, sealed).await;
    for (claim, reason) in [(sealed, SEALED_RETRACT_REASON), (open, WORD)] {
        let uri = format!("/api/v1/claims/{claim}/assess");
        let body = json!({ "evidence_type": "empirical", "methodology": "instrumental",
                           "confidence": 0.9, "supports": true });
        let (status, answer) = send(&app, &auth, "POST", &uri, &body).await;
        assert!((200..300).contains(&status), "PREMISE: {status} {answer}");
        let bba: Uuid = sqlx::query_scalar("SELECT id FROM mass_functions WHERE claim_id = $1")
            .bind(claim)
            .fetch_one(&pool)
            .await
            .expect("one BBA");
        for (act, retracted) in [("retract", true), ("unretract", false)] {
            let uri = format!("/api/v1/mass-functions/{bba}/{act}");
            let state = || {
                sqlx::query_scalar::<_, bool>(
                    "SELECT retracted_at IS NOT NULL FROM mass_functions WHERE id = $1",
                )
                .bind(bba)
                .fetch_one(&pool)
            };
            if claim == sealed {
                let out = send(&app, &auth, "POST", &uri, &json!({ "reason": WORD })).await;
                assert!(!out.1.to_string().contains(WORD), "{act}: {}", out.1);
                assert_refused(&pool, sealed, &before, out, act).await;
                assert_eq!(state().await.expect("the BBA"), !retracted, "{act}");
                assert_eq!(tables_with_word(&pool).await, Vec::<String>::new());
            }
            let (status, answer) =
                send(&app, &auth, "POST", &uri, &json!({ "reason": reason })).await;
            assert_eq!(status, 200, "{act}: {answer}");
            assert_eq!(state().await.expect("the BBA"), retracted, "{act}");
        }
    }
}

/// Both routes write one BBA per author and key, so the same call sent again
/// is not new evidence, sealed or not, and needs no id to be recognised by.
#[sqlx::test(migrations = "../../migrations")]
async fn a_repeated_belief_input_moves_no_claim(pool: PgPool) {
    let app = app(&pool).await;
    let (agent, group) = seed_agent_with_group(&pool, "sealed-belief-repeat").await;
    oauth_client(&pool, agent, &["claims:write", "evidence:write"]).await;
    let auth = token(
        agent,
        agent,
        &["claims:read", "claims:write", "evidence:write"],
    );
    let frame: Uuid = sqlx::query_scalar(
        "INSERT INTO frames (name, hypotheses) VALUES ('sealed belief repeat', \
                                                       ARRAY['h0','h1']::text[]) RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .expect("seed frame");
    for route in ["evidence", "assess"] {
        let mut ends = Vec::new();
        for sealed in [true, false] {
            let claim = seed_group_claim(&pool, agent, group, &format!("{route} {sealed}")).await;
            if sealed {
                seal(&pool, claim, group).await;
            }
            let (uri, body) = match route {
                "evidence" => (
                    format!("/api/v1/frames/{frame}/evidence"),
                    json!({ "claim_id": claim, "agent_id": agent, "evidence_type": "empirical",
                            "masses": { "0": 0.6, "0,1": 0.4 } }),
                ),
                _ => (
                    format!("/api/v1/claims/{claim}/assess"),
                    json!({ "evidence_type": "empirical", "methodology": "instrumental",
                            "confidence": 0.9, "supports": true }),
                ),
            };
            let mut first: Option<Value> = None;
            for n in 0..3 {
                let what = format!("{route}, sealed {sealed}, call {n}");
                let (status, answer) = send(&app, &auth, "POST", &uri, &body).await;
                assert!((200..300).contains(&status), "{what}: {status} {answer}");
                // The claim's belief columns, then its BBAs with their masses.
                let now: Value = sqlx::query_scalar(
                    "SELECT jsonb_build_array(c.truth_value, c.belief, c.plausibility, \
                                              c.pignistic_prob, \
                              (SELECT jsonb_agg(m.masses) FROM mass_functions m \
                                WHERE m.claim_id = c.id)) \
                       FROM claims c WHERE c.id = $1",
                )
                .bind(claim)
                .fetch_one(&pool)
                .await
                .expect("belief");
                assert_eq!(now[4].as_array().map(Vec::len), Some(1), "{what}: {now}");
                assert_eq!(first.get_or_insert(now.clone()), &now, "{what}");
            }
            ends.push(first);
        }
        assert_eq!(ends[0], ends[1], "{route}: sealed as open");
    }
}

/// The outcome counters live in the workflow claim's properties. A seal
/// removes the `workflow` label, so the route answers 404 for a claim sealed
/// by a plan; here the ciphertext row stands alone beside a claim that kept
/// its label, so what answers is the counters' own write.
#[sqlx::test(migrations = "../../migrations")]
async fn an_outcome_does_not_count_on_a_sealed_workflow_claim(pool: PgPool) {
    let app = app(&pool).await;
    let (agent, group) = seed_agent_with_group(&pool, "sealed-outcome").await;
    let workflow = seed_group_claim(&pool, agent, group, r#"{"goal": "g", "steps": []}"#).await;
    sqlx::query("UPDATE claims SET labels = ARRAY['workflow'] WHERE id = $1")
        .bind(workflow)
        .execute(&pool)
        .await
        .expect("a flat workflow");
    let auth = token(agent, Uuid::new_v4(), &["claims:read", "claims:write"]);
    let uri = format!("/api/v1/workflows/{workflow}/outcome");
    let report = json!({"success": true, "outcome_details": WORD, "goal_text": "g"});

    key_epoch(&pool, group).await;
    sqlx::query(
        "INSERT INTO claim_encryption (claim_id, group_id, epoch, privacy_tier, encrypted_content) \
         VALUES ($1, $2, 0, 'fully_private', decode('0badc0de', 'hex'))",
    )
    .bind(workflow)
    .bind(group)
    .execute(&pool)
    .await
    .expect("the ciphertext row");
    let before = row(&pool, workflow).await;
    let out = send(&app, &auth, "POST", &uri, &report).await;
    assert_refused(&pool, workflow, &before, out, "outcome").await;
    let runs: i64 =
        sqlx::query_scalar("SELECT count(*) FROM behavioral_executions WHERE workflow_id = $1")
            .bind(workflow)
            .fetch_one(&pool)
            .await
            .expect("count runs");
    assert_eq!(runs, 0, "a refused report records no run");

    sqlx::query("DELETE FROM claim_encryption WHERE claim_id = $1")
        .bind(workflow)
        .execute(&pool)
        .await
        .expect("no ciphertext row");
    let (status, answer) = send(&app, &auth, "POST", &uri, &report).await;
    assert_eq!(status, 200, "CONTROL: {answer}");
    assert_eq!(row(&pool, workflow).await.2["use_count"], 1);
}

/// Every table of the schema with a row that carries [`WORD`]: "nowhere in
/// plaintext" is asked of all of them, not of the places a writer is known to
/// use.
async fn tables_with_word(pool: &PgPool) -> Vec<String> {
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT c.relname::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
          WHERE n.nspname = 'public' AND c.relkind = 'r' ORDER BY 1",
    )
    .fetch_all(pool)
    .await
    .expect("list the tables");
    assert!(tables.len() > 50, "PREMISE: {tables:?}");
    let mut found = Vec::new();
    for table in tables {
        let hit: bool = sqlx::query_scalar(&format!(
            "SELECT EXISTS (SELECT 1 FROM public.\"{table}\" t \
                             WHERE to_jsonb(t)::text LIKE '%' || $1 || '%')"
        ))
        .bind(WORD)
        .fetch_one(pool)
        .await
        .expect("search a table");
        if hit {
            found.push(table);
        }
    }
    found
}

/// Everything logged on this thread while `f` runs, at every level.
async fn logged<F: std::future::Future>(f: F) -> (F::Output, String) {
    #[derive(Clone, Default)]
    struct Sink(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Sink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("sink").extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let sink = Sink::default();
    let writer = sink.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    let out = f.await;
    drop(guard);
    let text = String::from_utf8_lossy(&sink.0.lock().expect("sink")).into_owned();
    (out, text)
}

/// A duplicate mark and a retraction, with the retired claim sealed and then
/// with the other one: 200, `reason_withheld` in the answer, the text in no
/// table and no log line, and the ledger row says that a reason was withheld.
/// Between open claims the reason is kept and the answer says nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn a_reason_about_a_sealed_claim_is_not_kept(pool: PgPool) {
    let app = app(&pool).await;
    let (agent, group) = seed_agent_with_group(&pool, "sealed-reason").await;
    // A retraction needs an admin of the owning group.
    sqlx::query(
        "UPDATE group_memberships SET role = 'admin' WHERE group_id = $1 AND agent_id = $2",
    )
    .bind(group)
    .bind(agent)
    .execute(&pool)
    .await
    .expect("admin of the group");
    oauth_client(&pool, agent, &["claims:write"]).await;
    let auth = token(agent, agent, &["claims:read", "claims:write"]);
    // Open claims last: from then on the word is on record.
    for sealed in [Some(0), Some(1), None] {
        for (suffix, into_key) in [("dedup", "canonical_id"), ("retract", "retracted_by")] {
            let what = format!("{suffix}, sealed {sealed:?}");
            let a = seed_group_claim(&pool, agent, group, &format!("{what} a")).await;
            let b = seed_group_claim(&pool, agent, group, &format!("{what} b")).await;
            if let Some(which) = sealed {
                seal(&pool, [a, b][which], group).await;
            }
            let uri = format!("/api/v1/claims/{a}/{suffix}");
            let body = json!({ into_key: b, "reason": WORD });
            let ((status, answer), log) = logged(send(&app, &auth, "POST", &uri, &body)).await;
            assert_eq!(status, 200, "{what}: {answer}");
            let current: bool = sqlx::query_scalar("SELECT is_current FROM claims WHERE id = $1")
                .bind(a)
                .fetch_one(&pool)
                .await
                .expect("the claim");
            assert!(!current, "{what}: the act stands");
            assert!(
                log.contains(&a.to_string()),
                "PREMISE {what}: logged: {log}"
            );
            assert!(!log.contains(WORD), "{what}: the log carries it: {log}");
            let ledger: Vec<Value> = sqlx::query_scalar(
                "SELECT patch_payload FROM provenance_log \
                  WHERE record_id = $1 AND action = 'mark_duplicate'",
            )
            .bind(a)
            .fetch_all(&pool)
            .await
            .expect("the ledger");
            assert_eq!(ledger.len(), usize::from(suffix == "dedup"), "{what}");
            if sealed.is_some() {
                assert_eq!(
                    answer["reason_withheld"],
                    epigraph_db::REASON_WITHHELD_NOTICE,
                    "{what}: {answer}"
                );
                assert_eq!(
                    tables_with_word(&pool).await,
                    Vec::<String>::new(),
                    "{what}"
                );
                for payload in &ledger {
                    assert_eq!(
                        payload["reason_withheld"], "claim_sealed",
                        "{what}: {payload}"
                    );
                    assert!(payload.get("reason").is_none(), "{what}: {payload}");
                }
            } else {
                assert!(answer.get("reason_withheld").is_none(), "CONTROL: {answer}");
                for payload in &ledger {
                    assert_eq!(payload["reason"], WORD, "CONTROL {what}: {payload}");
                }
            }
        }
    }
    assert_eq!(
        tables_with_word(&pool).await,
        vec!["edges".to_string(), "provenance_log".to_string()],
        "CONTROL: the search finds a kept reason"
    );
}

/// A team made by `founder`, whose admin row carries no share (the creator holds
/// the key), a writer whose row carries one, and a writer whose row does not.
async fn keyed_team(pool: &PgPool, founder: Uuid) -> (Uuid, Uuid, Uuid) {
    let team = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO groups (id, display_name, did_key, public_key, kind, created_by_agent_id) \
         VALUES ($1, 'keyed team', 'did:epigraph:test-team:' || $1::text, $2, 'team', $3)",
    )
    .bind(team)
    .bind(team.as_bytes().repeat(2))
    .bind(founder)
    .execute(pool)
    .await
    .expect("seed the team");
    let (holder, _) = seed_agent_with_group(pool, "keyed-team-holder").await;
    let (keyless, _) = seed_agent_with_group(pool, "keyed-team-keyless").await;
    for (agent, share, role) in [
        (founder, vec![], "admin"),
        (holder, vec![7_u8; 60], "writer"),
        (keyless, vec![], "writer"),
    ] {
        sqlx::query(
            "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
             VALUES ($1, $2, $3, 0, $4)",
        )
        .bind(team)
        .bind(agent)
        .bind(share)
        .bind(role)
        .execute(pool)
        .await
        .expect("seed a member");
    }
    (team, holder, keyless)
}

/// A sealed claim is challenged over HTTP by a holder of its group's key only,
/// and so is a conflict decided against it, which files a challenge on the
/// losing claim. A writer without a key does both on open claims.
#[sqlx::test(migrations = "../../migrations")]
async fn a_sealed_claim_is_challenged_by_a_key_holder_only(pool: PgPool) {
    let app = app(&pool).await;
    let (founder, _) = seed_agent_with_group(&pool, "keyed-team-founder").await;
    let (team, holder, keyless) = keyed_team(&pool, founder).await;
    let sealed = seed_group_claim(&pool, founder, team, "to be sealed").await;
    let open = seed_group_claim(&pool, founder, team, "stays open").await;
    let winner = seed_group_claim(&pool, founder, team, "the winner").await;
    seal(&pool, sealed, team).await;
    let before = row(&pool, sealed).await;
    let challenges = || {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM challenges WHERE claim_id = $1")
            .bind(sealed)
            .fetch_one(&pool)
    };
    let act = |route: &str, loser: Uuid| match route {
        "challenge" => (
            format!("/api/v1/claims/{loser}/challenge"),
            json!({ "challenge_type": "factual_error", "explanation": WORD }),
        ),
        _ => (
            format!("/api/v1/conflicts/{winner}/{loser}/resolve"),
            json!({ "winner_id": winner, "resolution": "measured directly" }),
        ),
    };
    let scopes = ["claims:read", "claims:write", "claims:admin"];
    for route in ["challenge", "resolve"] {
        let auth = token(keyless, keyless, &scopes);
        let (uri, body) = act(route, sealed);
        let out = send(&app, &auth, "POST", &uri, &body).await;
        assert_refused(&pool, sealed, &before, out, route).await;
        assert_eq!(challenges().await.expect("count"), 0, "{route}");
        let (uri, body) = act(route, open);
        let (status, answer) = send(&app, &auth, "POST", &uri, &body).await;
        assert!((200..300).contains(&status), "CONTROL {route}: {answer}");
    }
    for (n, (route, who)) in [
        ("challenge", holder),
        ("challenge", founder),
        ("resolve", holder),
    ]
    .into_iter()
    .enumerate()
    {
        let (uri, body) = act(route, sealed);
        let (status, answer) = send(&app, &token(who, who, &scopes), "POST", &uri, &body).await;
        assert!((200..300).contains(&status), "{route}: {status} {answer}");
        assert_eq!(challenges().await.expect("count"), n as i64 + 1, "{route}");
    }
}

/// Every route that writes a caller's properties on a link between two claims:
/// one to a sealed claim stands, from either end, with its number and without
/// its words, in the row, its event and its ledger entry alike, and the answer
/// says so. Between open claims the same call keeps them.
#[sqlx::test(migrations = "../../migrations")]
async fn a_link_to_a_sealed_claim_carries_no_word(pool: PgPool) {
    let app = app(&pool).await;
    let (agent, group) = seed_agent_with_group(&pool, "sealed-link").await;
    let scopes = ["claims:read", "edges:write"];
    oauth_client(&pool, agent, &scopes).await;
    let auth = token(agent, agent, &scopes);
    let properties = json!({ "strength": 0.4, "note": WORD, WORD: 1 });
    // Open claims last: from then on the word is on record.
    for sealed in [Some(0), Some(1), None] {
        for route in ["create", "stage", "hierarchical", "relate", "patch"] {
            let what = format!("{route}, sealed {sealed:?}");
            let a = seed_group_claim(&pool, agent, group, &format!("{what} a")).await;
            let b = seed_group_claim(&pool, agent, group, &format!("{what} b")).await;
            if let Some(which) = sealed {
                seal(&pool, [a, b][which], group).await;
            }
            let create = |properties: &Value| {
                json!({
                    "source_id": a, "source_type": "claim", "target_id": b, "target_type": "claim",
                    "relationship": "supports", "properties": properties,
                })
            };
            let (method, uri, body) = match route {
                "create" => ("POST", "/api/v1/edges".to_string(), create(&properties)),
                "stage" => (
                    "POST",
                    "/api/v1/candidates/edges".to_string(),
                    json!({
                        "source_id": a, "target_id": b, "relationship": "supports",
                        "properties": properties,
                    }),
                ),
                "hierarchical" => (
                    "POST",
                    "/api/v1/edges/hierarchical".to_string(),
                    json!({
                        "source_claim_id": a, "target_claim_id": b,
                        "relationship": "section_follows", "properties": properties,
                    }),
                ),
                "relate" => (
                    "POST",
                    format!("/api/v1/claims/{a}/relate"),
                    json!({ "target_claim_id": b, "properties": properties }),
                ),
                _ => {
                    let made = create(&json!({}));
                    let (status, made) = send(&app, &auth, "POST", "/api/v1/edges", &made).await;
                    assert_eq!(status, 201, "the link to patch: {made}");
                    let id = made["id"].as_str().expect("the link's id");
                    (
                        "PATCH",
                        format!("/api/v1/edges/{id}"),
                        json!({ "properties": properties }),
                    )
                }
            };
            let (status, answer) = send(&app, &auth, method, &uri, &body).await;
            assert!((200..300).contains(&status), "{what}: {status} {answer}");
            let stored: Vec<Value> = sqlx::query_scalar(
                "SELECT properties FROM edges WHERE source_id = ANY($1) AND target_id = ANY($1)",
            )
            .bind(vec![a, b])
            .fetch_all(&pool)
            .await
            .expect("the links");
            assert_eq!(stored.len(), 1 + usize::from(route == "relate"), "{what}");
            for stored in &stored {
                if sealed.is_some() {
                    assert_eq!(
                        *stored,
                        json!({ "strength": 0.4, "properties_withheld": "claim_sealed" }),
                        "{what}"
                    );
                } else {
                    assert_eq!(*stored, properties, "CONTROL {what}");
                }
            }
            if ["hierarchical", "relate"].contains(&route) {
                let said = answer.get("properties_withheld").and_then(Value::as_str);
                let notice = epigraph_db::PROPERTIES_WITHHELD_NOTICE;
                assert_eq!(said, sealed.map(|_| notice), "{what}: {answer}");
            } else {
                assert_eq!(answer["properties"], stored[0], "{what}: {answer}");
            }
            if sealed.is_some() {
                assert_eq!(
                    tables_with_word(&pool).await,
                    Vec::<String>::new(),
                    "{what}"
                );
            }
        }
    }
}

/// `PATCH /api/v1/edges/:id` still blanks what a link said before the seal: a
/// `null` for a key the link has is stored, one for a key it does not have is
/// dropped.
#[sqlx::test(migrations = "../../migrations")]
async fn a_patch_blanks_old_words_of_a_link_to_a_sealed_claim(pool: PgPool) {
    let app = app(&pool).await;
    let (agent, group) = seed_agent_with_group(&pool, "sealed-link").await;
    let scopes = ["claims:read", "edges:write"];
    oauth_client(&pool, agent, &scopes).await;
    let auth = token(agent, agent, &scopes);
    let a = seed_group_claim(&pool, agent, group, "to be sealed").await;
    let b = seed_group_claim(&pool, agent, group, "stays open").await;
    let made = json!({
        "source_id": a, "source_type": "claim", "target_id": b, "target_type": "claim",
        "relationship": "supports", "properties": { "strength": 0.4, "note": WORD },
    });
    let (status, made) = send(&app, &auth, "POST", "/api/v1/edges", &made).await;
    assert_eq!(status, 201, "the link to patch: {made}");
    seal(&pool, a, group).await;
    let uri = format!("/api/v1/edges/{}", made["id"].as_str().expect("id"));
    for (patch, stored) in [
        (
            json!({ "note": null }),
            json!({ "strength": 0.4, "note": null }),
        ),
        (
            json!({ "new": null }),
            json!({ "strength": 0.4, "note": null, "properties_withheld": "claim_sealed" }),
        ),
    ] {
        let body = json!({ "properties": patch });
        let (status, answer) = send(&app, &auth, "PATCH", &uri, &body).await;
        assert_eq!(status, 200, "{patch}: {answer}");
        assert_eq!(answer["properties"], stored, "{patch}");
        let row: Value = sqlx::query_scalar("SELECT properties FROM edges WHERE source_id = $1")
            .bind(a)
            .fetch_one(&pool)
            .await
            .expect("the link");
        assert_eq!(row, stored, "{patch}");
    }
}
