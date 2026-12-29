//! `POST /api/v1/mass-functions/:id/retract` (operator ruling R-79, migration
//! 184) on the APPLICATION ROLE.
//!
//! The BBAs are written through the real `POST /api/v1/frames/:id/evidence`
//! route and retracted through the new one, both on transactions stamped from
//! the caller's viewer as `epigraph_app` (`connect_downgraded_for_tests`), so
//! the database's refusals happen here exactly as in production. The raw
//! `db_pool` is the harness superuser, used only to seed fixtures and to read
//! state back.
#![cfg(feature = "db")]

#[allow(dead_code)]
mod common;

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_api::state::{ApiConfig, AppState};
use epigraph_db::{ScopedPool, SessionGucMode};
use serde_json::Value;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use std::net::SocketAddr;
use tokio::sync::oneshot;
use uuid::Uuid;

const EPS: f64 = 1e-9;

async fn spawn_app(pool: &PgPool) -> (SocketAddr, oneshot::Sender<()>) {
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
    let mut state = AppState::with_db(pool.clone(), ApiConfig::default()).with_dev_jwt_fallback();
    state.scoped = Some(scoped);
    state
        .load_entity_type_cache()
        .await
        .expect("load the entity-type cache");
    let app = epigraph_api::routes::create_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        axum::serve(listener, app.into_make_service())
            .with_graceful_shutdown(async {
                let _ = rx.await;
            })
            .await
            .unwrap();
    });
    (addr, tx)
}

struct World {
    pool: PgPool,
    addr: SocketAddr,
    _shutdown: oneshot::Sender<()>,
    owner: Uuid,
    stranger: Uuid,
    other: Uuid,
    other_group: Uuid,
    /// Holds two of the owner's BBAs on `frame`.
    claim: Uuid,
    /// The control: holds only the second of those BBAs.
    control: Uuid,
    frame: Uuid,
    p_support: Uuid,
    p_refute: Uuid,
}

async fn owned_claim(pool: &PgPool, agent: Uuid, group: Uuid, tag: &str) -> Uuid {
    let id = Uuid::new_v4();
    let hash: Vec<u8> = id.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, visibility, \
                             owner_group_id) \
         VALUES ($1, $2, $3, 0.5, $4, 'public', $5)",
    )
    .bind(id)
    .bind(format!("r79 route claim {tag} {id}"))
    .bind(hash)
    .bind(agent)
    .bind(group)
    .execute(pool)
    .await
    .expect("seed claim");
    id
}

async fn perspective(pool: &PgPool, owner: Uuid) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO perspectives (name, owner_agent_id) VALUES ($1, $2) RETURNING id",
    )
    .bind(format!("r79-route-{}", Uuid::new_v4()))
    .bind(owner)
    .fetch_one(pool)
    .await
    .expect("seed perspective")
}

/// POST evidence as `agent` under `perspective`; insist on 201.
async fn submit(w: &World, agent: Uuid, claim: Uuid, perspective: Uuid, masses: Value) {
    let token = common::mint_token_with_agent(&["evidence:write"], agent);
    let resp = reqwest::Client::new()
        .post(format!(
            "http://{}/api/v1/frames/{}/evidence",
            w.addr, w.frame
        ))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "claim_id": claim, "agent_id": agent, "perspective_id": perspective,
            "reliability": 1.0, "masses": masses,
        }))
        .send()
        .await
        .expect("request");
    let status = resp.status();
    let text = resp.text().await.expect("body");
    assert_eq!(status, 201, "POST evidence as {agent} must be 201: {text}");
}

async fn world(pool_opts: PgPoolOptions, conn_opts: PgConnectOptions) -> World {
    let pool = pool_opts
        .connect_with(conn_opts)
        .await
        .expect("seeding pool");
    let (owner, owner_group) = fixture::seed_agent_with_group(&pool, "r79-route-owner").await;
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "r79-route-stranger").await;
    let (other, other_group) = fixture::seed_agent_with_group(&pool, "r79-route-other").await;
    let claim = owned_claim(&pool, owner, owner_group, "two").await;
    let control = owned_claim(&pool, owner, owner_group, "control").await;
    let frame: Uuid = sqlx::query_scalar(
        "INSERT INTO frames (name, hypotheses) VALUES ($1, ARRAY['h0','h1']::text[]) \
         RETURNING id",
    )
    .bind(format!("r79-route-{}", Uuid::new_v4()))
    .fetch_one(&pool)
    .await
    .expect("seed frame");
    let p_support = perspective(&pool, owner).await;
    let p_refute = perspective(&pool, owner).await;
    let (addr, shutdown) = spawn_app(&pool).await;
    let w = World {
        pool,
        addr,
        _shutdown: shutdown,
        owner,
        stranger,
        other,
        other_group,
        claim,
        control,
        frame,
        p_support,
        p_refute,
    };
    let support = serde_json::json!({"0": 0.9, "0,1": 0.1});
    let refute = serde_json::json!({"1": 0.6, "0,1": 0.4});
    submit(&w, owner, claim, p_support, support).await;
    submit(&w, owner, claim, p_refute, refute.clone()).await;
    submit(&w, owner, control, p_refute, refute).await;
    w
}

async fn bba(w: &World, claim: Uuid, perspective: Uuid) -> Uuid {
    sqlx::query_scalar("SELECT id FROM mass_functions WHERE claim_id = $1 AND perspective_id = $2")
        .bind(claim)
        .bind(perspective)
        .fetch_one(&w.pool)
        .await
        .expect("read the BBA id")
}

async fn cache(w: &World, claim: Uuid) -> (f64, f64, f64) {
    let (b, p, t): (Option<f64>, Option<f64>, Option<f64>) =
        sqlx::query_as("SELECT belief, plausibility, pignistic_prob FROM claims WHERE id = $1")
            .bind(claim)
            .fetch_one(&w.pool)
            .await
            .expect("read the cache");
    (
        b.expect("belief cached"),
        p.expect("plausibility cached"),
        t.expect("pignistic cached"),
    )
}

fn close(a: (f64, f64, f64), b: (f64, f64, f64)) -> bool {
    (a.0 - b.0).abs() < EPS && (a.1 - b.1).abs() < EPS && (a.2 - b.2).abs() < EPS
}

async fn retract(w: &World, token: &str, id: Uuid, reason: &str) -> (u16, Value) {
    let resp = reqwest::Client::new()
        .post(format!(
            "http://{}/api/v1/mass-functions/{id}/retract",
            w.addr
        ))
        .bearer_auth(token)
        .json(&serde_json::json!({ "reason": reason }))
        .send()
        .await
        .expect("request");
    let status = resp.status().as_u16();
    let text = resp.text().await.expect("body");
    (
        status,
        serde_json::from_str(&text).unwrap_or(Value::String(text)),
    )
}

async fn stored_scoped(w: &World, claim: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM ds_combined_beliefs WHERE claim_id = $1 AND frame_id = $2",
    )
    .bind(claim)
    .bind(w.frame)
    .fetch_one(&w.pool)
    .await
    .expect("count stored scoped beliefs")
}

async fn audit_count(w: &World, id: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM security_events \
          WHERE event_type = 'mass_functions.retract' AND details->>'mass_function_id' = $1::text",
    )
    .bind(id)
    .fetch_one(&w.pool)
    .await
    .expect("count audit rows")
}

async fn retracted(w: &World, id: Uuid) -> bool {
    sqlx::query_scalar("SELECT retracted_at IS NOT NULL FROM mass_functions WHERE id = $1")
        .bind(id)
        .fetch_one(&w.pool)
        .await
        .expect("read the row")
}

/// Stored scoped beliefs of (claim, `w.frame`) in one scope (`scope_id`
/// `None` = the global scope).
async fn stored_in_scope(w: &World, claim: Uuid, scope: &str, scope_id: Option<Uuid>) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM ds_combined_beliefs \
          WHERE claim_id = $1 AND frame_id = $2 AND scope_type = $3 \
            AND scope_id IS NOT DISTINCT FROM $4",
    )
    .bind(claim)
    .bind(w.frame)
    .bind(scope)
    .bind(scope_id)
    .fetch_one(&w.pool)
    .await
    .expect("count stored scoped beliefs in a scope")
}

/// `GET /api/v1/claims/:id/belief/scoped` as `token`: the served entry
/// (`null` when nothing is stored for the scope).
async fn scoped_read(
    w: &World,
    token: &str,
    claim: Uuid,
    scope: &str,
    scope_id: Option<Uuid>,
) -> Value {
    let mut url = format!(
        "http://{}/api/v1/claims/{claim}/belief/scoped?scope={scope}",
        w.addr
    );
    if let Some(id) = scope_id {
        url.push_str(&format!("&scope_id={id}"));
    }
    let resp = reqwest::Client::new()
        .get(url)
        .bearer_auth(token)
        .send()
        .await
        .expect("request");
    let status = resp.status();
    let text = resp.text().await.expect("body");
    assert_eq!(status, 200, "GET scoped belief ({scope}): {text}");
    serde_json::from_str(&text).expect("JSON body")
}

/// `(belief, plausibility, pignistic_prob)` of a served scoped entry.
fn interval_of(entry: &Value) -> (f64, f64, f64) {
    (
        entry["belief"].as_f64().expect("belief"),
        entry["plausibility"].as_f64().expect("plausibility"),
        entry["pignistic_prob"].as_f64().expect("pignistic_prob"),
    )
}

/// R-79's acceptance: once the owner retracts one of the claim's two BBAs,
/// the claim's cached belief is exactly the belief of a control claim that
/// only ever held the other BBA, and no longer the two-BBA fold. The stored
/// scoped beliefs that folded the retracted BBA (the global scope and its own
/// perspective's) stop being served; the other perspective's, which never
/// folded it, is still served and equals the control's. A repeat retraction
/// answers `already_retracted`, writes no second audit row and changes
/// nothing served.
#[sqlx::test(migrations = "../../migrations")]
async fn a_retracted_bba_no_longer_moves_the_claims_belief(
    pool_opts: PgPoolOptions,
    conn_opts: PgConnectOptions,
) {
    let w = world(pool_opts, conn_opts).await;
    let both = cache(&w, w.claim).await;
    let control = cache(&w, w.control).await;
    assert!(
        !close(both, control),
        "calibration: the two-BBA fold {both:?} must differ from the control {control:?}"
    );

    let target = bba(&w, w.claim, w.p_support).await;
    let global_before = stored_in_scope(&w, w.claim, "global", None).await;
    let support_before = stored_in_scope(&w, w.claim, "perspective", Some(w.p_support)).await;
    let refute_before = stored_in_scope(&w, w.claim, "perspective", Some(w.p_refute)).await;
    assert!(
        global_before > 0 && support_before > 0 && refute_before > 0,
        "calibration: the evidence route stored global and both perspective scopes \
         ({global_before}, {support_before}, {refute_before})"
    );
    let control_stored = stored_scoped(&w, w.control).await;
    let token = common::mint_token_with_agent(&["evidence:write"], w.owner);

    // What the scoped reads serve before: the global fold includes both BBAs
    // (it is not the control's), and the p_refute perspective's fold is the
    // control's own p_refute fold (both hold only the refuting BBA there).
    let global_read = scoped_read(&w, &token, w.claim, "global", None).await;
    let control_global = scoped_read(&w, &token, w.control, "global", None).await;
    assert!(
        !close(interval_of(&global_read), interval_of(&control_global)),
        "calibration: the stored global fold {global_read} folds both BBAs, unlike the \
         control's {control_global}"
    );
    assert!(
        !scoped_read(&w, &token, w.claim, "perspective", Some(w.p_support))
            .await
            .is_null(),
        "calibration: the retracted BBA's perspective fold is served"
    );
    let control_refute = scoped_read(&w, &token, w.control, "perspective", Some(w.p_refute)).await;
    let refute_read = scoped_read(&w, &token, w.claim, "perspective", Some(w.p_refute)).await;
    assert!(
        close(interval_of(&refute_read), interval_of(&control_refute)),
        "calibration: the p_refute fold {refute_read} is the control's {control_refute}"
    );

    let (status, body) = retract(&w, &token, target, "duplicate re-observation").await;
    assert_eq!(status, 200, "the owner retracts its BBA: {body}");
    assert_eq!(body["status"], "retracted", "{body}");
    assert_eq!(body["arm"], "owner", "{body}");
    assert_eq!(body["claim_id"], w.claim.to_string(), "{body}");
    assert_eq!(body["retracted_by"], w.owner.to_string(), "{body}");
    assert_eq!(body["belief_recomputed"], true, "{body}");
    assert_eq!(
        body["scoped_beliefs_cleared"],
        global_before + support_before,
        "{body}"
    );
    assert_eq!(stored_in_scope(&w, w.claim, "global", None).await, 0);
    assert_eq!(
        stored_in_scope(&w, w.claim, "perspective", Some(w.p_support)).await,
        0
    );
    assert_eq!(
        stored_in_scope(&w, w.claim, "perspective", Some(w.p_refute)).await,
        refute_before,
        "a perspective that never folded the retracted BBA keeps its stored fold"
    );
    assert_eq!(
        stored_scoped(&w, w.control).await,
        control_stored,
        "another claim's are untouched"
    );

    // What the scoped reads serve after: nothing stale.
    assert!(
        scoped_read(&w, &token, w.claim, "global", None)
            .await
            .is_null(),
        "the two-BBA global fold is no longer served"
    );
    assert!(
        scoped_read(&w, &token, w.claim, "perspective", Some(w.p_support))
            .await
            .is_null(),
        "the retracted BBA's perspective fold is no longer served"
    );
    let refute_after = scoped_read(&w, &token, w.claim, "perspective", Some(w.p_refute)).await;
    assert!(
        close(interval_of(&refute_after), interval_of(&control_refute)),
        "the remaining perspective serves the control's fold: {refute_after}"
    );

    let after = cache(&w, w.claim).await;
    assert!(
        close(after, control),
        "after the retraction the claim's belief {after:?} must be the remaining BBA's alone \
         {control:?} (it was {both:?})"
    );
    assert!(
        retracted(&w, target).await,
        "the row is kept, marked retracted"
    );
    assert_eq!(audit_count(&w, target).await, 1);
    assert_eq!(
        body["belief_vacated"], false,
        "a BBA remains, so the cache is refolded, not vacated: {body}"
    );

    let (status, body) = retract(&w, &token, target, "again").await;
    assert_eq!(status, 200, "a repeat is not an error: {body}");
    assert_eq!(body["status"], "already_retracted", "{body}");
    assert_eq!(body["retract_reason"], "duplicate re-observation", "{body}");
    assert_eq!(body["belief_recomputed"], false, "{body}");
    assert_eq!(body["belief_vacated"], false, "{body}");
    assert_eq!(body["scoped_beliefs_cleared"], 0, "{body}");
    assert_eq!(audit_count(&w, target).await, 1, "no second audit row");
    assert!(close(cache(&w, w.claim).await, control));
    assert_eq!(
        stored_in_scope(&w, w.claim, "perspective", Some(w.p_refute)).await,
        refute_before,
        "a repeat deletes nothing"
    );
}

/// `(belief, plausibility, pignistic_prob, classification)` of a claim's cache,
/// each as stored (NULL stays None).
async fn cache_with_label(
    w: &World,
    claim: Uuid,
) -> (Option<f64>, Option<f64>, Option<f64>, Option<String>) {
    sqlx::query_as(
        "SELECT belief, plausibility, pignistic_prob, classification FROM claims WHERE id = $1",
    )
    .bind(claim)
    .fetch_one(&w.pool)
    .await
    .expect("read the cache")
}

/// Ruling R-80 applied to a retraction: when the owner retracts a claim's
/// ONLY BBA, no BBA remains to refold, and the claim's cache must not keep
/// serving the retracted BBA's fold. It becomes the explicit vacuous value
/// (Bel 0, Pl 1, BetP 0.5, `not_enough_info`), never NULL, and the response
/// says so (`belief_vacated`).
#[sqlx::test(migrations = "../../migrations")]
async fn retracting_a_claims_only_bba_leaves_an_explicit_vacuous_cache(
    pool_opts: PgPoolOptions,
    conn_opts: PgConnectOptions,
) {
    let w = world(pool_opts, conn_opts).await;
    // The control holds exactly one BBA (the refuting one).
    let only = bba(&w, w.control, w.p_refute).await;
    let (b, p, t, label) = cache_with_label(&w, w.control).await;
    let before = (
        b.expect("calibration: a cached belief"),
        p.expect("calibration: a cached plausibility"),
        t.expect("calibration: a cached pignistic"),
    );
    assert!(
        !close(before, (0.0, 1.0, 0.5)),
        "calibration: the cache {before:?} ({label:?}) is the BBA's fold, not vacuous"
    );

    let token = common::mint_token_with_agent(&["evidence:write"], w.owner);
    let (status, body) = retract(&w, &token, only, "withdrawn").await;
    assert_eq!(
        status, 200,
        "the owner retracts the claim's only BBA: {body}"
    );
    assert_eq!(body["status"], "retracted", "{body}");
    assert_eq!(
        body["belief_recomputed"], false,
        "no BBA remains to fold: {body}"
    );
    let (b, p, t, label) = cache_with_label(&w, w.control).await;
    let after = (
        b.expect("the cache is not NULLed"),
        p.expect("the cache is not NULLed"),
        t.expect("the cache is not NULLed"),
    );
    assert!(
        close(after, (0.0, 1.0, 0.5)),
        "the cache is the explicit vacuous value, not the retracted BBA's fold {before:?}: \
         {after:?}"
    );
    assert_eq!(label.as_deref(), Some("not_enough_info"));
    assert_eq!(body["belief_vacated"], true, "{body}");
}

/// Who is refused, and with which status: a stranger that can read the
/// owner's public BBA gets 403; a BBA on a group-private claim it cannot read
/// gets 404, as a random id does; a token without `evidence:write` gets 403;
/// a blank reason gets 400. Nothing is written in any case.
#[sqlx::test(migrations = "../../migrations")]
async fn non_owners_are_refused_with_404_or_403_and_nothing_is_written(
    pool_opts: PgPoolOptions,
    conn_opts: PgConnectOptions,
) {
    let w = world(pool_opts, conn_opts).await;
    let target = bba(&w, w.claim, w.p_support).await;
    let private_claim =
        fixture::seed_group_claim(&w.pool, w.other, w.other_group, "r79 route private").await;
    let hidden: Uuid = sqlx::query_scalar(
        "INSERT INTO mass_functions (claim_id, frame_id, source_agent_id, masses) \
         VALUES ($1, $2, $3, '{\"0\": 0.5, \"0,1\": 0.5}'::jsonb) RETURNING id",
    )
    .bind(private_claim)
    .bind(w.frame)
    .bind(w.other)
    .fetch_one(&w.pool)
    .await
    .expect("seed a group-private BBA");

    let stranger = common::mint_token_with_agent(&["evidence:write"], w.stranger);
    let (status, body) = retract(&w, &stranger, target, "not mine").await;
    assert_eq!(status, 403, "a reader that does not own the BBA: {body}");
    let (status, body) = retract(&w, &stranger, hidden, "hidden").await;
    assert_eq!(status, 404, "an unreadable BBA: {body}");
    let (status, body) = retract(&w, &stranger, Uuid::new_v4(), "random").await;
    assert_eq!(status, 404, "a random id: {body}");

    let no_evidence = common::mint_token_with_agent(&["claims:read", "claims:write"], w.owner);
    let (status, body) = retract(&w, &no_evidence, target, "no evidence scope").await;
    assert_eq!(status, 403, "evidence:write is required: {body}");
    let owner = common::mint_token_with_agent(&["evidence:write"], w.owner);
    let (status, body) = retract(&w, &owner, target, "   ").await;
    assert_eq!(status, 400, "a blank reason: {body}");

    for id in [target, hidden] {
        assert!(!retracted(&w, id).await, "nothing written on {id}");
        assert_eq!(audit_count(&w, id).await, 0);
    }
}

/// A `claims:admin` token whose client record holds the grant retracts
/// another owner's BBA, recorded as the admin arm with the admin as
/// retractor.
#[sqlx::test(migrations = "../../migrations")]
async fn a_live_claims_admin_retracts_another_owners_bba(
    pool_opts: PgPoolOptions,
    conn_opts: PgConnectOptions,
) {
    let w = world(pool_opts, conn_opts).await;
    let target = bba(&w, w.claim, w.p_refute).await;
    let (token, client) =
        common::test_bearer_token_with_seeded_client(&w.pool, &["evidence:write", "claims:admin"])
            .await;
    let (status, body) = retract(&w, &token, target, "promotion duplicate").await;
    assert_eq!(status, 200, "a live claims:admin grant retracts: {body}");
    assert_eq!(body["arm"], "admin", "{body}");
    assert_ne!(
        body["retracted_by"],
        w.owner.to_string(),
        "the admin, not the owner: {body}"
    );
    let admin_client: String = sqlx::query_scalar(
        "SELECT details->>'admin_client_id' FROM security_events \
          WHERE event_type = 'mass_functions.retract' AND details->>'mass_function_id' = $1::text",
    )
    .bind(target)
    .fetch_one(&w.pool)
    .await
    .expect("the admin retraction's audit row");
    assert_eq!(admin_client, client.to_string());
}

/// `(masses, created_at)` of one row, read on the harness pool.
async fn assessment(w: &World, id: Uuid) -> (Value, chrono::DateTime<chrono::Utc>) {
    sqlx::query_as("SELECT masses, created_at FROM mass_functions WHERE id = $1")
        .bind(id)
        .fetch_one(&w.pool)
        .await
        .expect("read the row")
}

/// Operator ruling R-103 on the HTTP writer: resubmitting through `POST
/// /api/v1/frames/:id/evidence` to the key of a BBA its owner retracted
/// (same claim, frame, agent and perspective) is refused with 409, naming
/// RT07 and the retracted row, and changes nothing: the row stays retracted
/// with its retracted masses and `created_at`, the claim's cached belief and
/// stored scoped beliefs are what the retraction left, and no un-retraction
/// is recorded.
#[sqlx::test(migrations = "../../migrations")]
async fn a_resubmission_to_a_retracted_bba_key_is_refused_409_and_changes_nothing(
    pool_opts: PgPoolOptions,
    conn_opts: PgConnectOptions,
) {
    let w = world(pool_opts, conn_opts).await;
    let target = bba(&w, w.claim, w.p_support).await;
    let owner = common::mint_token_with_agent(&["evidence:write"], w.owner);
    let (status, body) = retract(&w, &owner, target, "duplicate re-observation").await;
    assert_eq!(status, 200, "{body}");
    let cache_after_retract = cache(&w, w.claim).await;
    let scoped_after_retract = stored_scoped(&w, w.claim).await;
    let row_after_retract = assessment(&w, target).await;

    let resp = reqwest::Client::new()
        .post(format!(
            "http://{}/api/v1/frames/{}/evidence",
            w.addr, w.frame
        ))
        .bearer_auth(&owner)
        .json(&serde_json::json!({
            "claim_id": w.claim, "agent_id": w.owner, "perspective_id": w.p_support,
            "reliability": 1.0, "masses": {"0": 0.4, "0,1": 0.6},
        }))
        .send()
        .await
        .expect("request");
    let status = resp.status().as_u16();
    let text = resp.text().await.expect("body");
    assert_eq!(
        status, 409,
        "a write to a retracted key is a conflict: {text}"
    );
    assert!(text.contains("RT07"), "the refusal names its code: {text}");
    assert!(
        text.contains(&target.to_string()),
        "and the retracted row: {text}"
    );

    assert!(retracted(&w, target).await, "the retraction stands");
    assert_eq!(
        assessment(&w, target).await,
        row_after_retract,
        "masses and created_at untouched"
    );
    assert!(
        close(cache(&w, w.claim).await, cache_after_retract),
        "the cached belief is what the retraction left"
    );
    assert_eq!(stored_scoped(&w, w.claim).await, scoped_after_retract);
    let unretracted: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM security_events \
          WHERE event_type = 'mass_functions.unretract' \
            AND details->>'mass_function_id' = $1::text",
    )
    .bind(target)
    .fetch_one(&w.pool)
    .await
    .expect("count unretract rows");
    assert_eq!(unretracted, 0, "nothing was un-retracted");
}

async fn unretract(w: &World, token: &str, id: Uuid, reason: &str) -> (u16, Value) {
    let resp = reqwest::Client::new()
        .post(format!(
            "http://{}/api/v1/mass-functions/{id}/unretract",
            w.addr
        ))
        .bearer_auth(token)
        .json(&serde_json::json!({ "reason": reason }))
        .send()
        .await
        .expect("request");
    let status = resp.status().as_u16();
    let text = resp.text().await.expect("body");
    (
        status,
        serde_json::from_str(&text).unwrap_or(Value::String(text)),
    )
}

async fn unretract_audits(w: &World, id: Uuid) -> Vec<Value> {
    sqlx::query_scalar(
        "SELECT details FROM security_events \
          WHERE event_type = 'mass_functions.unretract' AND details->>'mass_function_id' = $1::text",
    )
    .bind(id)
    .fetch_all(&w.pool)
    .await
    .expect("read unretract audit rows")
}

/// Ruling R-103's way back over HTTP: `POST
/// /api/v1/mass-functions/:id/unretract`. The refusals first, writing nothing:
/// a `claims:read` token 403, a stranger 403, a random id 404, a blank reason
/// 400. Then the owner un-retracts: 200 `unretracted`, the claim's cached
/// belief is the two-BBA fold it was before the retraction (not the one-BBA
/// control it was after), one audit row with the reason, and a resubmission
/// to the key is admitted again (201). A repeat answers `not_retracted`.
#[sqlx::test(migrations = "../../migrations")]
async fn the_owner_unretracts_over_http_and_the_bba_folds_again(
    pool_opts: PgPoolOptions,
    conn_opts: PgConnectOptions,
) {
    let w = world(pool_opts, conn_opts).await;
    let target = bba(&w, w.claim, w.p_support).await;
    let both = cache(&w, w.claim).await;
    let owner = common::mint_token_with_agent(&["evidence:write"], w.owner);
    let (status, body) = retract(&w, &owner, target, "duplicate re-observation").await;
    assert_eq!(status, 200, "{body}");
    let control = cache(&w, w.control).await;
    assert!(
        close(cache(&w, w.claim).await, control),
        "CALIBRATION: retracted, the claim folds only the other BBA"
    );

    let no_evidence = common::mint_token_with_agent(&["claims:read", "claims:write"], w.owner);
    let (status, body) = unretract(&w, &no_evidence, target, "no evidence scope").await;
    assert_eq!(status, 403, "evidence:write is required: {body}");
    let stranger = common::mint_token_with_agent(&["evidence:write"], w.stranger);
    let (status, body) = unretract(&w, &stranger, target, "not mine").await;
    assert_eq!(status, 403, "not the stranger's to un-retract: {body}");
    let (status, body) = unretract(&w, &owner, Uuid::new_v4(), "random").await;
    assert_eq!(status, 404, "{body}");
    let (status, body) = unretract(&w, &owner, target, "   ").await;
    assert_eq!(status, 400, "a blank reason: {body}");
    assert!(retracted(&w, target).await, "no refusal wrote");
    assert!(unretract_audits(&w, target).await.is_empty());

    let (status, body) = unretract(&w, &owner, target, "retracted in error").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["status"], "unretracted", "{body}");
    assert_eq!(body["arm"], "owner", "{body}");
    assert_eq!(body["belief_recomputed"], true, "{body}");
    assert_eq!(body["previous_retract_reason"], "duplicate re-observation");
    assert!(!retracted(&w, target).await);
    let after = cache(&w, w.claim).await;
    assert!(
        close(after, both),
        "the BBA folds again: {after:?} must be the two-BBA fold {both:?}"
    );
    let audits = unretract_audits(&w, target).await;
    assert_eq!(audits.len(), 1, "{audits:?}");
    assert_eq!(audits[0]["reason"], "retracted in error");

    let (status, body) = unretract(&w, &owner, target, "again").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["status"], "not_retracted", "{body}");
    assert_eq!(
        unretract_audits(&w, target).await.len(),
        1,
        "a repeat writes nothing"
    );

    submit(
        &w,
        w.owner,
        w.claim,
        w.p_support,
        serde_json::json!({"0": 0.4, "0,1": 0.6}),
    )
    .await;
}

/// A compound in the owner's group whose only child, and the edge to it, are
/// private to `w.other_group` (which the owner is not in): structurally a
/// compound, but the owner's row security hides the whole decomposition.
async fn compound_with_private_decomposition(w: &World) -> Uuid {
    let owner_group: Uuid = sqlx::query_scalar("SELECT owner_group_id FROM claims WHERE id = $1")
        .bind(w.claim)
        .fetch_one(&w.pool)
        .await
        .expect("the owner's group");
    let compound = owned_claim(&w.pool, w.owner, owner_group, "compound").await;
    let child = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, visibility, \
                             owner_group_id) \
         VALUES ($1, $2, sha256($2::bytea), 0.5, $3, 'group', $4)",
    )
    .bind(child)
    .bind(format!("0dc20fad private child {child}"))
    .bind(w.other)
    .bind(w.other_group)
    .execute(&w.pool)
    .await
    .expect("seed the private child");
    let edge: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (id, source_id, source_type, target_id, target_type, relationship, \
                            valid_from) \
         VALUES (gen_random_uuid(), $1, 'claim', $2, 'claim', 'decomposes_to', \
                 now() - interval '1 day') RETURNING id",
    )
    .bind(compound)
    .bind(child)
    .fetch_one(&w.pool)
    .await
    .expect("seed decomposes_to");
    sqlx::query(
        "UPDATE edges SET visibility = 'group', owner_group_id = $2, co_owner_group_id = NULL \
         WHERE id = $1",
    )
    .bind(edge)
    // The compound's OWN group owns the decomposition edge, so it is the
    // owner's own decomposition and counts toward the compound role (migration
    // 497); the child stays private to the other group, hidden from the owner.
    // An edge owned by `w.other_group` would be an outsider's and be ignored.
    .bind(owner_group)
    .execute(&w.pool)
    .await
    .expect("make the edge the owner's own, into a child hidden in another group");
    compound
}

/// A cache no fold here produces.
const SENTINEL: (f64, f64, f64) = (0.613, 0.887, 0.741);

async fn set_sentinel(w: &World, claim: Uuid) {
    sqlx::query(
        "UPDATE claims SET belief = $2, plausibility = $3, pignistic_prob = $4 WHERE id = $1",
    )
    .bind(claim)
    .bind(SENTINEL.0)
    .bind(SENTINEL.1)
    .bind(SENTINEL.2)
    .execute(&w.pool)
    .await
    .expect("set the sentinel cache");
}

/// Backlog 0dc20fad over HTTP, on the application role: retracting and then
/// un-retracting one of a compound's own two BBAs never refolds the
/// compound's cache, although the owner's row security hides the compound's
/// child (the owner's own group owns the decomposition edge; its belief is a
/// query over its leaves, not a fold of the BBAs on it). CALIBRATION: the
/// standalone `w.claim`, holding the same two BBAs, IS refolded by the same
/// retraction. An outsider's decomposition would not freeze the claim
/// (migration 497); that is pinned in `assess_app_role` and the db layer.
#[sqlx::test(migrations = "../../migrations")]
async fn retract_and_unretract_leave_a_compound_whose_decomposition_is_hidden_unchanged(
    pool_opts: PgPoolOptions,
    conn_opts: PgConnectOptions,
) {
    let w = world(pool_opts, conn_opts).await;
    let compound = compound_with_private_decomposition(&w).await;
    submit(
        &w,
        w.owner,
        compound,
        w.p_support,
        serde_json::json!({"0": 0.9, "0,1": 0.1}),
    )
    .await;
    submit(
        &w,
        w.owner,
        compound,
        w.p_refute,
        serde_json::json!({"1": 0.6, "0,1": 0.4}),
    )
    .await;
    set_sentinel(&w, compound).await;
    let owner = common::mint_token_with_agent(&["evidence:write"], w.owner);

    let twin_before = cache(&w, w.claim).await;
    let twin_bba = bba(&w, w.claim, w.p_support).await;
    let (status, body) = retract(&w, &owner, twin_bba, "twin").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        body["belief_recomputed"], true,
        "calibration: a standalone claim is refolded: {body}"
    );
    let twin_retracted = cache(&w, w.claim).await;
    assert!(!close(twin_retracted, twin_before));
    // CALIBRATION of the un-retract leg: the same refresh on the standalone
    // twin DOES run and refold (so `belief_recomputed:false` below is the
    // guard, not an un-retract that never refreshes).
    let (status, body) = unretract(&w, &owner, twin_bba, "twin restored").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        body["belief_recomputed"], true,
        "calibration: un-retracting on a standalone claim refolds it: {body}"
    );
    assert!(
        !close(cache(&w, w.claim).await, twin_retracted),
        "calibration: the twin's cache moved off its post-retract value"
    );

    let target = bba(&w, compound, w.p_support).await;
    let (status, body) = retract(&w, &owner, target, "withdrawn").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["status"], "retracted", "{body}");
    assert_eq!(
        body["belief_recomputed"], false,
        "0dc20fad: a compound is never refolded: {body}"
    );
    assert_eq!(body["belief_vacated"], false, "{body}");
    let after = cache(&w, compound).await;
    assert!(
        close(after, SENTINEL),
        "0dc20fad: retracting refolded the compound's own BBAs into its cache: {after:?}"
    );

    let (status, body) = unretract(&w, &owner, target, "retracted in error").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["status"], "unretracted", "{body}");
    assert_eq!(
        body["belief_recomputed"], false,
        "0dc20fad: a compound is never refolded: {body}"
    );
    let after = cache(&w, compound).await;
    assert!(
        close(after, SENTINEL),
        "0dc20fad: un-retracting refolded the compound's own BBAs into its cache: {after:?}"
    );
}
