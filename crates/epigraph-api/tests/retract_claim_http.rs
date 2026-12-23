#![cfg(feature = "db")]
//! `POST /api/v1/claims/:id/retract` (backlog 5f0c974a; migration 398): retire
//! a claim as RETRACTED by a named current claim, with no new content and no
//! `supersedes` link, on the APPLICATION ROLE.
//!
//! Both pools of the `AppState` are the application role, so the database's
//! own row security decides the write. Handlers are invoked directly with the
//! caller's `ViewerExtractor`, as `own_claim_authority_http.rs` does; that
//! state holds no maintenance connection, so the cascade is DEFERRED with the
//! act (the `cascade.deferred` row names the caller) and the replay applies
//! it.

mod viewer_fixture;

use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use axum::Json;
use epigraph_api::errors::ApiError;
use epigraph_api::middleware::bearer::AuthContext;
use epigraph_api::middleware::bearer::RequireScopeWrite;
use epigraph_api::middleware::bearer::ViewerExtractor;
use epigraph_api::middleware::ClientType;
use epigraph_api::routes::claims::{get_claim, GetClaimQuery};
use epigraph_api::routes::versioning::{
    mark_duplicate, retract_claim, DedupRequest, RetractRequest,
};
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use http_body_util::BodyExt;
use sqlx::PgPool;
use uuid::Uuid;
use viewer_fixture::{database_url_for, downgraded_pool, public_viewer, seed_agent_with_group};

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
    let mut state = AppState::with_db(raw, ApiConfig::default());
    state.scoped = Some(scoped);
    state
        .load_entity_type_cache()
        .await
        .expect("load the entity-type cache");
    state
}

async fn viewer(pool: &PgPool, agent: Uuid) -> Viewer {
    Viewer::resolve(pool, agent).await.expect("resolve")
}

fn human(agent: Uuid, scopes: &[&str]) -> RequireScopeWrite {
    RequireScopeWrite(AuthContext {
        client_id: Uuid::new_v4(),
        agent_id: Some(agent),
        owner_id: Some(Uuid::new_v4()),
        client_type: ClientType::Human,
        scopes: scopes.iter().map(|s| (*s).to_string()).collect(),
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    })
}

async fn claim_of(
    pool: &PgPool,
    agent: Uuid,
    group: Uuid,
    visibility: &str,
    content: &str,
) -> Uuid {
    let id = Uuid::new_v4();
    let hash: Vec<u8> = id.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id) \
         VALUES ($1, $2, $3, 0.5, $4, true, $5, $6)",
    )
    .bind(id)
    .bind(content)
    .bind(&hash)
    .bind(agent)
    .bind(visibility)
    .bind(group)
    .execute(pool)
    .await
    .expect("seed claim");
    id
}

async fn add_member(pool: &PgPool, group: Uuid, agent: Uuid, role: &str) {
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, $3)",
    )
    .bind(group)
    .bind(agent)
    .bind(role)
    .execute(pool)
    .await
    .expect("seed membership");
}

fn body(by: Uuid) -> Json<RetractRequest> {
    Json(RetractRequest {
        retracted_by: by,
        reason: "retracted by a later finding".to_string(),
    })
}

async fn rendered(e: ApiError) -> (u16, serde_json::Value) {
    let resp = e.into_response();
    let status = resp.status().as_u16();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
    )
}

/// `(is_current, supersedes, retired_kind, retired_into, retired_by,
/// retired_at IS NOT NULL)` of `claim`.
type Record = (
    bool,
    Option<Uuid>,
    Option<String>,
    Option<Uuid>,
    Option<Uuid>,
    bool,
);

async fn record(pool: &PgPool, claim: Uuid) -> Record {
    sqlx::query_as(
        "SELECT is_current, supersedes, retired_kind, retired_into, retired_by, \
                retired_at IS NOT NULL \
           FROM claims WHERE id = $1",
    )
    .bind(claim)
    .fetch_one(pool)
    .await
    .expect("the claim's record")
}

fn untouched() -> Record {
    (true, None, None, None, None, false)
}

/// Every edge with `claim` at either end: `(source, relationship, target)`.
async fn edges_of(pool: &PgPool, claim: Uuid) -> Vec<(Uuid, String, Uuid)> {
    sqlx::query_as(
        "SELECT source_id, relationship, target_id FROM edges \
          WHERE source_id = $1 OR target_id = $1 ORDER BY relationship, source_id",
    )
    .bind(claim)
    .fetch_all(pool)
    .await
    .expect("edges")
}

async fn count_claims(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM claims")
        .fetch_one(pool)
        .await
        .expect("count claims")
}

/// An edge `source -rel-> target` with its auto-wired edge-keyed BBA on the
/// target (the shape the retraction cascade invalidates). Written on the
/// migration pool, as `supersede_route_retired_source_inert.rs` wires one.
async fn wire(pool: &PgPool, source: Uuid, target: Uuid, rel: &str) -> Uuid {
    let viewer = public_viewer(pool).await;
    let author: Uuid = sqlx::query_scalar("SELECT agent_id FROM claims WHERE id = $1")
        .bind(source)
        .fetch_one(pool)
        .await
        .expect("the source's author");
    let edge = epigraph_db::EdgeRepository::create(
        pool, source, "claim", target, "claim", rel, None, None, None,
    )
    .await
    .expect("create edge");
    let outcome = epigraph_engine::edge_factor::auto_wire_ds_for_edge(
        &mut pool.acquire().await.expect("acquire"),
        &viewer,
        edge,
        author,
        source,
        target,
        rel,
    )
    .await
    .expect("auto-wire");
    assert_eq!(
        outcome,
        epigraph_engine::edge_factor::EdgeFactorOutcome::Wired,
        "PREMISE: {rel} edge {edge} wires a BBA"
    );
    edge
}

async fn keyed_on(pool: &PgPool, edge: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM mass_functions WHERE slot_kind = 'edge' AND slot_id = $1 \
            AND retracted_at IS NULL",
    )
    .bind(edge)
    .fetch_one(pool)
    .await
    .expect("count edge-keyed rows")
}

async fn replay_now(pool: &PgPool, label: &str) -> epigraph_engine::admin_cascade::ReplayReport {
    let url = database_url_for(pool).await;
    let maintenance = downgraded_pool(pool, "epigraph_maintenance").await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("ScopedPool")
            .with_maintenance_pool(maintenance);
    let mut session = scoped
        .maintenance_session(epigraph_db::visibility::SystemReason::BeliefRecomputation)
        .await
        .expect("maintenance session");
    let (conn, admin_viewer) = session.split();
    epigraph_engine::admin_cascade::replay_deferred(
        conn,
        admin_viewer,
        label,
        50,
        epigraph_engine::admin_cascade::DEFAULT_MAX_FAILURES,
    )
    .await
    .expect("replay")
}

/// The author retires its claim X as retracted by its current claim Y at
/// `claims:write`: X is retired with the typed record (kind, into, by = the
/// caller, at), keeps `supersedes` NULL, no claim is created, Y is untouched,
/// and ONE `retracted_by` edge X -> Y carries who, why and with which tool.
/// The cascade is deferred with the act under the caller, and the replay
/// invalidates the BBA X's outgoing edge froze onto a current claim.
#[sqlx::test(migrations = "../../migrations")]
async fn the_author_retracts_its_claim_and_the_replay_makes_it_inert(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (h, hg) = seed_agent_with_group(&pool, "retract-http-human").await;
    let x = claim_of(&pool, h, hg, "public", "the retracted finding").await;
    let y = claim_of(&pool, h, hg, "public", "the retraction notice").await;
    let z = claim_of(&pool, h, hg, "public", "a claim X supported").await;
    sqlx::query("UPDATE claims SET belief = 0.8, plausibility = 0.9 WHERE id = $1")
        .bind(x)
        .execute(&pool)
        .await
        .expect("X carries an interval");
    let supports = wire(&pool, x, z, "supports").await;
    assert_eq!(
        keyed_on(&pool, supports).await,
        1,
        "PREMISE: Z holds X's BBA"
    );
    let before = count_claims(&pool).await;

    let Json(resp) = retract_claim(
        ViewerExtractor(viewer(&pool, h).await),
        State(state.clone()),
        human(h, &["claims:write"]),
        Path(x),
        body(y),
    )
    .await
    .expect("the author's retraction lands at claims:write");

    assert_eq!(resp.retracted_id, x);
    assert_eq!(resp.retracted_by, y);
    assert_eq!(resp.mode, "retraction");
    assert_eq!(
        record(&pool, x).await,
        (
            false,
            None,
            Some("retraction".to_string()),
            Some(y),
            Some(h),
            true
        ),
        "X is retired with the typed record and no supersedes"
    );
    assert_eq!(record(&pool, y).await, untouched(), "Y is untouched");
    assert_eq!(count_claims(&pool).await, before, "no claim was written");
    let embedded: bool =
        sqlx::query_scalar("SELECT embedding IS NOT NULL FROM claims WHERE id = $1")
            .bind(x)
            .fetch_one(&pool)
            .await
            .expect("X's vector");
    assert!(!embedded, "a retired claim carries no vector");

    let edges = edges_of(&pool, x).await;
    assert_eq!(
        edges,
        vec![
            (x, "retracted_by".to_string(), y),
            (x, "supports".to_string(), z),
        ],
        "one retracted_by edge X -> Y, and no supersedes edge"
    );
    let (edge_id, props): (Uuid, serde_json::Value) = sqlx::query_as(
        "SELECT id, properties FROM edges WHERE source_id = $1 AND relationship = 'retracted_by'",
    )
    .bind(x)
    .fetch_one(&pool)
    .await
    .expect("the retracted_by edge");
    assert_eq!(resp.edge_id, edge_id);
    let r = &props["retraction"];
    assert_eq!(r["retracted_by_agent"], h.to_string(), "{props}");
    assert_eq!(r["tool"], "http:retract_claim", "{props}");
    assert_eq!(r["reason"], "retracted by a later finding", "{props}");
    assert!(r["retracted_at"].is_string(), "{props}");

    // Audited: the deferral row names the caller and the cause.
    let cascade = serde_json::to_value(&resp.cascade).expect("cascade");
    assert_eq!(cascade["status"], "deferred", "{cascade}");
    let audit = resp
        .cascade
        .audit_event_id
        .expect("the deferral's audit row");
    let (et, who, details): (String, Option<Uuid>, serde_json::Value) = sqlx::query_as(
        "SELECT event_type::text, agent_id, details FROM security_events WHERE id = $1",
    )
    .bind(audit)
    .fetch_one(&pool)
    .await
    .expect("the deferral row");
    assert_eq!(et, "cascade.deferred");
    assert_eq!(who, Some(h));
    assert_eq!(details["cause"], "retraction", "{details}");
    assert_eq!(details["trigger"]["object_id"], y.to_string(), "{details}");
    assert_eq!(
        keyed_on(&pool, supports).await,
        1,
        "deferred: Z still holds X's BBA until the replay"
    );

    let report = replay_now(&pool, "retract-http").await;
    assert_eq!((report.applied, report.failed), (1, 0), "{report:?}");
    assert_eq!(
        keyed_on(&pool, supports).await,
        0,
        "the replay invalidated the BBA the retracted claim froze onto Z"
    );
    assert_eq!(
        sqlx::query_scalar::<_, Option<f64>>("SELECT pignistic_prob FROM claims WHERE id = $1")
            .bind(z)
            .fetch_one(&pool)
            .await
            .expect("Z's cache"),
        Some(0.5),
        "Z, backed by nothing else, is vacated to the explicit vacuous cache"
    );
}

/// The JSON `GET /claims/:id` answers `agent` for `claim`.
async fn get_json(pool: &PgPool, state: &AppState, agent: Uuid, claim: Uuid) -> serde_json::Value {
    let Json(resp) = get_claim(
        ViewerExtractor(viewer(pool, agent).await),
        State(state.clone()),
        Path(claim),
        Query(GetClaimQuery::default()),
        None,
    )
    .await
    .expect("GET the claim");
    serde_json::to_value(&resp).expect("serialize")
}

/// `GET /claims/:id` reads a retraction back, as MCP `get_claim` does: the
/// kind, the retracting claim and the time. A public claim retracted by a
/// claim private to the author's group tells every reader the kind, but names
/// the retracting claim only to a reader of it: the outsider's body carries no
/// trace of its id. A current claim has no `retirement` key. Red before
/// (backlog 5f0c974a): no `retirement` on any answer.
#[sqlx::test(migrations = "../../migrations")]
async fn get_claim_shows_the_retirement_and_names_its_target_only_to_its_readers(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (h, hg) = seed_agent_with_group(&pool, "retract-http-human").await;
    let (o, _) = seed_agent_with_group(&pool, "retract-http-outsider").await;
    let x = claim_of(&pool, h, hg, "public", "the finding").await;
    let y = claim_of(&pool, h, hg, "group", "the group's retraction").await;
    let before = get_json(&pool, &state, h, x).await;
    assert!(before.get("retirement").is_none(), "{before}");

    let _ = retract_claim(
        ViewerExtractor(viewer(&pool, h).await),
        State(state.clone()),
        human(h, &["claims:write"]),
        Path(x),
        body(y),
    )
    .await
    .expect("retract");

    let author = get_json(&pool, &state, h, x).await;
    assert_eq!(author["retirement"]["kind"], "retraction", "{author}");
    assert_eq!(
        author["retirement"]["retired_into"],
        y.to_string(),
        "{author}"
    );
    assert!(author["retirement"]["retired_at"].is_string(), "{author}");

    let outsider = get_json(&pool, &state, o, x).await;
    assert_eq!(outsider["retirement"]["kind"], "retraction", "{outsider}");
    assert!(
        outsider["retirement"].get("retired_into").is_none(),
        "{outsider}"
    );
    assert!(
        !outsider.to_string().contains(&y.to_string()),
        "the outsider's body names the private retracting claim: {outsider}"
    );

    let current = get_json(&pool, &state, h, y).await;
    assert!(current.get("retirement").is_none(), "{current}");
}

/// `POST /claims/:id/dedup` on a retracted claim is a 409 that says why, and
/// the retraction stands: same record, `supersedes` still NULL, no identity
/// edge. Red before (backlog 5f0c974a): 200, and the retracted claim was also
/// a duplicate.
#[sqlx::test(migrations = "../../migrations")]
async fn a_retracted_claim_cannot_be_marked_a_duplicate(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (h, hg) = seed_agent_with_group(&pool, "retract-http-human").await;
    let x = claim_of(&pool, h, hg, "public", "the retracted finding").await;
    let y = claim_of(&pool, h, hg, "public", "the retraction notice").await;
    let canonical = claim_of(&pool, h, hg, "public", "the finding, restated").await;
    let _ = retract_claim(
        ViewerExtractor(viewer(&pool, h).await),
        State(state.clone()),
        human(h, &["claims:write"]),
        Path(x),
        body(y),
    )
    .await
    .expect("retract");
    let (before, edges) = (record(&pool, x).await, edges_of(&pool, x).await);

    let err = mark_duplicate(
        ViewerExtractor(viewer(&pool, h).await),
        State(state.clone()),
        Some(axum::Extension(human(h, &["claims:write"]).0)),
        Path(x),
        Json(DedupRequest {
            canonical_id: canonical,
            reason: None,
        }),
    )
    .await
    .expect_err("a retracted claim is not a duplicate");
    let (status, b) = rendered(err).await;
    assert_eq!(status, 409, "{b}");
    assert!(b.to_string().contains("already retired"), "says why: {b}");
    assert_eq!(record(&pool, x).await, before, "the retraction stands");
    assert_eq!(edges_of(&pool, x).await, edges, "no identity edge");
}

/// A `reader` of the owning group can read X but may not retire it:
/// `not_claim_writer`. A `writer` who did not author it may edit it but not
/// retire it: retiring needs an ADMIN of the owning group (ownership P1),
/// `not_claim_admin`. An admin of the group who did not author it retracts.
/// Each refusal writes nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn a_reader_and_a_writer_are_refused_by_name_and_an_admin_may_retract(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (h, hg) = seed_agent_with_group(&pool, "retract-http-human").await;
    let (w, _) = seed_agent_with_group(&pool, "retract-http-writer").await;
    let (rd, _) = seed_agent_with_group(&pool, "retract-http-reader").await;
    let (ad, _) = seed_agent_with_group(&pool, "retract-http-admin").await;
    add_member(&pool, hg, w, "writer").await;
    add_member(&pool, hg, rd, "reader").await;
    add_member(&pool, hg, ad, "admin").await;
    let x = claim_of(&pool, h, hg, "group", "the group's finding").await;
    let y = claim_of(&pool, h, hg, "group", "the group's retraction").await;

    for (caller, rule) in [(rd, "not_claim_writer"), (w, "not_claim_admin")] {
        let err = retract_claim(
            ViewerExtractor(viewer(&pool, caller).await),
            State(state.clone()),
            human(caller, &["claims:write"]),
            Path(x),
            body(y),
        )
        .await
        .expect_err("refused");
        let (status, b) = rendered(err).await;
        assert_eq!(status, 403, "{rule}: {b}");
        assert_eq!(b["error"], "not_owner", "{rule}: {b}");
        assert_eq!(b["rule"], rule, "{b}");
        assert_eq!(b["claim_id"], x.to_string(), "{rule}: {b}");
        assert_eq!(record(&pool, x).await, untouched());
        assert!(edges_of(&pool, x).await.is_empty(), "nothing was written");
    }

    let _ = retract_claim(
        ViewerExtractor(viewer(&pool, ad).await),
        State(state.clone()),
        human(ad, &["claims:write"]),
        Path(x),
        body(y),
    )
    .await
    .expect("an admin of the owning group retracts");
    let (current, _, kind, into, by, _) = record(&pool, x).await;
    assert_eq!(
        (current, kind.as_deref(), into, by),
        (false, Some("retraction"), Some(y), Some(ad)),
        "retired_by is the admin that acted, not the author"
    );
}

/// The state and input refusals, each with nothing written: a retracting
/// claim that is not current (409), a claim already retired (409), a claim
/// retracting itself (400), and an empty reason (400).
#[sqlx::test(migrations = "../../migrations")]
async fn a_retired_target_or_claim_or_a_self_retraction_is_refused(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (h, hg) = seed_agent_with_group(&pool, "retract-http-human").await;
    let x = claim_of(&pool, h, hg, "public", "the finding").await;
    let retired_y = claim_of(&pool, h, hg, "public", "a retired retraction").await;
    let y = claim_of(&pool, h, hg, "public", "the current retraction").await;
    let retired_x = claim_of(&pool, h, hg, "public", "an already retired finding").await;
    sqlx::query("UPDATE claims SET is_current = false WHERE id = ANY($1)")
        .bind(vec![retired_y, retired_x])
        .execute(&pool)
        .await
        .expect("retire two (privileged)");

    let call = |claim: Uuid, req: Json<RetractRequest>| {
        let state = state.clone();
        let pool = pool.clone();
        async move {
            let err = retract_claim(
                ViewerExtractor(viewer(&pool, h).await),
                State(state),
                human(h, &["claims:write"]),
                Path(claim),
                req,
            )
            .await
            .expect_err("refused");
            rendered(err).await
        }
    };

    let (status, b) = call(x, body(retired_y)).await;
    assert_eq!(status, 409, "a retracting claim that is not current: {b}");
    assert!(
        b.to_string().contains("not current"),
        "the refusal says why: {b}"
    );
    assert_eq!(record(&pool, x).await, untouched());

    let (status, b) = call(retired_x, body(y)).await;
    assert_eq!(status, 409, "an already retired claim: {b}");
    let (current, _, kind, ..) = record(&pool, retired_x).await;
    assert_eq!((current, kind), (false, None), "its row is unchanged");

    let (status, b) = call(x, body(x)).await;
    assert_eq!(status, 400, "a self-retraction: {b}");

    let (status, b) = call(
        x,
        Json(RetractRequest {
            retracted_by: y,
            reason: "   ".to_string(),
        }),
    )
    .await;
    assert_eq!(status, 400, "an empty reason: {b}");

    assert_eq!(record(&pool, x).await, untouched());
    assert!(edges_of(&pool, x).await.is_empty(), "nothing was written");
    assert!(edges_of(&pool, retired_x).await.is_empty());
}

/// The retracting claim must be READABLE (else 404, like a missing id) and,
/// when it is not public, WRITTEN by the caller (FA04: else its id would be
/// published on the retracted row to every reader of it).
#[sqlx::test(migrations = "../../migrations")]
async fn a_retracting_claim_the_caller_cannot_see_or_write_is_refused(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (h, hg) = seed_agent_with_group(&pool, "retract-http-human").await;
    let (o, og) = seed_agent_with_group(&pool, "retract-http-other").await;
    let x = claim_of(&pool, h, hg, "public", "the finding").await;
    let hidden = claim_of(&pool, o, og, "group", "another group's private claim").await;
    let (r, rg) = seed_agent_with_group(&pool, "retract-http-readable").await;
    add_member(&pool, rg, h, "reader").await;
    let readable = claim_of(&pool, r, rg, "group", "a private claim h may only read").await;

    let call = |by: Uuid| {
        let state = state.clone();
        let pool = pool.clone();
        async move {
            let err = retract_claim(
                ViewerExtractor(viewer(&pool, h).await),
                State(state),
                human(h, &["claims:write"]),
                Path(x),
                body(by),
            )
            .await
            .expect_err("refused");
            rendered(err).await
        }
    };

    let missing = Uuid::new_v4();
    let (hs, hb) = call(hidden).await;
    let (ms, mb) = call(missing).await;
    assert_eq!(
        (hs, hb.to_string().replace(&hidden.to_string(), "<id>")),
        (ms, mb.to_string().replace(&missing.to_string(), "<id>")),
        "an unreadable retracting claim answers exactly as a missing one"
    );
    assert_eq!(hs, 404, "{hb}");

    let (status, b) = call(readable).await;
    assert_eq!(status, 403, "readable but not public and not written: {b}");
    assert!(b.to_string().contains("FA04"), "{b}");

    assert_eq!(record(&pool, x).await, untouched());
    assert!(edges_of(&pool, x).await.is_empty(), "nothing was written");
}

/// Migration 398's database half, on the caller's stamped transaction:
///
/// * the guard stamps `retired_by` / `retired_at` itself (a forged actor and
///   time are overwritten) and refuses a `retired_into` naming a private
///   claim the session cannot write (FA04);
/// * the shape CHECK refuses a retraction record on a CURRENT row;
/// * the deferral definer's `retraction` arm (CX03) refuses a deferral for a
///   claim that carries no retraction record, and one for a recorded
///   retraction from a session that does not write the retracted claim, so
///   nobody can make the replay invalidate BBAs on a claim it did not
///   retract, nor record a deferral for another writer's retraction.
#[sqlx::test(migrations = "../../migrations")]
async fn the_database_stamps_and_guards_the_record_and_the_deferral(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (h, hg) = seed_agent_with_group(&pool, "retract-db-human").await;
    let (o, og) = seed_agent_with_group(&pool, "retract-db-other").await;
    let x = claim_of(&pool, h, hg, "public", "the finding").await;
    let y = claim_of(&pool, h, hg, "public", "the retraction").await;
    let current = claim_of(&pool, h, hg, "public", "a current claim").await;
    let foreign = claim_of(&pool, o, og, "group", "another group's private claim").await;
    let v = viewer(&pool, h).await;
    let sqlstate = |e: sqlx::Error| -> (String, String) {
        match e {
            sqlx::Error::Database(d) => (
                d.code().map(|c| c.to_string()).unwrap_or_default(),
                d.message().to_string(),
            ),
            other => panic!("not a database error: {other}"),
        }
    };

    // A forged actor and time are overwritten by the stamp.
    let forged = Uuid::new_v4();
    let mut tx = state
        .write_as(&v, "retract-db-test")
        .await
        .expect("stamped");
    sqlx::query(
        "UPDATE claims SET is_current = false, embedding = NULL, embedding_3072 = NULL, \
                retired_kind = 'retraction', retired_into = $2, retired_by = $3, \
                retired_at = '2000-01-01T00:00:00Z' WHERE id = $1",
    )
    .bind(x)
    .bind(y)
    .bind(forged)
    .execute(&mut *tx)
    .await
    .expect("the caller retires its own claim");
    tx.commit().await.expect("commit");
    let (by, recent): (Option<Uuid>, bool) = sqlx::query_as(
        "SELECT retired_by, retired_at > now() - interval '1 hour' FROM claims WHERE id = $1",
    )
    .bind(x)
    .fetch_one(&pool)
    .await
    .expect("x");
    assert_eq!(
        (by, recent),
        (Some(h), true),
        "who and when are the database's"
    );

    // A retired_into naming a private claim the session cannot write: FA04.
    let mut tx = state
        .write_as(&v, "retract-db-test")
        .await
        .expect("stamped");
    let err = sqlx::query(
        "UPDATE claims SET is_current = false, retired_kind = 'retraction', \
                retired_into = $2 WHERE id = $1",
    )
    .bind(current)
    .bind(foreign)
    .execute(&mut *tx)
    .await
    .expect_err("FA04");
    let (code, msg) = sqlstate(err);
    assert_eq!(code, "42501", "{msg}");
    assert!(msg.starts_with("FA04:"), "{msg}");
    drop(tx);

    // A retraction record on a row that stays current: the shape CHECK.
    let mut tx = state
        .write_as(&v, "retract-db-test")
        .await
        .expect("stamped");
    let err = sqlx::query(
        "UPDATE claims SET retired_kind = 'retraction', retired_into = $2 WHERE id = $1",
    )
    .bind(current)
    .bind(y)
    .execute(&mut *tx)
    .await
    .expect_err("a current row carries no retraction record");
    let (code, msg) = sqlstate(err);
    assert_eq!(code, "23514", "{msg}");
    assert!(msg.contains("claims_retraction_record_shape"), "{msg}");
    drop(tx);

    // CX03: a deferral naming a claim with no retraction record.
    let mut tx = state
        .write_as(&v, "retract-db-test")
        .await
        .expect("stamped");
    let err = sqlx::query_scalar::<_, Uuid>(
        "SELECT public.epigraph_record_cascade_deferral('retraction', $1, $2, $3, NULL, NULL, \
                'test')",
    )
    .bind(h)
    .bind(current)
    .bind(y)
    .fetch_one(&mut *tx)
    .await
    .expect_err("CX03");
    let (code, msg) = sqlstate(err);
    assert_eq!(code, "42501", "{msg}");
    assert!(msg.starts_with("CX03:"), "{msg}");
    drop(tx);

    // CX03: the record exists, but the session does not write the retracted
    // claim (it only reads it: `x` is public). A bystander cannot record a
    // deferral for someone else's retraction.
    let ov = viewer(&pool, o).await;
    let mut tx = state
        .write_as(&ov, "retract-db-test")
        .await
        .expect("stamped");
    let err = sqlx::query_scalar::<_, Uuid>(
        "SELECT public.epigraph_record_cascade_deferral('retraction', $1, $2, $3, NULL, NULL, \
                'test')",
    )
    .bind(o)
    .bind(x)
    .bind(y)
    .fetch_one(&mut *tx)
    .await
    .expect_err("CX03 for a session that does not write the retracted claim");
    let (code, msg) = sqlstate(err);
    assert_eq!(code, "42501", "{msg}");
    assert!(msg.starts_with("CX03:"), "{msg}");
    drop(tx);

    // ...and admits one for the claim that does carry it, from its writer.
    let mut tx = state
        .write_as(&v, "retract-db-test")
        .await
        .expect("stamped");
    sqlx::query_scalar::<_, Uuid>(
        "SELECT public.epigraph_record_cascade_deferral('retraction', $1, $2, $3, NULL, NULL, \
                'test')",
    )
    .bind(h)
    .bind(x)
    .bind(y)
    .fetch_one(&mut *tx)
    .await
    .expect("the recorded retraction's deferral is admitted");
    drop(tx);
}
