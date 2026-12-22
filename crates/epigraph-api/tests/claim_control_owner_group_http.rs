#![cfg(feature = "db")]
//! Ownership P1 over REST (backlog 2e2c3ec3: teams own, writers get credit).
//! Control of an existing claim is control of its OWNER GROUP, never its
//! authorship, on every REST claim-control path:
//!
//! * `PUT /api/v1/claims/:id`, `PATCH /api/v1/claims/:id` and
//!   `PATCH /api/v1/claims/:id/labels` admit a live writer of the owning group
//!   who did not write the claim, and refuse its author once the author no
//!   longer writes that group, with the coded refusal (`not_owner`, rule
//!   `not_claim_writer`) and nothing written;
//! * `POST /api/v1/claims/:id/provenance` admits a live writer of the owning
//!   group who did not file the claim, and refuses the filer once it no longer
//!   writes the group. Its edges are world-owned (migration 120), so the gate
//!   is the only barrier there;
//! * the label verbs (`PATCH /labels`, and a `PATCH` naming labels only) ask
//!   for LABEL control, which migration 392's operator-team grant reaches: an
//!   operated agent with no membership of its own relabels a claim its live
//!   human operator's team owns. `PUT` and a `PATCH` naming `properties` ask
//!   for CONTENT control, which that grant never reaches (OPW01 parity), so
//!   the same agent is refused there with the coded rule and nothing written;
//! * `POST /api/v1/claims/:id/retract` RETIRES the claim, so it needs an ADMIN
//!   of the owning group (ruling: retire / withdraw need admin): a plain writer
//!   is refused with rule `not_claim_admin`, an admin who did not write the
//!   claim retracts it.
//!
//! # Both deployment shapes
//!
//! Every scenario runs twice: on the APPLICATION ROLE (both pools downgraded
//! to `epigraph_app`, row security live, the shape production serves from) and
//! on the `#[sqlx::test]` SUPERUSER harness (row security bypassed). On the
//! harness the gate is the only owner-group check a write meets, so a gate
//! that admitted by authorship, or by any fact about the database login,
//! lets the ex-author's write land there; on the application role the
//! database would refuse it later, under a different body.
//!
//! # Verified to fail
//!
//! On the author-keyed gates (scopes.rs `require_owner_or_admin` comparing
//! `auth.agent_id` with `claims.agent_id`, set_provenance's filer
//! `speaks_for` check, retract at writer level), every admission test here is
//! refused, the ex-author's PUT / PATCH / labels / provenance land on the
//! harness (and are refused without the coded rule on the application role),
//! and the plain writer's retraction lands. The operated-agent arm pins the
//! verb each route asks for: `update_labels` or a labels-only `PATCH` asking
//! for Content refuses its relabel, and a properties `PATCH` or a `PUT` asking
//! for Label admits it past the gate (landing on the harness, refused without
//! the coded rule by row security on the application role).

mod viewer_fixture;

use axum::extract::{Path, State};
use axum::response::IntoResponse;
use axum::{Extension, Json};
use epigraph_api::errors::ApiError;
use epigraph_api::middleware::bearer::{AuthContext, RequireScopeWrite, ViewerExtractor};
use epigraph_api::middleware::ClientType;
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;
use viewer_fixture::{database_url_for, downgraded_pool, seed_agent_with_group};

// ── the two deployment shapes ───────────────────────────────────────────────

/// Both pools on the application role: row security decides every write.
async fn app_role_state(pool: &PgPool) -> AppState {
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(pool)
            .await
            .expect("read epigraph_app");
    assert!(
        !bypassrls,
        "epigraph_app holds BYPASSRLS: the application-role arm is vacuous"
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

/// Both pools on the harness SUPERUSER: row security never runs, so only the
/// Rust gate stands between a caller and the row.
async fn harness_state(pool: &PgPool) -> AppState {
    let bypass: bool = sqlx::query_scalar(
        "SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user",
    )
    .fetch_one(pool)
    .await
    .expect("read the harness login");
    assert!(
        bypass,
        "the harness login must bypass row security, or this arm repeats the app-role one"
    );
    let mut state = AppState::with_db(pool.clone(), ApiConfig::default());
    state.scoped = Some(viewer_fixture::scoped_pool(pool).await);
    state
        .load_entity_type_cache()
        .await
        .expect("load the entity-type cache");
    state
}

// ── seeding ─────────────────────────────────────────────────────────────────

/// A team group, its claim `claim` WRITTEN by `author` (a team writer), the
/// claim `retracting` (for the retraction), a second team `writer` who did not
/// write either, and a team `admin` who did not write either.
struct Team {
    team: Uuid,
    author: Uuid,
    writer: Uuid,
    admin: Uuid,
    claim: Uuid,
    retracting: Uuid,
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

async fn team_claim(pool: &PgPool, author: Uuid, team: Uuid, content: &str) -> Uuid {
    let id = Uuid::new_v4();
    let hash: Vec<u8> = id.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id, labels, properties) \
         VALUES ($1, $2, $3, 0.5, $4, true, 'group', $5, ARRAY['before']::text[], \
                 '{\"kept\": 1}'::jsonb)",
    )
    .bind(id)
    .bind(content)
    .bind(&hash)
    .bind(author)
    .bind(team)
    .execute(pool)
    .await
    .expect("seed claim");
    id
}

/// An agent with its personal group and its OAuth client. The fixture gives
/// the client the agent's own id, so the provenance row `PATCH` appends
/// (`submitted_by` / `principal_id`, foreign keys to `oauth_clients`) holds.
async fn seed_agent_with_client(pool: &PgPool, label: &str) -> Uuid {
    let (agent, _) = seed_agent_with_group(pool, label).await;
    sqlx::query(
        "INSERT INTO oauth_clients (id, client_id, client_name, client_type, allowed_scopes, \
                                    status, agent_id) \
         VALUES ($1, $2, 'own-2 member', 'human', ARRAY['claims:write'], 'active', $1)",
    )
    .bind(agent)
    .bind(format!("fixture-own-2-{agent}"))
    .execute(pool)
    .await
    .expect("the agent's OAuth client");
    agent
}

async fn seed_team(pool: &PgPool, label: &str) -> Team {
    let team: Uuid = sqlx::query_scalar(
        "INSERT INTO groups (display_name, did_key, public_key, kind) \
         VALUES ($1, 'did:test:team:' || gen_random_uuid(), \
                 decode(repeat('ab', 32), 'hex'), 'team') RETURNING id",
    )
    .bind(format!("own-2 {label} team"))
    .fetch_one(pool)
    .await
    .expect("team group");
    let author = seed_agent_with_client(pool, &format!("{label}-author")).await;
    let writer = seed_agent_with_client(pool, &format!("{label}-writer")).await;
    let admin = seed_agent_with_client(pool, &format!("{label}-admin")).await;
    add_member(pool, team, author, "writer").await;
    add_member(pool, team, writer, "writer").await;
    add_member(pool, team, admin, "admin").await;
    let claim = team_claim(
        pool,
        author,
        team,
        &format!("own-2 {label}: the team's claim"),
    )
    .await;
    let retracting = team_claim(
        pool,
        author,
        team,
        &format!("own-2 {label}: the team's later finding"),
    )
    .await;
    Team {
        team,
        author,
        writer,
        admin,
        claim,
        retracting,
    }
}

/// The author stops WRITING the team (demoted to `reader`): it can still read
/// the claim, so a refusal is a 403 and not a 404.
async fn demote_to_reader(pool: &PgPool, group: Uuid, agent: Uuid) {
    let n = sqlx::query(
        "UPDATE group_memberships SET role = 'reader' WHERE group_id = $1 AND agent_id = $2",
    )
    .bind(group)
    .bind(agent)
    .execute(pool)
    .await
    .expect("demote")
    .rows_affected();
    assert_eq!(n, 1, "exactly one membership demoted");
}

/// An OPERATED agent of the team: a registered human `operator` writes the
/// team, and the agent (with its own OAuth client, as every caller here) is
/// live-linked to that human and holds NO membership of the team itself. Its
/// only claim to the team's rows is migration 392's operator-team grant,
/// which reaches label writes alone.
///
/// Over HTTP the viewer extractor refuses an operated principal unless its
/// token is a live delegated run token from its own operator
/// (`middleware::bearer`, migration 107), so that is the shape production
/// brings to these routes. The handlers are called directly here: the gate's
/// verb choice is the only branch that decides what the grant reaches, and
/// it is pinned whatever the token shape.
async fn seed_operated_agent(pool: &PgPool, team: Uuid, label: &str) -> Uuid {
    let (operator, _) =
        viewer_fixture::seed_human_operator(pool, &format!("{label}-operator")).await;
    add_member(pool, team, operator, "writer").await;
    let agent = seed_agent_with_client(pool, &format!("{label}-operated")).await;
    let mut conn = pool.acquire().await.expect("acquire");
    let link = epigraph_db::AgentRepository::link_operator(&mut conn, agent, operator)
        .await
        .expect("live operator link");
    assert!(link.link_live, "PREMISE: the operator link is live");
    let rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM group_memberships \
          WHERE group_id = $1 AND agent_id = $2 AND revoked_at IS NULL",
    )
    .bind(team)
    .bind(agent)
    .fetch_one(pool)
    .await
    .expect("count the agent's team rows");
    assert_eq!(rows, 0, "PREMISE: the operated agent holds no team row");
    agent
}

// ── calling the handlers ────────────────────────────────────────────────────

fn token(agent: Uuid) -> AuthContext {
    AuthContext {
        client_id: agent,
        agent_id: Some(agent),
        owner_id: Some(agent),
        client_type: ClientType::Human,
        scopes: vec![
            "claims:read".to_string(),
            "claims:write".to_string(),
            "edges:write".to_string(),
        ],
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    }
}

async fn viewer(pool: &PgPool, agent: Uuid) -> ViewerExtractor {
    ViewerExtractor(Viewer::resolve(pool, agent).await.expect("resolve"))
}

async fn rendered(e: ApiError) -> (u16, Value) {
    let resp = e.into_response();
    let status = resp.status().as_u16();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// The verb a call names, and its outcome as `Ok(())` or the rendered refusal.
type Outcome = Result<(), (u16, Value)>;

async fn outcome<T>(r: Result<T, ApiError>) -> Outcome {
    match r {
        Ok(_) => Ok(()),
        Err(e) => Err(rendered(e).await),
    }
}

async fn put(pool: &PgPool, state: &AppState, caller: Uuid, claim: Uuid, tag: &str) -> Outcome {
    outcome(
        epigraph_api::routes::claims::update_claim(
            viewer(pool, caller).await,
            State(state.clone()),
            Some(Extension(token(caller))),
            Path(claim),
            Json(
                serde_json::from_value(json!({
                    "truth_value": 0.8,
                    "properties": {"own2_put": tag},
                }))
                .expect("PUT body"),
            ),
        )
        .await,
    )
    .await
}

async fn patch(pool: &PgPool, state: &AppState, caller: Uuid, claim: Uuid, tag: &str) -> Outcome {
    outcome(
        epigraph_api::routes::claims::patch_claim(
            viewer(pool, caller).await,
            State(state.clone()),
            Some(Extension(token(caller))),
            Path(claim),
            Json(
                serde_json::from_value(json!({
                    "properties": {"own2_patch": tag},
                    "add_labels": [format!("own2-patch-{tag}")],
                }))
                .expect("PATCH body"),
            ),
        )
        .await,
    )
    .await
}

/// A `PATCH` naming labels ONLY (no `properties`, no `trace_id`): the route
/// classifies it as a label write.
async fn patch_labels_only(
    pool: &PgPool,
    state: &AppState,
    caller: Uuid,
    claim: Uuid,
    tag: &str,
) -> Outcome {
    outcome(
        epigraph_api::routes::claims::patch_claim(
            viewer(pool, caller).await,
            State(state.clone()),
            Some(Extension(token(caller))),
            Path(claim),
            Json(
                serde_json::from_value(json!({
                    "add_labels": [format!("own2-patch-labels-{tag}")],
                }))
                .expect("labels-only PATCH body"),
            ),
        )
        .await,
    )
    .await
}

async fn relabel(pool: &PgPool, state: &AppState, caller: Uuid, claim: Uuid, tag: &str) -> Outcome {
    outcome(
        epigraph_api::routes::claims::update_labels(
            viewer(pool, caller).await,
            State(state.clone()),
            Some(Extension(token(caller))),
            Path(claim),
            Json(
                serde_json::from_value(json!({"add": [format!("own2-label-{tag}")]}))
                    .expect("labels body"),
            ),
        )
        .await,
    )
    .await
}

/// `POST /provenance` naming no author and the CALLER as the ingestion agent,
/// so the per-author and ingestion-agent credit checks admit it and only the
/// claim-control gate decides: one `WAS_ASSOCIATED_WITH` edge on success.
async fn provenance(pool: &PgPool, state: &AppState, caller: Uuid, claim: Uuid) -> Outcome {
    outcome(
        epigraph_api::routes::provenance::set_provenance(
            viewer(pool, caller).await,
            State(state.clone()),
            Some(Extension(token(caller))),
            Path(claim),
            Json(
                serde_json::from_value(json!({
                    "authors": [],
                    "ingestion_agent_id": caller,
                }))
                .expect("provenance body"),
            ),
        )
        .await,
    )
    .await
}

async fn retract(pool: &PgPool, state: &AppState, caller: Uuid, claim: Uuid, by: Uuid) -> Outcome {
    outcome(
        epigraph_api::routes::versioning::retract_claim(
            viewer(pool, caller).await,
            State(state.clone()),
            RequireScopeWrite(token(caller)),
            Path(claim),
            Json(epigraph_api::routes::versioning::RetractRequest {
                retracted_by: by,
                reason: "own-2: retracted by the team's later finding".to_string(),
            }),
        )
        .await,
    )
    .await
}

// ── reading the row back on the harness login (nothing filtered) ────────────

/// `(truth_value, properties, labels)` of `claim`.
async fn row(pool: &PgPool, claim: Uuid) -> (f64, Value, Vec<String>) {
    sqlx::query_as(
        "SELECT truth_value, COALESCE(properties, '{}'::jsonb), labels FROM claims WHERE id = $1",
    )
    .bind(claim)
    .fetch_one(pool)
    .await
    .expect("claim row")
}

async fn associated_edges(pool: &PgPool, claim: Uuid, agent: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM edges WHERE source_id = $1 AND target_id = $2 \
           AND relationship = 'WAS_ASSOCIATED_WITH'",
    )
    .bind(claim)
    .bind(agent)
    .fetch_one(pool)
    .await
    .expect("count edges")
}

/// `(is_current, retired_kind, retired_by)` of `claim`.
async fn retirement(pool: &PgPool, claim: Uuid) -> (bool, Option<String>, Option<Uuid>) {
    sqlx::query_as("SELECT is_current, retired_kind, retired_by FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("retirement record")
}

fn assert_coded_refusal(shape: &str, verb: &str, got: Outcome, claim: Uuid, rule: &str) {
    match got {
        Err((status, body)) => {
            assert_eq!(status, 403, "{shape}: {verb}: {body}");
            assert_eq!(body["error"], "not_owner", "{shape}: {verb}: {body}");
            assert_eq!(body["rule"], rule, "{shape}: {verb}: {body}");
            assert_eq!(
                body["claim_id"],
                claim.to_string(),
                "{shape}: {verb}: {body}"
            );
        }
        Ok(()) => panic!("{shape}: {verb} must be refused with rule {rule}, but it was admitted"),
    }
}

// ── (a) PUT / PATCH / labels ────────────────────────────────────────────────

/// A live writer of the owning group who did NOT write the claim edits it on
/// all three routes.
async fn a_team_writer_edits_a_claim_it_did_not_write(pool: PgPool, state: AppState, shape: &str) {
    let t = seed_team(&pool, &format!("{shape}-edit")).await;

    put(&pool, &state, t.writer, t.claim, "w")
        .await
        .unwrap_or_else(|e| panic!("{shape}: the team writer's PUT: {e:?}"));
    patch(&pool, &state, t.writer, t.claim, "w")
        .await
        .unwrap_or_else(|e| panic!("{shape}: the team writer's PATCH: {e:?}"));
    relabel(&pool, &state, t.writer, t.claim, "w")
        .await
        .unwrap_or_else(|e| panic!("{shape}: the team writer's label PATCH: {e:?}"));

    let (truth, props, labels) = row(&pool, t.claim).await;
    assert!((truth - 0.8).abs() < 1e-9, "{shape}: PUT truth landed");
    assert_eq!(props["own2_put"], "w", "{shape}: PUT properties: {props}");
    assert_eq!(
        props["own2_patch"], "w",
        "{shape}: PATCH properties: {props}"
    );
    for want in ["own2-patch-w", "own2-label-w", "before"] {
        assert!(
            labels.iter().any(|l| l == want),
            "{shape}: label {want:?} on the row: {labels:?}"
        );
    }
}

/// The claim's AUTHOR, once it no longer writes the owning group, is refused
/// by the gate itself on all three routes, and nothing is written.
async fn an_ex_writer_author_is_refused_by_the_gate(pool: PgPool, state: AppState, shape: &str) {
    let t = seed_team(&pool, &format!("{shape}-ex-author")).await;
    demote_to_reader(&pool, t.team, t.author).await;
    let before = row(&pool, t.claim).await;

    assert_coded_refusal(
        shape,
        "PUT",
        put(&pool, &state, t.author, t.claim, "x").await,
        t.claim,
        "not_claim_writer",
    );
    assert_coded_refusal(
        shape,
        "PATCH",
        patch(&pool, &state, t.author, t.claim, "x").await,
        t.claim,
        "not_claim_writer",
    );
    assert_coded_refusal(
        shape,
        "PATCH labels",
        relabel(&pool, &state, t.author, t.claim, "x").await,
        t.claim,
        "not_claim_writer",
    );
    assert_eq!(
        row(&pool, t.claim).await,
        before,
        "{shape}: nothing written"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_team_writer_edits_a_claim_it_did_not_write_on_the_app_role(pool: PgPool) {
    let state = app_role_state(&pool).await;
    a_team_writer_edits_a_claim_it_did_not_write(pool, state, "app-role").await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_team_writer_edits_a_claim_it_did_not_write_on_the_harness(pool: PgPool) {
    let state = harness_state(&pool).await;
    a_team_writer_edits_a_claim_it_did_not_write(pool, state, "harness").await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_ex_writer_author_is_refused_by_the_gate_on_the_app_role(pool: PgPool) {
    let state = app_role_state(&pool).await;
    an_ex_writer_author_is_refused_by_the_gate(pool, state, "app-role").await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_ex_writer_author_is_refused_by_the_gate_on_the_harness(pool: PgPool) {
    let state = harness_state(&pool).await;
    an_ex_writer_author_is_refused_by_the_gate(pool, state, "harness").await;
}

// ── (a') the verb: label control vs content control ─────────────────────────

/// An operated agent of the team (no membership of its own; its operator
/// writes the team) is refused `PUT` and a properties `PATCH` by the gate,
/// with the coded rule and nothing written, and relabels the claim through
/// `PATCH /labels` and a labels-only `PATCH`.
async fn an_operated_agent_relabels_but_never_edits_content(
    pool: PgPool,
    state: AppState,
    shape: &str,
) {
    let t = seed_team(&pool, &format!("{shape}-operated")).await;
    let agent = seed_operated_agent(&pool, t.team, &format!("{shape}-operated")).await;
    let before = row(&pool, t.claim).await;

    assert_coded_refusal(
        shape,
        "the operated agent's PUT",
        put(&pool, &state, agent, t.claim, "op").await,
        t.claim,
        "not_claim_writer",
    );
    assert_coded_refusal(
        shape,
        "the operated agent's properties PATCH",
        patch(&pool, &state, agent, t.claim, "op").await,
        t.claim,
        "not_claim_writer",
    );
    assert_eq!(
        row(&pool, t.claim).await,
        before,
        "{shape}: no content write landed"
    );

    relabel(&pool, &state, agent, t.claim, "op")
        .await
        .unwrap_or_else(|e| panic!("{shape}: the operated agent's label PATCH: {e:?}"));
    patch_labels_only(&pool, &state, agent, t.claim, "op")
        .await
        .unwrap_or_else(|e| panic!("{shape}: the operated agent's labels-only PATCH: {e:?}"));

    let (truth, props, labels) = row(&pool, t.claim).await;
    assert!((truth - before.0).abs() < 1e-9, "{shape}: truth unchanged");
    assert_eq!(props, before.1, "{shape}: properties unchanged");
    for want in ["own2-label-op", "own2-patch-labels-op", "before"] {
        assert!(
            labels.iter().any(|l| l == want),
            "{shape}: label {want:?} on the row: {labels:?}"
        );
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_operated_agent_relabels_but_never_edits_content_on_the_app_role(pool: PgPool) {
    let state = app_role_state(&pool).await;
    an_operated_agent_relabels_but_never_edits_content(pool, state, "app-role").await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_operated_agent_relabels_but_never_edits_content_on_the_harness(pool: PgPool) {
    let state = harness_state(&pool).await;
    an_operated_agent_relabels_but_never_edits_content(pool, state, "harness").await;
}

// ── (b) set_provenance ──────────────────────────────────────────────────────

/// A live writer of the owning group who did not FILE the claim attaches its
/// provenance; the filer, once it no longer writes the group, is refused and
/// no edge is written.
async fn provenance_follows_the_owner_group(pool: PgPool, state: AppState, shape: &str) {
    let t = seed_team(&pool, &format!("{shape}-prov")).await;

    provenance(&pool, &state, t.writer, t.claim)
        .await
        .unwrap_or_else(|e| panic!("{shape}: the team writer attaches provenance: {e:?}"));
    assert_eq!(
        associated_edges(&pool, t.claim, t.writer).await,
        1,
        "{shape}: the writer's WAS_ASSOCIATED_WITH edge landed"
    );

    demote_to_reader(&pool, t.team, t.author).await;
    assert_coded_refusal(
        shape,
        "provenance by the ex-writer filer",
        provenance(&pool, &state, t.author, t.claim).await,
        t.claim,
        "not_claim_writer",
    );
    assert_eq!(
        associated_edges(&pool, t.claim, t.author).await,
        0,
        "{shape}: the filer's edge was not written"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn provenance_follows_the_owner_group_on_the_app_role(pool: PgPool) {
    let state = app_role_state(&pool).await;
    provenance_follows_the_owner_group(pool, state, "app-role").await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn provenance_follows_the_owner_group_on_the_harness(pool: PgPool) {
    let state = harness_state(&pool).await;
    provenance_follows_the_owner_group(pool, state, "harness").await;
}

// ── (d) retract at ADMIN ────────────────────────────────────────────────────

/// A plain writer of the owning group (the AUTHOR included) is refused a
/// retraction with rule `not_claim_admin`; an admin of the group who did not
/// write the claim retracts it, and is recorded as the retirer.
async fn retraction_needs_an_owner_group_admin(pool: PgPool, state: AppState, shape: &str) {
    let t = seed_team(&pool, &format!("{shape}-retract")).await;

    for (who, caller) in [("a plain writer", t.writer), ("the author", t.author)] {
        assert_coded_refusal(
            shape,
            &format!("retract by {who}"),
            retract(&pool, &state, caller, t.claim, t.retracting).await,
            t.claim,
            "not_claim_admin",
        );
        assert_eq!(
            retirement(&pool, t.claim).await,
            (true, None, None),
            "{shape}: {who}: nothing written"
        );
    }

    retract(&pool, &state, t.admin, t.claim, t.retracting)
        .await
        .unwrap_or_else(|e| panic!("{shape}: the team admin retracts: {e:?}"));
    assert_eq!(
        retirement(&pool, t.claim).await,
        (false, Some("retraction".to_string()), Some(t.admin)),
        "{shape}: retired as a retraction by the admin who acted"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn retraction_needs_an_owner_group_admin_on_the_app_role(pool: PgPool) {
    let state = app_role_state(&pool).await;
    retraction_needs_an_owner_group_admin(pool, state, "app-role").await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn retraction_needs_an_owner_group_admin_on_the_harness(pool: PgPool) {
    let state = harness_state(&pool).await;
    retraction_needs_an_owner_group_admin(pool, state, "harness").await;
}
