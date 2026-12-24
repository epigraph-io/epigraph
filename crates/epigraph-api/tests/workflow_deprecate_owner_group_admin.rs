//! `DELETE /api/v1/workflows/:id` (the flat deprecate) needs a live ADMIN of
//! the owner group (ownership P1): deprecation is a retirement.
//!
//! Every case runs twice: on the APPLICATION ROLE (an `epigraph_app`
//! `ScopedPool`, where row security also applies) and on the SUPERUSER
//! harness (`fixture::scoped_pool`), where row security admits every write and
//! the route's own admin gate is the only check. A gate keyed on anything the
//! superuser login carries would admit every case there.
//!
//! Pinned:
//! * a plain team WRITER is refused (403, the gate's own text, nothing
//!   written), and the team's ADMIN is admitted;
//! * a claim without the `workflow` label is no workflow (404, nothing
//!   written), even for the admin of its group;
//! * a cascade is all-or-nothing: a descendant in a group the caller only
//!   writes refuses the whole request, the root it does administer included;
//!   promoted to admin of that group, the same caller deprecates both;
//! * a withdrawn lineage edge makes nothing a descendant: the other group's
//!   claim behind it neither refuses the cascade nor is retired;
//! * the hierarchical `workflows` row sharing the id is retired only by an
//!   admin of ITS owner group: an admin of the claim's group who only writes
//!   the row's group is refused, nothing written;
//! * a `claims:admin` token that administers no owner group retires nothing
//!   (this route and `delete_step`), its grant live or not (ruling 99bf36ee).
//!
//! MEASURED red: with the route's admin check weakened to `Control::Writer`,
//! the writer and cascade cases fail on both harnesses; with the row-group
//! check removed, the split-row case fails on both.
#![cfg(feature = "db")]

#[allow(dead_code)]
mod common;

#[path = "viewer_fixture.rs"]
mod fixture;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_db::{ScopedPool, SessionGucMode};
use http_body_util::BodyExt;
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

#[derive(Clone, Copy, Debug)]
enum Harness {
    AppRole,
    Superuser,
}

async fn router(pool: &PgPool, harness: Harness) -> axum::Router {
    let scoped = match harness {
        Harness::Superuser => fixture::scoped_pool(pool).await,
        Harness::AppRole => {
            let bypassrls: bool = sqlx::query_scalar(
                "SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'",
            )
            .fetch_one(pool)
            .await
            .expect("read epigraph_app");
            assert!(
                !bypassrls,
                "epigraph_app holds BYPASSRLS: every arm is vacuous"
            );
            let url = fixture::database_url_for(pool).await;
            ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
                .await
                .expect("app-role ScopedPool")
        }
    };
    let state = AppState::with_scoped_pool(scoped, ApiConfig::default());
    state
        .load_entity_type_cache()
        .await
        .expect("load the entity-type cache");
    epigraph_api::routes::create_router(state)
}

/// `DELETE /api/v1/workflows/:id` as `agent`; the status and the body text.
async fn deprecate(
    router: &axum::Router,
    id: Uuid,
    agent: Uuid,
    cascade: bool,
) -> (StatusCode, String) {
    let token = common::mint_token_with_agent(&["claims:read", "claims:write"], agent);
    let req = Request::builder()
        .method(Method::DELETE)
        .uri(format!(
            "/api/v1/workflows/{id}?reason=owner-group-admin&cascade={cascade}"
        ))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .expect("request");
    let resp = router.clone().oneshot(req).await.expect("router");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

/// A public claim by `agent`, owned by `group`, labelled `labels`.
async fn claim(pool: &PgPool, agent: Uuid, group: Uuid, labels: &[&str]) -> Uuid {
    let id = Uuid::new_v4();
    let hash: Vec<u8> = id.as_bytes().iter().copied().cycle().take(32).collect();
    let labels: Vec<String> = labels.iter().map(|l| (*l).to_string()).collect();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id, labels) \
         VALUES ($1, $2, $3, 0.8, $4, true, 'public', $5, $6)",
    )
    .bind(id)
    .bind(format!("a flat workflow {id}"))
    .bind(&hash)
    .bind(agent)
    .bind(group)
    .bind(&labels)
    .execute(pool)
    .await
    .expect("seed the claim");
    id
}

/// `variant` supersedes `root`, as improve_workflow writes it.
async fn supersedes(pool: &PgPool, variant: Uuid, root: Uuid) {
    sqlx::query(
        "INSERT INTO edges (id, source_id, source_type, target_id, target_type, relationship, \
                            properties) \
         VALUES (gen_random_uuid(), $1, 'claim', $2, 'claim', 'supersedes', '{}'::jsonb)",
    )
    .bind(variant)
    .bind(root)
    .execute(pool)
    .await
    .expect("seed the supersedes edge");
}

/// A hierarchical `workflows` row with id `id`, public in `group`.
async fn row_with_id(pool: &PgPool, id: Uuid, group: Uuid) {
    sqlx::query(
        "INSERT INTO workflows (id, canonical_name, goal, visibility, owner_group_id) \
         VALUES ($1, $2, 'a goal', 'public', $3)",
    )
    .bind(id)
    .bind(format!("wf-owner-admin-{id}"))
    .bind(group)
    .execute(pool)
    .await
    .expect("the row sharing its id");
}

/// (is_current, truth_value) of claim `id`.
async fn state_of(pool: &PgPool, id: Uuid) -> (bool, f64) {
    sqlx::query_as("SELECT is_current, truth_value FROM claims WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("claim")
}

async fn retired(pool: &PgPool, id: Uuid) -> bool {
    sqlx::query_scalar("SELECT retired_at IS NOT NULL FROM workflows WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("row")
}

async fn promote(pool: &PgPool, group: Uuid, agent: Uuid) {
    let n = sqlx::query(
        "UPDATE group_memberships SET role = 'admin' \
          WHERE group_id = $1 AND agent_id = $2 AND revoked_at IS NULL",
    )
    .bind(group)
    .bind(agent)
    .execute(pool)
    .await
    .expect("promote")
    .rows_affected();
    assert_eq!(n, 1, "PREMISE: exactly one live membership promoted");
}

const NOT_AN_ADMIN: &str = "is no live admin of its owner group";
const NOT_THE_ROWS_ADMIN: &str = "is no live admin of its hierarchical row's owner group";

async fn flat_deprecate_needs_an_owner_group_admin(pool: PgPool, harness: Harness) {
    let router = router(&pool, harness).await;
    let (adm, _) = fixture::seed_human_operator(&pool, "wfoga-admin").await;
    let (w, w_personal) = fixture::seed_human_operator(&pool, "wfoga-writer").await;
    let (w2, w2_personal) = fixture::seed_human_operator(&pool, "wfoga-writer-2").await;
    let team = fixture::verb_team_group(&pool, "Synthetic deprecate team", adm).await;
    fixture::verb_team_group_add(&pool, team, w, "writer").await;
    fixture::verb_team_group_add(&pool, team, w2, "writer").await;

    // ── a plain writer of the owner group is refused; its admin is admitted ──
    let wf = claim(&pool, w, team, &["workflow"]).await;
    let before = state_of(&pool, wf).await;
    let (status, body) = deprecate(&router, wf, w, false).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "{harness:?}: a plain writer deprecated a workflow: {body}"
    );
    assert!(
        body.contains(NOT_AN_ADMIN),
        "{harness:?}: refused by the admin gate: {body}"
    );
    assert_eq!(
        state_of(&pool, wf).await,
        before,
        "{harness:?}: nothing written"
    );
    let (status, body) = deprecate(&router, wf, adm, false).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{harness:?}: the team's admin: {body}"
    );
    assert!(!state_of(&pool, wf).await.0, "{harness:?}: deprecated");

    // ── a claim without the `workflow` label is no workflow ──
    let plain = claim(&pool, adm, team, &[]).await;
    let before = state_of(&pool, plain).await;
    let (status, body) = deprecate(&router, plain, adm, false).await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "{harness:?}: a non-workflow claim: {body}"
    );
    assert_eq!(
        state_of(&pool, plain).await,
        before,
        "{harness:?}: untouched"
    );

    // ── the hierarchical row is its own group's to retire ──
    // `w2` administers the claim's group (its personal group) and only writes
    // the row's group.
    let split = claim(&pool, w2, w2_personal, &["workflow"]).await;
    row_with_id(&pool, split, team).await;
    let before = state_of(&pool, split).await;
    let (status, body) = deprecate(&router, split, w2, false).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "{harness:?}: a writer of the row's group retired it: {body}"
    );
    assert!(
        body.contains(NOT_THE_ROWS_ADMIN),
        "{harness:?}: refused by the row-group admin check: {body}"
    );
    assert_eq!(
        state_of(&pool, split).await,
        before,
        "{harness:?}: claim untouched"
    );
    assert!(!retired(&pool, split).await, "{harness:?}: row untouched");

    // ── a cascade is all-or-nothing ──
    // The root is in `w`'s personal group (it administers it); the variant is
    // in the team, which `w` only writes.
    let root = claim(&pool, w, w_personal, &["workflow"]).await;
    let variant = claim(&pool, w, team, &["workflow"]).await;
    supersedes(&pool, variant, root).await;
    let (root_before, variant_before) =
        (state_of(&pool, root).await, state_of(&pool, variant).await);
    let (status, body) = deprecate(&router, root, w, true).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "{harness:?}: the cascade retired a descendant the caller only writes: {body}"
    );
    assert!(
        body.contains(NOT_AN_ADMIN) && body.contains(&variant.to_string()),
        "{harness:?}: the refusal names the descendant: {body}"
    );
    assert_eq!(
        state_of(&pool, root).await,
        root_before,
        "{harness:?}: root untouched"
    );
    assert_eq!(
        state_of(&pool, variant).await,
        variant_before,
        "{harness:?}: descendant untouched"
    );

    // The same caller, promoted to admin of the team: both go.
    promote(&pool, team, w).await;
    let (status, body) = deprecate(&router, root, w, true).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{harness:?}: now an admin of both: {body}"
    );
    assert!(
        !state_of(&pool, root).await.0,
        "{harness:?}: root deprecated"
    );
    assert!(
        !state_of(&pool, variant).await.0,
        "{harness:?}: descendant deprecated"
    );

    // And the split row: `w2` promoted to admin of the row's group.
    promote(&pool, team, w2).await;
    let (status, body) = deprecate(&router, split, w2, false).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{harness:?}: admin of both groups: {body}"
    );
    assert!(
        !state_of(&pool, split).await.0,
        "{harness:?}: claim deprecated"
    );
    assert!(retired(&pool, split).await, "{harness:?}: row retired");
}

/// Withdrawn links, directly under the root and one level deeper, are not
/// walked; a link that closes in the future is in force and still blocks.
async fn a_withdrawn_link_is_not_walked(pool: PgPool, harness: Harness) {
    let router = router(&pool, harness).await;
    let (adm, personal) = fixture::seed_human_operator(&pool, "wfoga-wdl-admin").await;
    let (other, others) = fixture::seed_human_operator(&pool, "wfoga-wdl-other").await;
    let root = claim(&pool, adm, personal, &["workflow"]).await;
    let near = claim(&pool, adm, personal, &["workflow"]).await;
    let beside = claim(&pool, other, others, &["workflow"]).await;
    let below = claim(&pool, other, others, &["workflow"]).await;
    supersedes(&pool, near, root).await;
    supersedes(&pool, beside, root).await;
    supersedes(&pool, below, near).await;
    let close = |source: Uuid, hours: i32| {
        sqlx::query(
            "UPDATE edges SET valid_to = now() + make_interval(hours => $2) \
              WHERE source_id = $1 AND relationship = 'supersedes'",
        )
        .bind(source)
        .bind(hours)
        .execute(&pool)
    };
    // Each link in turn is the one still in force, so each blocks alone.
    for (open, withdrawn) in [(beside, below), (below, beside)] {
        assert_eq!(close(open, 1).await.expect("close").rows_affected(), 1);
        assert_eq!(
            close(withdrawn, -1).await.expect("close").rows_affected(),
            1
        );
        let (status, body) = deprecate(&router, root, adm, true).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{harness:?}: {body}");
        assert!(body.contains(&open.to_string()), "{harness:?}: {body}");
        assert!(state_of(&pool, root).await.0, "{harness:?}: untouched");
    }
    assert_eq!(close(below, -1).await.expect("close").rows_affected(), 1);
    let (status, body) = deprecate(&router, root, adm, true).await;
    assert_eq!(status, StatusCode::OK, "{harness:?}: {body}");
    for (id, current) in [(root, false), (near, false), (beside, true), (below, true)] {
        assert_eq!(state_of(&pool, id).await.0, current, "{harness:?}: {id}");
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_cascade_skips_withdrawn_links_app_role(pool: PgPool) {
    a_withdrawn_link_is_not_walked(pool, Harness::AppRole).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_cascade_skips_withdrawn_links_superuser(pool: PgPool) {
    a_withdrawn_link_is_not_walked(pool, Harness::Superuser).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn flat_deprecate_needs_an_owner_group_admin_app_role(pool: PgPool) {
    flat_deprecate_needs_an_owner_group_admin(pool, Harness::AppRole).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn flat_deprecate_needs_an_owner_group_admin_superuser(pool: PgPool) {
    flat_deprecate_needs_an_owner_group_admin(pool, Harness::Superuser).await;
}

// ── `claims:admin` is no arm of a retirement (ruling 99bf36ee) ─────────────

/// `method uri` with `body` under `token`; the status and the body text.
async fn send(
    router: &axum::Router,
    method: Method,
    uri: &str,
    token: &str,
    body: serde_json::Value,
) -> (StatusCode, String) {
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .expect("request");
    let resp = router.clone().oneshot(req).await.expect("router");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

/// A token of OAuth client `client` naming `agent`, as `oauth/token.rs` mints.
fn token_for_client(scopes: &[&str], client: Uuid, agent: Uuid) -> String {
    let secret = std::env::var("EPIGRAPH_JWT_SECRET")
        .unwrap_or_else(|_| "epigraph-dev-secret-change-in-production!!".to_string());
    epigraph_api::oauth::JwtConfig::from_secret(secret.as_bytes())
        .issue_access_token(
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

async fn admin_writes(pool: &PgPool) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM security_events WHERE event_type = 'workflows.admin_write'",
    )
    .fetch_one(pool)
    .await
    .expect("audit rows")
}

/// A `claims:admin` token that administers no owner group retires nothing over
/// REST, with a live grant on its client record and without one: `delete_step`
/// and the flat deprecate are refused at the gate in words that offer no
/// admin path, nothing is written and nothing is audited. The same live grant
/// still edits (`add_step`), audited, a plan whose claims no other team owns
/// (a team's own claims are linked from by its writers only, migration 482).
async fn claims_admin_retires_nothing(pool: PgPool, harness: Harness) {
    const ADMIN: &[&str] = &["claims:read", "claims:write", "claims:admin"];
    let router = router(&pool, harness).await;
    let (adm, _) = fixture::seed_human_operator(&pool, "wfoga-ca-admin").await;
    let (z, _) = fixture::seed_human_operator(&pool, "wfoga-ca-outsider").await;
    let team = fixture::verb_team_group(&pool, "Synthetic retirement team", adm).await;

    // A public hierarchical plan of the team, with one step.
    let name = "wfoga-claims-admin";
    let adm_token = common::mint_token_with_agent(&["claims:read", "claims:write"], adm);
    let (status, body) = send(
        &router,
        Method::POST,
        "/api/v1/workflows/ingest",
        &adm_token,
        serde_json::json!({
            "source": {"canonical_name": name, "goal": "a retirement goal",
                       "generation": 0, "authors": []},
            "thesis_derivation": "TopDown",
            "phases": [{"title": "Body", "summary": "the only phase",
                        "steps": [{"compound": "the team's step", "rationale": "r",
                                   "operations": [], "generality": [], "confidence": 0.8}]}],
            "relationships": [],
            "tenancy": {"visibility": "public", "owner_group_id": team},
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{harness:?}: PREMISE: {body}");
    let (plan, lineage): (Uuid, Uuid) = sqlx::query_as(
        "SELECT w.id, c.step_lineage_id FROM workflows w JOIN edges e ON e.source_id = w.id \
           JOIN claims c ON c.id = e.target_id \
          WHERE w.canonical_name = $1 AND w.owner_group_id = $2 AND w.visibility = 'public' \
            AND e.relationship = 'executes' AND c.step_lineage_id IS NOT NULL",
    )
    .bind(name)
    .bind(team)
    .fetch_one(&pool)
    .await
    .expect("the team's public plan and its step");
    let live = |pool: PgPool| async move {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM edges WHERE source_id = $1 AND relationship = 'executes' \
                AND valid_to IS NULL",
        )
        .bind(plan)
        .fetch_one(&pool)
        .await
        .expect("live executes")
    };
    let flat = claim(&pool, adm, team, &["workflow"]).await;
    let flat_before = state_of(&pool, flat).await;
    let before = live(pool.clone()).await;

    let client = Uuid::new_v4();
    let token = token_for_client(ADMIN, client, z);
    for grant in ["grantless", "granted"] {
        if grant == "granted" {
            sqlx::query(
                "INSERT INTO oauth_clients (id, client_id, client_name, client_type, \
                                            allowed_scopes, granted_scopes, status, agent_id) \
                 VALUES ($1, $2, 'test admin', 'human', ARRAY['claims:admin'], \
                         ARRAY['claims:admin'], 'active', $3)",
            )
            .bind(client)
            .bind(format!("test-admin-{client}"))
            .bind(z)
            .execute(&pool)
            .await
            .expect("the admin's client record");
        }
        let (s1, b1) = send(
            &router,
            Method::POST,
            "/api/v1/workflows/steps/delete",
            &token,
            serde_json::json!({"canonical_name": name, "step_lineage_id": lineage}),
        )
        .await;
        let (s2, b2) = send(
            &router,
            Method::DELETE,
            &format!("/api/v1/workflows/{flat}?reason=claims-admin"),
            &token,
            serde_json::Value::Null,
        )
        .await;
        for (route, status, body, needle) in [
            (
                "delete_step",
                s1,
                &b1,
                "is not a live admin of the workflow's owner group",
            ),
            ("deprecate", s2, &b2, NOT_AN_ADMIN),
        ] {
            assert_eq!(
                status,
                StatusCode::FORBIDDEN,
                "{harness:?} {grant} {route}: {body}"
            );
            assert!(
                body.contains(needle) && !body.contains("claims:admin") && !body.contains("ADM02"),
                "{harness:?} {grant} {route}: refused at the gate, offering no admin path: {body}"
            );
        }
        assert_eq!(live(pool.clone()).await, before, "{harness:?} {grant}");
        assert_eq!(
            state_of(&pool, flat).await,
            flat_before,
            "{harness:?} {grant}"
        );
        assert_eq!(
            admin_writes(&pool).await,
            0,
            "{harness:?} {grant}: no audit"
        );
    }

    // CALIBRATION: the grant is live, and the owner group's admin deletes.
    sqlx::query(
        "UPDATE claims SET owner_group_id = '00000000-0000-0000-0000-000000000000' \
          WHERE owner_group_id = $1 AND visibility = 'public'",
    )
    .bind(team)
    .execute(&pool)
    .await
    .expect("the plan's claims have no team");
    let (status, body) = send(
        &router,
        Method::POST,
        "/api/v1/workflows/steps",
        &token,
        serde_json::json!({"canonical_name": name, "step_text": "an audited admin's step"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{harness:?}: an edit: {body}");
    assert_eq!(admin_writes(&pool).await, 1, "{harness:?}: audited");
    let (status, body) = send(
        &router,
        Method::POST,
        "/api/v1/workflows/steps/delete",
        &adm_token,
        serde_json::json!({"canonical_name": name, "step_lineage_id": lineage}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{harness:?}: the admin: {body}");
}

#[sqlx::test(migrations = "../../migrations")]
async fn claims_admin_retires_nothing_over_rest_app_role(pool: PgPool) {
    claims_admin_retires_nothing(pool, Harness::AppRole).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn claims_admin_retires_nothing_over_rest_superuser(pool: PgPool) {
    claims_admin_retires_nothing(pool, Harness::Superuser).await;
}

/// Payloads of the `workflow.deprecated` events that name `id`.
async fn deprecated_events(pool: &PgPool, id: Uuid) -> Vec<serde_json::Value> {
    sqlx::query_scalar(
        "SELECT payload FROM events \
          WHERE event_type = 'workflow.deprecated' AND payload->>'workflow_id' = $1",
    )
    .bind(id.to_string())
    .fetch_all(pool)
    .await
    .expect("workflow.deprecated events")
}

/// `workflow.deprecated` announces only a PUBLIC workflow, as
/// `workflow.created` does (backlog 02b9337d). A group's own retirement, by its
/// claim or by its hierarchical row alone, leaves no event, so an outsider's
/// `GET /api/v1/events` shows neither its id nor its reason; a public one is
/// announced, counting only the public claims a cascade retired.
#[sqlx::test(migrations = "../../migrations")]
async fn only_a_public_workflow_s_deprecation_is_announced(pool: PgPool) {
    let router = router(&pool, Harness::AppRole).await;
    let (adm, group) = fixture::seed_human_operator(&pool, "wfoga-event-admin").await;
    let (outsider, _) = fixture::seed_human_operator(&pool, "wfoga-event-outsider").await;
    let narrow = |table: &'static str, id: Uuid| {
        let pool = pool.clone();
        async move {
            let n = sqlx::query(&format!(
                "UPDATE {table} SET visibility = 'group' WHERE id = $1"
            ))
            .bind(id)
            .execute(&pool)
            .await
            .expect("narrow")
            .rows_affected();
            assert_eq!(n, 1, "PREMISE: {table} row narrowed");
        }
    };

    let private_claim = claim(&pool, adm, group, &["workflow"]).await;
    narrow("claims", private_claim).await;
    // The claim is public; the hierarchical row that shares its id is not.
    let private_row = claim(&pool, adm, group, &["workflow"]).await;
    row_with_id(&pool, private_row, group).await;
    narrow("workflows", private_row).await;
    let public = claim(&pool, adm, group, &["workflow"]).await;
    row_with_id(&pool, public, group).await;
    let private_variant = claim(&pool, adm, group, &["workflow"]).await;
    narrow("claims", private_variant).await;
    supersedes(&pool, private_variant, public).await;

    for id in [private_claim, private_row, public] {
        let (status, body) = deprecate(&router, id, adm, true).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(!state_of(&pool, id).await.0, "PREMISE: deprecated");
    }
    assert!(
        !state_of(&pool, private_variant).await.0,
        "PREMISE: the cascade retired the private variant"
    );

    for (id, what) in [(private_claim, "claim"), (private_row, "row")] {
        assert_eq!(
            deprecated_events(&pool, id).await,
            Vec::<serde_json::Value>::new(),
            "a group-private {what} is not announced"
        );
    }
    let announced = deprecated_events(&pool, public).await;
    assert_eq!(announced.len(), 1, "{announced:?}");
    assert_eq!(announced[0]["reason"], "owner-group-admin");
    assert_eq!(
        announced[0]["deprecated_count"], 1,
        "the private variant is not counted"
    );

    let token = common::mint_token_with_agent(&["claims:read"], outsider);
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/events?event_type=workflow.deprecated")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("router");
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let seen = String::from_utf8_lossy(&bytes);
    assert!(
        seen.contains(&public.to_string()),
        "CONTROL: the outsider reads the public event: {seen}"
    );
    for id in [private_claim, private_row, private_variant] {
        assert!(!seen.contains(&id.to_string()), "{id} is announced: {seen}");
    }
}
