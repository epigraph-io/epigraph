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
//! * the hierarchical `workflows` row sharing the id is retired only by an
//!   admin of ITS owner group: an admin of the claim's group who only writes
//!   the row's group is refused, nothing written.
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

#[sqlx::test(migrations = "../../migrations")]
async fn flat_deprecate_needs_an_owner_group_admin_app_role(pool: PgPool) {
    flat_deprecate_needs_an_owner_group_admin(pool, Harness::AppRole).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn flat_deprecate_needs_an_owner_group_admin_superuser(pool: PgPool) {
    flat_deprecate_needs_an_owner_group_admin(pool, Harness::Superuser).await;
}
