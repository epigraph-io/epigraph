#![cfg(feature = "db")]
//! Routes that wrote `claims` on the UNSTAMPED pool write on the caller's
//! stamped transaction (backlog d7368e01, ownership program 2e2c3ec3).
//!
//! # The defect
//!
//! `POST /api/v1/themes/reassign`, `POST /api/v1/themes/assign-unthemed` and
//! the public branch of `DELETE /api/v1/conventions/:id` ran their
//! `UPDATE claims` on `state.db_pool`, whose sessions carry no principal.
//! Every rule the database keys on the writer was blind there. The one these
//! tests measure is migration 166's role-holder rule: an agent attached to a
//! role nobody holds may write nothing (`ROL01`), and the rule reads the
//! STAMPED principal, so it cannot refuse a session that names none.
//!
//! # Instruments
//!
//! * [`app_state`]: `AppState::with_scoped_pool` on an `epigraph_app`
//!   `ScopedPool`, the production shape (`db_pool` is that pool's own inner
//!   pool). The role-gap tests also install
//!   `viewer_fixture::admit_every_claims_update`, so row security admits the
//!   unstamped write and only the role rule can refuse.
//! * [`superuser_state`]: the same construction on the superuser harness,
//!   where no policy filters. The refusals that are the STATEMENT's own (its
//!   `{WRITABLE}` predicate) are proven on both. `ROL01` exempts a bypassing
//!   login by design, so it is measured on the application role only.

mod viewer_fixture;

use axum::extract::{Path, State};
use axum::response::IntoResponse;
use axum::{Extension, Json};
use epigraph_api::errors::ApiError;
use epigraph_api::middleware::bearer::{
    AuthContext, RequireScopeAdmin, RequireScopeWrite, ViewerExtractor,
};
use epigraph_api::middleware::ClientType;
use epigraph_api::routes::conventions::{forget_convention, share_skill, ShareSkillRequest};
use epigraph_api::routes::crud::{
    assign_unthemed, reassign_claim, AssignUnthemedRequest, ReassignClaimRequest,
};
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_core::{AgentId, Claim, TenancyDecl, TruthValue};
use epigraph_db::visibility::Viewer;
use epigraph_db::{ClaimRepository, ScopedPool, SessionGucMode};
use serde_json::Value;
use sqlx::PgPool;
use uuid::Uuid;
use viewer_fixture as fixture;

const DIM: usize = 1536;

/// The production state shape on the application role.
async fn app_state(pool: &PgPool) -> AppState {
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("epigraph_app ScopedPool");
    let state = AppState::with_scoped_pool(scoped, ApiConfig::default());
    let (user, privileged): (String, bool) = sqlx::query_as(
        "SELECT current_user::text, rolsuper OR rolbypassrls \
           FROM pg_roles WHERE rolname = current_user",
    )
    .fetch_one(&state.db_pool)
    .await
    .expect("role of the pool");
    assert_eq!(user, "epigraph_app", "PREMISE: the application role");
    assert!(!privileged, "PREMISE: subject to row security");
    state
}

/// The same state on the superuser harness: no policy filters anything.
async fn superuser_state(pool: &PgPool) -> AppState {
    AppState::with_scoped_pool(fixture::scoped_pool(pool).await, ApiConfig::default())
}

async fn viewer(pool: &PgPool, agent: Uuid) -> ViewerExtractor {
    ViewerExtractor(Viewer::resolve(pool, agent).await.expect("resolve"))
}

/// The admin principal a bearer token would carry. A direct handler call
/// stands in for the middleware, so it supplies the scope the route checks.
fn auth(agent: Uuid) -> AuthContext {
    AuthContext {
        client_id: Uuid::new_v4(),
        agent_id: Some(agent),
        owner_id: Some(agent),
        client_type: ClientType::Service,
        scopes: vec!["claims:write".to_string(), "claims:admin".to_string()],
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    }
}

/// `(status, rendered body)` of a refusal.
async fn rendered(e: ApiError) -> (u16, String) {
    use http_body_util::BodyExt;
    let resp = e.into_response();
    let status = resp.status().as_u16();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

fn axis(i: usize) -> String {
    let mut v = vec![0.0_f32; DIM];
    v[i] = 1.0;
    format!(
        "[{}]",
        v.iter().map(f32::to_string).collect::<Vec<_>>().join(",")
    )
}

async fn theme(pool: &PgPool, label: &str, at: usize) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO claim_themes (label, centroid) VALUES ($1, $2::vector) RETURNING id",
    )
    .bind(label)
    .bind(axis(at))
    .fetch_one(pool)
    .await
    .expect("seed theme")
}

/// A public claim authored by `author` and owned by `group`, embedded on axis
/// 3, at truth 0.8.
async fn public_claim(pool: &PgPool, author: Uuid, group: Uuid, content: &str) -> Uuid {
    let id = fixture::seed_public_claim(pool, author, content).await;
    sqlx::query("UPDATE claims SET owner_group_id = $2, truth_value = 0.8 WHERE id = $1")
        .bind(id)
        .bind(group)
        .execute(pool)
        .await
        .expect("own the claim");
    fixture::set_claim_embedding(pool, id, &axis(3)).await;
    let (visibility, owner): (String, Uuid) =
        sqlx::query_as("SELECT visibility::text, owner_group_id FROM claims WHERE id = $1")
            .bind(id)
            .fetch_one(pool)
            .await
            .expect("tenancy");
    assert_eq!(
        (visibility.as_str(), owner),
        ("public", group),
        "FIXTURE: a public claim owned by the group"
    );
    id
}

async fn theme_of(pool: &PgPool, claim: Uuid) -> Option<Uuid> {
    sqlx::query_scalar("SELECT theme_id FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("theme_id")
}

async fn set_theme(pool: &PgPool, claim: Uuid, to: Uuid) {
    sqlx::query("UPDATE claims SET theme_id = $2 WHERE id = $1")
        .bind(claim)
        .bind(to)
        .execute(pool)
        .await
        .expect("set theme");
}

async fn reassign(
    pool: &PgPool,
    state: &AppState,
    who: Uuid,
    claim: Uuid,
    execute: bool,
) -> Result<Value, ApiError> {
    reassign_claim(
        viewer(pool, who).await,
        State(state.clone()),
        RequireScopeAdmin(auth(who)),
        Json(ReassignClaimRequest {
            claim_id: claim,
            execute,
            improvement_threshold: None,
            outlier_distance: None,
            alt_distance_cap: None,
        }),
    )
    .await
    .map(|Json(v)| v)
}

async fn assign(pool: &PgPool, state: &AppState, who: Uuid) -> Result<Value, ApiError> {
    assign_in_batches(pool, state, who, None).await
}

async fn assign_in_batches(
    pool: &PgPool,
    state: &AppState,
    who: Uuid,
    batch_size: Option<i64>,
) -> Result<Value, ApiError> {
    assign_unthemed(
        viewer(pool, who).await,
        State(state.clone()),
        Some(Extension(auth(who))),
        Json(AssignUnthemedRequest { batch_size }),
    )
    .await
    .map(|Json(v)| v)
}

// ───────────────────────── POST /api/v1/themes/reassign ─────────────────────

/// The role-holder rule reaches the reassignment. Verified to fail before: the
/// unstamped UPDATE landed (`executed: true`, the theme moved) for an agent
/// that may write nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn a_role_gap_agents_theme_reassignment_is_refused_rol01(pool: PgPool) {
    let gap = fixture::role_gap(&pool, "own16-reassign").await;
    let claim = public_claim(&pool, gap.human, gap.group, "own16 gap reassign").await;
    let near = theme(&pool, "own16 near", 3).await;
    fixture::admit_every_claims_update(&pool).await;
    let state = app_state(&pool).await;

    let e = reassign(&pool, &state, gap.agent, claim, true)
        .await
        .expect_err("an agent of an unheld role may not move a claim's theme");
    let (status, body) = rendered(e).await;
    assert_eq!(status, 403, "{body}");
    assert!(body.contains("ROL01"), "the code is named: {body}");
    assert_eq!(theme_of(&pool, claim).await, None, "nothing written");

    gap.close(&pool).await;
    let out = reassign(&pool, &state, gap.agent, claim, true)
        .await
        .unwrap_or_else(|e| panic!("CONTROL: the role is held now: {e:?}"));
    assert_eq!(out["executed"], true, "CONTROL: {out}");
    assert_eq!(theme_of(&pool, claim).await, Some(near), "CONTROL");
}

/// A writer reassigns (and unthemes) its own group-private claim, on the
/// application role; the dry run writes nothing. Verified to fail before: the
/// unstamped reads could not see the claim ("claim has no embedding").
#[sqlx::test(migrations = "../../migrations")]
async fn a_writer_reassigns_and_unthemes_its_private_claim(pool: PgPool) {
    let (w, g) = fixture::seed_agent_with_group(&pool, "own16-writer").await;
    let claim = fixture::seed_group_claim(&pool, w, g, "own16 private").await;
    fixture::set_claim_embedding(&pool, claim, &axis(3)).await;
    let near = theme(&pool, "own16 near", 3).await;
    let state = app_state(&pool).await;

    let dry = reassign(&pool, &state, w, claim, false).await.expect("dry");
    assert_eq!(
        (&dry["action"], &dry["executed"]),
        (&Value::from("reassigned"), &Value::from(false)),
        "{dry}"
    );
    assert_eq!(
        theme_of(&pool, claim).await,
        None,
        "the dry run writes nothing"
    );

    let out = reassign(&pool, &state, w, claim, true).await.expect("move");
    assert_eq!(out["executed"], true, "{out}");
    assert_eq!(theme_of(&pool, claim).await, Some(near));

    // Far from every theme: the claim is unthemed.
    sqlx::query("UPDATE claim_themes SET centroid = $2::vector WHERE id = $1")
        .bind(near)
        .bind(axis(7))
        .execute(&pool)
        .await
        .expect("move the centroid away");
    let out = reassign(&pool, &state, w, claim, true)
        .await
        .expect("untheme");
    assert_eq!(out["action"], "unthemed", "{out}");
    assert_eq!(theme_of(&pool, claim).await, None, "unthemed");
}

/// Another group's public claim is refused 403 by both writes (assign and
/// unassign), on the application role AND the superuser harness, so the
/// refusal is the statement's and never the login's. Verified to fail before:
/// 500 on the application role, `executed: true` on the superuser one.
/// Mutation caught: the `{WRITABLE:c}` predicate dropped from either
/// statement.
#[sqlx::test(migrations = "../../migrations")]
async fn a_foreign_public_claims_theme_is_refused_on_both_roles(pool: PgPool) {
    let (caller, _) = fixture::seed_agent_with_group(&pool, "own16-caller").await;
    let (author, ag) = fixture::seed_agent_with_group(&pool, "own16-author").await;
    let far = theme(&pool, "own16 far", 7).await;
    let near = theme(&pool, "own16 near", 3).await;
    let to_move = public_claim(&pool, author, ag, "own16 foreign move").await;
    set_theme(&pool, to_move, far).await;

    for (role, state) in [
        ("app", app_state(&pool).await),
        ("superuser", superuser_state(&pool).await),
    ] {
        let e = reassign(&pool, &state, caller, to_move, true)
            .await
            .expect_err("a non-writer may not move the theme");
        let (status, body) = rendered(e).await;
        assert_eq!(status, 403, "{role}: {body}");
        assert_eq!(theme_of(&pool, to_move).await, Some(far), "{role}");
    }

    sqlx::query("DELETE FROM claim_themes WHERE id = $1")
        .bind(near)
        .execute(&pool)
        .await
        .expect("no better theme: the outlier is unthemed");
    for (role, state) in [
        ("app", app_state(&pool).await),
        ("superuser", superuser_state(&pool).await),
    ] {
        let dry = reassign(&pool, &state, caller, to_move, false)
            .await
            .expect("dry");
        assert_eq!(dry["action"], "unthemed", "PREMISE: {role}: {dry}");
        let e = reassign(&pool, &state, caller, to_move, true)
            .await
            .expect_err("a non-writer may not untheme");
        let (status, body) = rendered(e).await;
        assert_eq!(status, 403, "{role}: {body}");
        assert_eq!(theme_of(&pool, to_move).await, Some(far), "{role}");
    }
}

// ───────────────────── POST /api/v1/themes/assign-unthemed ──────────────────

/// The role-holder rule reaches the batch assignment. Verified to fail before:
/// the unstamped batch landed (`assigned: 1`).
#[sqlx::test(migrations = "../../migrations")]
async fn a_role_gap_agents_batch_assignment_is_refused_rol01(pool: PgPool) {
    let gap = fixture::role_gap(&pool, "own16-assign").await;
    let claim = public_claim(&pool, gap.human, gap.group, "own16 gap assign").await;
    let near = theme(&pool, "own16 near", 3).await;
    fixture::admit_every_claims_update(&pool).await;
    let state = app_state(&pool).await;

    let e = assign(&pool, &state, gap.agent)
        .await
        .expect_err("an agent of an unheld role may assign nothing");
    let (status, body) = rendered(e).await;
    assert_eq!(status, 403, "{body}");
    assert!(body.contains("ROL01"), "the code is named: {body}");
    assert_eq!(theme_of(&pool, claim).await, None, "nothing written");

    gap.close(&pool).await;
    let out = assign(&pool, &state, gap.agent)
        .await
        .unwrap_or_else(|e| panic!("CONTROL: the role is held now: {e:?}"));
    assert_eq!(out["assigned"], 1, "CONTROL: {out}");
    assert_eq!(theme_of(&pool, claim).await, Some(near), "CONTROL");
}

/// A writer's own claims, public and group-private, are assigned on a clean
/// migrate, and the write is committed. Verified to fail before: the
/// unstamped batch was refused `42501` on the caller's own public claim.
#[sqlx::test(migrations = "../../migrations")]
async fn a_writers_own_unthemed_claims_are_assigned(pool: PgPool) {
    let (w, g) = fixture::seed_agent_with_group(&pool, "own16-writer").await;
    let public = public_claim(&pool, w, g, "own16 own public").await;
    let private = fixture::seed_group_claim(&pool, w, g, "own16 own private").await;
    fixture::set_claim_embedding(&pool, private, &axis(3)).await;
    let near = theme(&pool, "own16 near", 3).await;

    let out = assign(&pool, &app_state(&pool).await, w)
        .await
        .unwrap_or_else(|e| panic!("a writer assigns its own claims: {e:?}"));
    assert_eq!(out["assigned"], 2, "{out}");
    for claim in [public, private] {
        assert_eq!(theme_of(&pool, claim).await, Some(near));
    }
}

/// Each batch commits by itself: a batch the database refuses leaves the
/// batches before it assigned, as the 403's text promises. Mutation caught:
/// one transaction for the whole loop, which rolls the first batch back while
/// the answer still says it stays assigned.
#[sqlx::test(migrations = "../../migrations")]
async fn a_refused_batch_keeps_the_batches_before_it(pool: PgPool) {
    let (w, g) = fixture::seed_agent_with_group(&pool, "own16-writer").await;
    let (author, ag) = fixture::seed_agent_with_group(&pool, "own16-author").await;
    // The batch reads with a LIMIT and no ORDER BY. The caller's claim is
    // written in full before the foreign one exists, so the scan meets it
    // first; the count asserted below fails loudly if that ever changes.
    let own = public_claim(&pool, w, g, "own16 own first batch").await;
    let foreign = public_claim(&pool, author, ag, "own16 foreign second batch").await;
    let near = theme(&pool, "own16 near", 3).await;

    let e = assign_in_batches(&pool, &app_state(&pool).await, w, Some(1))
        .await
        .expect_err("the batch holding the foreign claim is refused");
    let (status, body) = rendered(e).await;
    assert_eq!(status, 403, "{body}");
    assert!(
        body.contains("1 claims were assigned by earlier batches"),
        "PREMISE: the caller's claim was its own, earlier batch: {body}"
    );
    assert_eq!(
        theme_of(&pool, own).await,
        Some(near),
        "the earlier batch is committed, as the answer says"
    );
    assert_eq!(theme_of(&pool, foreign).await, None, "the refused batch");
}

// ────────────────────── DELETE /api/v1/conventions/:id ──────────────────────

/// `(evidence rows, refutes edges, truth)`.
async fn footprint(pool: &PgPool, claim: Uuid) -> (i64, i64, f64) {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM evidence WHERE claim_id = $1), \
                (SELECT count(*) FROM edges WHERE target_id = $1 AND relationship = 'refutes'), \
                (SELECT truth_value FROM claims WHERE id = $1)",
    )
    .bind(claim)
    .fetch_one(pool)
    .await
    .expect("footprint")
}

/// The response as JSON, so the body a client sees is what is asserted.
async fn forget(
    pool: &PgPool,
    state: &AppState,
    who: Uuid,
    claim: Uuid,
) -> Result<Value, ApiError> {
    forget_convention(
        viewer(pool, who).await,
        State(state.clone()),
        Some(Extension(auth(who))),
        Path(claim),
    )
    .await
    .map(|Json(v)| serde_json::to_value(v).expect("serializes"))
}

/// A writer of a PUBLIC convention's owner group forgets it on the application
/// role: one evidence row, one `refutes` edge, a lower truth, in one write.
/// Verified to fail before: the truth update ran unstamped after the commit,
/// was refused `42501`, and the forget answered 500 over evidence it had
/// already committed.
#[sqlx::test(migrations = "../../migrations")]
async fn a_writer_forgets_a_public_convention(pool: PgPool) {
    let (w, g) = fixture::seed_agent_with_group(&pool, "own16-writer").await;
    let convention = public_claim(&pool, w, g, "own16 own convention").await;
    let out = forget(&pool, &app_state(&pool).await, w, convention)
        .await
        .unwrap_or_else(|e| panic!("a writer forgets a public convention: {e:?}"));
    let (evidence, refutes, truth) = footprint(&pool, convention).await;
    assert_eq!((evidence, refutes), (1, 1));
    assert!(truth < 0.8, "the truth falls: {truth}");
    assert_eq!(out["truth_written"], true, "{out}");
    assert!(
        (out["truth_value"].as_f64().expect("truth") - truth).abs() < 1e-9,
        "the answer is the stored truth: {out}"
    );
}

/// A caller that does not write a PUBLIC convention's owner group attaches its
/// refuting evidence (migration 114's rule for a foreign public claim) and
/// leaves the owner's truth alone, and the answer says so. On both roles.
/// Verified to fail before: an error over committed evidence on the
/// application role; the owner's truth overwritten on the superuser harness.
/// Mutation caught: the owner-group check on the truth write removed.
#[sqlx::test(migrations = "../../migrations")]
async fn a_non_writers_forget_leaves_a_public_conventions_truth(pool: PgPool) {
    let (caller, _) = fixture::seed_agent_with_group(&pool, "own16-caller").await;
    let (author, ag) = fixture::seed_agent_with_group(&pool, "own16-author").await;
    for (role, state) in [
        ("app", app_state(&pool).await),
        ("superuser", superuser_state(&pool).await),
    ] {
        let convention = public_claim(&pool, author, ag, &format!("own16 foreign {role}")).await;
        let out = forget(&pool, &state, caller, convention)
            .await
            .unwrap_or_else(|e| panic!("{role}: the evidence attaches: {e:?}"));
        assert_eq!(footprint(&pool, convention).await, (1, 1, 0.8), "{role}");
        assert_eq!(out["truth_written"], false, "{role}: {out}");
        assert_eq!(
            out["truth_value"], 0.8,
            "{role}: the unchanged truth: {out}"
        );
    }
}

// ─────────────────────── POST /api/v1/skills/share: NOT stamped ──────────────

/// KNOWN REMAINING, pinned so a change is visible: `share_skill` still inserts
/// its copy on the unstamped pool, as the system agent, into that agent's
/// group. On the application role the database refuses the claim INSERT
/// (`42501`) and no claim is written, so this path is broken there but cannot
/// rewrite anyone's claim. The refused call is not free of writes: the system
/// agent and its personal group, minted by earlier autocommitted statements,
/// stay behind.
/// (`writer_owned_edges_http.rs` is the control: the same call succeeds where
/// the raw pool is privileged.)
/// Which principal authors a shared copy, and which group owns it, is not
/// ruled. Convert this test when it is.
#[sqlx::test(migrations = "../../migrations")]
async fn share_skill_is_refused_on_the_application_role(pool: PgPool) {
    let (w, g) = fixture::seed_agent_with_group(&pool, "own16-writer").await;
    let workflow = public_claim(&pool, w, g, "own16 shared workflow").await;
    let claims = || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM claims")
            .fetch_one(&pool)
            .await
            .expect("count")
    };
    let before = claims().await;
    let state = app_state(&pool).await;
    let e = share_skill(
        RequireScopeWrite(auth(w)),
        viewer(&pool, w).await,
        State(state.clone()),
        Json(ShareSkillRequest {
            workflow_id: workflow,
        }),
    )
    .await
    .expect_err(
        "share_skill now succeeds on the application role: if its writes are stamped, assert \
         the copy's author and owner here",
    );
    let (status, body) = rendered(e).await;
    assert_eq!(status, 500, "the database's refusal, not a gate's: {body}");
    assert_eq!(claims().await, before, "no claim is written");

    // The cause. The handler got past the agent lookup and the group mint...
    let key = [0u8; 32];
    let (system, group): (Uuid, Uuid) = sqlx::query_as(
        "SELECT a.id, g.id FROM agents a \
           JOIN groups g ON g.did_key = 'did:epigraph:personal:' || a.id::text \
          WHERE a.public_key = $1",
    )
    .bind(key.as_slice())
    .fetch_one(&pool)
    .await
    .expect("the refused call left the system agent and its personal group");
    // ...and its next statement, the same claim INSERT, is what row security
    // refuses.
    let copy = Claim::new(
        "own16 shared workflow".to_string(),
        AgentId::from_uuid(system),
        key,
        TruthValue::clamped(0.8),
    );
    let refused = ClaimRepository::create(&state.db_pool, &copy, TenancyDecl::public(group))
        .await
        .expect_err("an unstamped claim INSERT is refused on the application role");
    assert!(
        epigraph_api::errors::db_is_insufficient_privilege(&refused)
            && format!("{refused:?}").contains("table \\\"claims\\\""),
        "row security on claims, not something earlier: {refused:?}"
    );
}
