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
//! theme and convention tests measure is migration 166's role-holder rule: an agent attached to a
//! role nobody holds may write nothing (`ROL01`), and the rule reads the
//! STAMPED principal, so it cannot refuse a session that names none.
//!
//! `POST /api/v1/skills/share` inserted its copy there too, as a system agent;
//! its section says what the copy is now.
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

mod common;
mod viewer_fixture;

use axum::extract::{Path, State};
use axum::response::IntoResponse;
use axum::{Extension, Json};
use epigraph_api::errors::ApiError;
use epigraph_api::middleware::bearer::{
    AuthContext, RequireScopeAdmin, RequireScopeWrite, ViewerExtractor,
};
use epigraph_api::middleware::ClientType;
use epigraph_api::routes::conventions::{
    forget_convention, share_skill, ShareSkillRequest, ShareSkillResponse,
};
use epigraph_api::routes::crud::{
    assign_unthemed, reassign_claim, AssignUnthemedRequest, ReassignClaimRequest,
};
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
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
    let state = AppState::with_scoped_pool(scoped, ApiConfig::default()).with_dev_jwt_fallback();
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
        .with_dev_jwt_fallback()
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
    // A batch takes the lowest ids first, and a seeded id is random, so seed
    // pairs until the caller's claim is the lower one. A discarded pair loses
    // its embeddings, which takes it out of the batches.
    let mut attempt = 0;
    let (own, foreign) = loop {
        attempt += 1;
        assert!(attempt <= 64, "FIXTURE: no pair in id order after 64 tries");
        let own = public_claim(&pool, w, g, &format!("own16 own {attempt}")).await;
        let foreign = public_claim(&pool, author, ag, &format!("own16 foreign {attempt}")).await;
        if own < foreign {
            break (own, foreign);
        }
        sqlx::query("UPDATE claims SET embedding = NULL WHERE id = ANY($1)")
            .bind(vec![own, foreign])
            .execute(&pool)
            .await
            .expect("take the discarded pair out of the batches");
    };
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

// ───────────────────────── POST /api/v1/skills/share ────────────────────────
//
// Teams own, writers get credit: the sharer authors the copy, the target team
// owns it. On the old handler (the copy inserted on the raw pool, as a zero-key
// system agent, into that agent's group) no share lands on the application role
// (500), and on a privileged pool no team is asked for and none owns the copy.

const SKILL: &str = "own16 shared workflow";

/// A public claim labelled `workflow`, with the content hash production stores,
/// which is the one the copy will have: a deduplicating insert would answer
/// with this claim.
async fn workflow(pool: &PgPool, author: Uuid, group: Uuid) -> Uuid {
    let id = public_claim(pool, author, group, SKILL).await;
    label(pool, id, "workflow").await;
    sqlx::query("UPDATE claims SET content_hash = $2 WHERE id = $1")
        .bind(id)
        .bind(epigraph_crypto::ContentHasher::hash(SKILL.as_bytes()).as_slice())
        .execute(pool)
        .await
        .expect("real content hash");
    id
}

/// Make `label` the claim's only label.
async fn label(pool: &PgPool, claim: Uuid, label: &str) {
    sqlx::query("UPDATE claims SET labels = ARRAY[$2] WHERE id = $1")
        .bind(claim)
        .bind(label)
        .execute(pool)
        .await
        .expect("label");
}

/// Retire the claim. A retired row holds no vector (`chk_deprecated_no_embedding`).
async fn retire(pool: &PgPool, claim: Uuid) {
    sqlx::query("UPDATE claims SET is_current = false, embedding = NULL WHERE id = $1")
        .bind(claim)
        .execute(pool)
        .await
        .expect("retire");
}

/// A team with `members`. Its `did_key` is outside the group verbs' namespace,
/// where a plain agent's membership would lapse (the writer here is an agent
/// with a membership of its own).
async fn team(pool: &PgPool, name: &str, members: &[(Uuid, &str)]) -> Uuid {
    let team = Uuid::new_v4();
    let key: Vec<u8> = team.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO groups (id, display_name, did_key, public_key, kind) \
         VALUES ($1, $2, 'did:epigraph:test-team:' || $1::text, $3, 'team')",
    )
    .bind(team)
    .bind(name)
    .bind(&key)
    .execute(pool)
    .await
    .expect("team");
    for (agent, role) in members {
        sqlx::query(
            "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
             VALUES ($1, $2, ''::bytea, 0, $3)",
        )
        .bind(team)
        .bind(agent)
        .bind(role)
        .execute(pool)
        .await
        .expect("team member");
    }
    team
}

async fn share(
    pool: &PgPool,
    state: &AppState,
    who: Uuid,
    workflow_id: Uuid,
    group_id: Option<Uuid>,
) -> Result<ShareSkillResponse, ApiError> {
    share_skill(
        RequireScopeWrite(auth(who)),
        viewer(pool, who).await,
        State(state.clone()),
        Json(ShareSkillRequest {
            workflow_id,
            group_id,
        }),
    )
    .await
    .map(|(status, Json(r))| {
        assert_eq!(status.as_u16(), 201);
        r
    })
}

/// `(claims, edges, agents)`: a refused share leaves all three as they were.
async fn rows(pool: &PgPool) -> (i64, i64, i64) {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM claims), (SELECT count(*) FROM edges), \
                (SELECT count(*) FROM agents)",
    )
    .fetch_one(pool)
    .await
    .expect("counts")
}

/// The status and body of a refused share that must write nothing.
async fn refused_share(
    pool: &PgPool,
    state: &AppState,
    who: Uuid,
    workflow_id: Uuid,
    group_id: Option<Uuid>,
) -> (u16, String) {
    let before = rows(pool).await;
    let e = share(pool, state, who, workflow_id, group_id)
        .await
        .expect_err("the share must be refused");
    assert_eq!(rows(pool).await, before, "a refused share writes nothing");
    rendered(e).await
}

/// `(author, owner, visibility, current, truth, labels)` of a claim.
type Copy = (Uuid, Uuid, String, bool, f64, Vec<String>);

async fn copy_row(pool: &PgPool, id: Uuid) -> Copy {
    sqlx::query_as(
        "SELECT agent_id, owner_group_id, visibility::text, is_current, truth_value, labels \
           FROM claims WHERE id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .expect("the copy exists")
}

/// The shared copy is the SHARER's claim, owned by the TEAM, and the original
/// is untouched. The second round shares the sharer's OWN workflow, whose
/// `(content, author)` the copy repeats exactly.
#[sqlx::test(migrations = "../../migrations")]
async fn a_shared_copy_is_authored_by_the_sharer_and_owned_by_the_team(pool: PgPool) {
    let state = app_state(&pool).await;
    let (author, author_group) = fixture::seed_agent_with_group(&pool, "own16-author").await;
    let original = workflow(&pool, author, author_group).await;
    let original_before = copy_row(&pool, original).await;
    let (sharer, _) = fixture::seed_agent_with_group(&pool, "own16-sharer").await;

    for (who, name) in [(sharer, "own16 team one"), (author, "own16 team two")] {
        let t = team(&pool, name, &[(who, "writer")]).await;
        let agents_before = rows(&pool).await.2;
        let shared = share(&pool, &state, who, original, Some(t))
            .await
            .unwrap_or_else(|e| panic!("{name}: a team writer shares: {e:?}"));
        assert_eq!(
            shared.owner_group_id, t,
            "{name}: the answer names the owner"
        );
        assert_ne!(shared.shared_claim_id, original, "{name}: a new claim");
        let mut copy = copy_row(&pool, shared.shared_claim_id).await;
        copy.5.sort();
        let labels = ["global", "shared", "workflow"].map(String::from).to_vec();
        assert_eq!(
            copy,
            (who, t, "public".to_string(), true, 0.8, labels),
            "{name}: author = sharer, owner = team"
        );
        let edges: Vec<(Uuid, Uuid, String)> = sqlx::query_as(
            "SELECT source_id, target_id, relationship FROM edges \
              WHERE source_id = $1 OR target_id = $1 ORDER BY relationship",
        )
        .bind(shared.shared_claim_id)
        .fetch_all(&pool)
        .await
        .expect("edges");
        assert_eq!(
            edges,
            vec![
                (who, shared.shared_claim_id, "AUTHORED".to_string()),
                (shared.shared_claim_id, original, "SHARED_BY".to_string()),
            ],
            "{name}"
        );
        assert_eq!(
            rows(&pool).await.2,
            agents_before,
            "{name}: no agent minted"
        );
    }
    assert_eq!(copy_row(&pool, original).await, original_before);
}

/// A team the sharer may not write is refused, on the application role and on
/// a pool no policy filters (so the refusal is the handler's own too): a team
/// it only reads, one it is no member of, and its personal group, which is not
/// a team. The control: the same sharer, made a writer, shares.
#[sqlx::test(migrations = "../../migrations")]
async fn a_share_into_a_team_the_sharer_may_not_write_is_refused(pool: PgPool) {
    let (author, author_group) = fixture::seed_agent_with_group(&pool, "own16-author").await;
    let original = workflow(&pool, author, author_group).await;
    let (sharer, personal) = fixture::seed_agent_with_group(&pool, "own16-sharer").await;
    let read_only = team(&pool, "own16 read", &[(sharer, "reader")]).await;
    let foreign = team(&pool, "own16 foreign", &[]).await;
    let app = app_state(&pool).await;
    for (kind, state) in [("app", &app), ("superuser", &superuser_state(&pool).await)] {
        for (what, group) in [
            ("reader", read_only),
            ("outsider", foreign),
            ("personal", personal),
        ] {
            let (status, body) = refused_share(&pool, state, sharer, original, Some(group)).await;
            assert_eq!(status, 403, "{kind} {what}: {body}");
            assert!(
                body.contains("not a team you may write"),
                "{kind} {what}: {body}"
            );
        }
    }

    sqlx::query(
        "UPDATE group_memberships SET role = 'writer' WHERE group_id = $1 AND agent_id = $2",
    )
    .bind(read_only)
    .bind(sharer)
    .execute(&pool)
    .await
    .expect("promote");
    share(&pool, &app, sharer, original, Some(read_only))
        .await
        .expect("CONTROL: a writer of the team shares");
}

/// With no `group_id` the owner is the sharer's only team; with none, or with
/// two and no default, the share is refused (400), never sent home.
#[sqlx::test(migrations = "../../migrations")]
async fn a_share_naming_no_team_never_lands_in_the_personal_group(pool: PgPool) {
    let state = app_state(&pool).await;
    let (author, author_group) = fixture::seed_agent_with_group(&pool, "own16-author").await;
    let original = workflow(&pool, author, author_group).await;
    let (sharer, _) = fixture::seed_agent_with_group(&pool, "own16-sharer").await;

    let (status, body) = refused_share(&pool, &state, sharer, original, None).await;
    assert_eq!(status, 400, "no team: {body}");

    let only = team(&pool, "own16 only", &[(sharer, "writer")]).await;
    let shared = share(&pool, &state, sharer, original, None)
        .await
        .expect("the only team is implied");
    assert_eq!(copy_row(&pool, shared.shared_claim_id).await.1, only);

    team(&pool, "own16 second", &[(sharer, "writer")]).await;
    let (status, body) = refused_share(&pool, &state, sharer, original, None).await;
    assert_eq!(status, 400, "two teams, no default: {body}");
}

/// A private workflow is not published by sharing it, not even by a writer of
/// the group that owns it; one the caller cannot read is a 404.
#[sqlx::test(migrations = "../../migrations")]
async fn a_private_workflow_is_not_shared(pool: PgPool) {
    let (w, _) = fixture::seed_agent_with_group(&pool, "own16-writer").await;
    let t = team(&pool, "own16 private", &[(w, "writer")]).await;
    let private = fixture::seed_group_claim(&pool, w, t, "own16 private workflow").await;
    label(&pool, private, "workflow").await;
    let (z, _) = fixture::seed_agent_with_group(&pool, "own16-outsider").await;
    let z_team = team(&pool, "own16 outsider", &[(z, "writer")]).await;
    for (kind, state) in [
        ("app", app_state(&pool).await),
        ("superuser", superuser_state(&pool).await),
    ] {
        let (status, body) = refused_share(&pool, &state, w, private, Some(t)).await;
        assert_eq!(status, 403, "{kind}: {body}");
        assert!(body.contains("not public"), "{kind}: {body}");
        let (status, body) = refused_share(&pool, &state, z, private, Some(z_team)).await;
        assert_eq!(status, 404, "{kind}: {body}");
    }
}

/// A retired workflow is not brought back by sharing it, and a public claim
/// that is no workflow does not become a skill. The control: the same claim,
/// labelled, is shared.
#[sqlx::test(migrations = "../../migrations")]
async fn only_a_current_workflow_is_shared(pool: PgPool) {
    let (author, author_group) = fixture::seed_agent_with_group(&pool, "own16-author").await;
    let (sharer, _) = fixture::seed_agent_with_group(&pool, "own16-sharer").await;
    let t = team(&pool, "own16 current", &[(sharer, "writer")]).await;
    let retired = workflow(&pool, author, author_group).await;
    retire(&pool, retired).await;
    let fact = public_claim(&pool, author, author_group, "own16 just a fact").await;
    label(&pool, fact, "fact").await;
    let app = app_state(&pool).await;
    for (kind, state) in [("app", &app), ("superuser", &superuser_state(&pool).await)] {
        let (status, body) = refused_share(&pool, state, sharer, retired, Some(t)).await;
        assert_eq!(status, 409, "{kind}: {body}");
        assert!(body.contains("retired"), "{kind}: {body}");
        let (status, body) = refused_share(&pool, state, sharer, fact, Some(t)).await;
        assert_eq!(status, 404, "{kind}: {body}");
    }
    label(&pool, fact, "workflow").await;
    share(&pool, &app, sharer, fact, Some(t))
        .await
        .expect("CONTROL: labelled, it is shared");
}

/// Run `meanwhile` while a share of [`SKILL`] waits for the `(content, holder)`
/// dedup lock, which is after it read the original and before it wrote
/// anything; answers the share's outcome.
async fn share_interrupted(
    pool: &PgPool,
    state: &AppState,
    who: Uuid,
    workflow_id: Uuid,
    group: Uuid,
    holder: Uuid,
    meanwhile: impl std::future::Future<Output = ()>,
) -> Result<ShareSkillResponse, ApiError> {
    let mut lock = pool.begin().await.expect("begin");
    let hash = epigraph_crypto::ContentHasher::hash(SKILL.as_bytes());
    epigraph_db::ClaimRepository::lock_content_hash_agent(&mut lock, hash.as_slice(), holder)
        .await
        .expect("hold the lock");
    let interrupt = async {
        for _ in 0..400 {
            let waiting: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_locks l JOIN pg_database d ON d.oid = l.database \
                  WHERE l.locktype = 'advisory' AND NOT l.granted AND d.datname = current_database())",
            )
            .fetch_one(pool)
            .await
            .expect("pg_locks");
            if waiting {
                meanwhile.await;
                lock.commit().await.expect("release the lock");
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        false
    };
    let (out, waited) = tokio::join!(share(pool, state, who, workflow_id, Some(group)), interrupt);
    assert!(waited, "PREMISE: the share waits for the lock: {out:?}");
    out
}

/// A workflow that stops being shareable during the request is not shared: a
/// clear 409, and no part of the write is left (the copy, its labels and its
/// AUTHORED edge are already written when the refusal comes). Made private is
/// measured for a sharer who still reads it, where only the last check
/// refuses, and for one who no longer does, where the SHARED_BY edge does.
#[sqlx::test(migrations = "../../migrations")]
async fn a_workflow_that_changes_during_the_share_leaves_nothing_written(pool: PgPool) {
    let state = app_state(&pool).await;
    let (author, author_group) = fixture::seed_agent_with_group(&pool, "own16-author").await;
    let (sharer, _) = fixture::seed_agent_with_group(&pool, "own16-sharer").await;
    let t = team(&pool, "own16 target", &[(sharer, "writer")]).await;
    let source_team = team(&pool, "own16 source", &[(sharer, "writer")]).await;
    let private = "UPDATE claims SET visibility = 'group' WHERE id = $1";
    for (what, owner, change) in [
        ("private, still read", source_team, private),
        ("private, no longer read", author_group, private),
        (
            "retired",
            author_group,
            "UPDATE claims SET is_current = false, embedding = NULL WHERE id = $1",
        ),
        (
            "relabelled",
            author_group,
            "UPDATE claims SET labels = ARRAY['fact'] WHERE id = $1",
        ),
    ] {
        let original = workflow(&pool, author, owner).await;
        let before = rows(&pool).await;
        let change = async {
            let done = sqlx::query(change).bind(original).execute(&pool).await;
            assert_eq!(done.expect(what).rows_affected(), 1, "PREMISE: {what}");
        };
        let e = share_interrupted(&pool, &state, sharer, original, t, t, change)
            .await
            .expect_err(what);
        let (status, body) = rendered(e).await;
        assert_eq!(status, 409, "{what}: {body}");
        assert!(
            body.contains("changed while it was being shared"),
            "{what}: {body}"
        );
        assert_eq!(rows(&pool).await, before, "{what}: nothing is left");
    }
}

/// A create by the sharer that lands in the team first is seen: the share
/// waits for the create's own `(content, author)` lock, then answers 409.
#[sqlx::test(migrations = "../../migrations")]
async fn a_share_waits_for_the_sharers_own_create_of_the_same_content(pool: PgPool) {
    let state = app_state(&pool).await;
    let (author, author_group) = fixture::seed_agent_with_group(&pool, "own16-author").await;
    let original = workflow(&pool, author, author_group).await;
    let (sharer, _) = fixture::seed_agent_with_group(&pool, "own16-sharer").await;
    let t = team(&pool, "own16 race", &[(sharer, "writer")]).await;
    let created = async {
        workflow(&pool, sharer, t).await;
    };
    let e = share_interrupted(&pool, &state, sharer, original, t, sharer, created)
        .await
        .expect_err("the team owns this content now");
    let (status, body) = rendered(e).await;
    assert_eq!(status, 409, "{body}");
    assert!(body.contains("already owns this content"), "{body}");
}

/// A team joined after the request's groups were resolved is no team of the
/// transaction's stamp: the database refuses the copy, and the answer is a 403
/// that says so, not a 500.
#[sqlx::test(migrations = "../../migrations")]
async fn a_team_joined_after_the_viewer_was_resolved_is_a_403(pool: PgPool) {
    let state = app_state(&pool).await;
    let (author, author_group) = fixture::seed_agent_with_group(&pool, "own16-author").await;
    let original = workflow(&pool, author, author_group).await;
    let (sharer, _) = fixture::seed_agent_with_group(&pool, "own16-sharer").await;
    let stale = viewer(&pool, sharer).await;
    let t = team(&pool, "own16 joined late", &[(sharer, "writer")]).await;
    let before = rows(&pool).await;
    let e = share_skill(
        RequireScopeWrite(auth(sharer)),
        stale,
        State(state.clone()),
        Json(ShareSkillRequest {
            workflow_id: original,
            group_id: Some(t),
        }),
    )
    .await
    .expect_err("the stamp does not carry the team");
    let (status, body) = rendered(e).await;
    assert_eq!(status, 403, "{body}");
    assert!(body.contains("no write authority"), "{body}");
    assert_eq!(rows(&pool).await, before, "nothing written");
    share(&pool, &state, sharer, original, Some(t))
        .await
        .expect("CONTROL: the next request carries the team");
}

/// One team holds one current copy: a repeat, by any of its writers, is a 409,
/// and of two concurrent shares one lands. Another team still gets its own, and
/// a retired copy does not stand in the way of a new one.
#[sqlx::test(migrations = "../../migrations")]
async fn a_team_gets_one_copy_of_a_workflow(pool: PgPool) {
    let state = app_state(&pool).await;
    let (author, author_group) = fixture::seed_agent_with_group(&pool, "own16-author").await;
    let original = workflow(&pool, author, author_group).await;
    let (a, _) = fixture::seed_agent_with_group(&pool, "own16-a").await;
    let (b, _) = fixture::seed_agent_with_group(&pool, "own16-b").await;
    let members = [(a, "writer"), (b, "writer")];
    let t = team(&pool, "own16 once", &members).await;

    let (ra, rb) = tokio::join!(
        share(&pool, &state, a, original, Some(t)),
        share(&pool, &state, b, original, Some(t)),
    );
    let (won, lost) = match (ra, rb) {
        (Ok(won), Err(lost)) | (Err(lost), Ok(won)) => (won, lost),
        other => panic!("exactly one concurrent share lands: {other:?}"),
    };
    assert_eq!(rendered(lost).await.0, 409);

    for who in [a, b] {
        let (status, body) = refused_share(&pool, &state, who, original, Some(t)).await;
        assert_eq!(status, 409, "{body}");
        assert!(body.contains(&won.shared_claim_id.to_string()), "{body}");
    }
    let other = team(&pool, "own16 other", &members).await;
    share(&pool, &state, b, original, Some(other))
        .await
        .expect("CONTROL: another team gets its own copy");
    retire(&pool, won.shared_claim_id).await;
    share(&pool, &state, a, original, Some(t))
        .await
        .expect("the team holds no current copy now");
}

/// A team the sharer writes only through its live human: the copy is still the
/// AGENT's, and the team's. With the operator binding armed and the agent's
/// role unheld, the same share is refused and writes nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn an_operated_agent_shares_into_its_humans_team_only_while_its_role_is_held(pool: PgPool) {
    let (author, author_group) = fixture::seed_agent_with_group(&pool, "own16-author").await;
    let original = workflow(&pool, author, author_group).await;
    let gap = fixture::role_gap(&pool, "own16-share").await;
    let t = fixture::verb_team_group(&pool, "own16 human team", gap.human).await;
    let state = app_state(&pool).await;

    let (status, body) = refused_share(&pool, &state, gap.agent, original, Some(t)).await;
    assert_eq!(status, 403, "{body}");
    assert!(body.contains("ROL01"), "the code is named: {body}");

    gap.close(&pool).await;
    let shared = share(&pool, &state, gap.agent, original, Some(t))
        .await
        .expect("the role is held now");
    let copy = copy_row(&pool, shared.shared_claim_id).await;
    assert_eq!((copy.0, copy.1), (gap.agent, t));
}

/// One JSON request through the whole router (bearer middleware included), as
/// `agent`.
async fn send(state: &AppState, method: &str, uri: &str, agent: Uuid, body: Value) -> (u16, Value) {
    use http_body_util::BodyExt;
    use tower::ServiceExt;
    let token = common::mint_token_with_agent(&["claims:read", "claims:write"], agent);
    let request = axum::http::Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(axum::body::Body::from(body.to_string()))
        .expect("request");
    let resp = epigraph_api::routes::create_router(state.clone())
        .oneshot(request)
        .await
        .expect("response");
    let status = resp.status().as_u16();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let json = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| Value::from(String::from_utf8_lossy(&bytes).into_owned()));
    (status, json)
}

/// The server attests the copy with the API's key, over HTTP on the
/// application role: `GET /claims/:id/verify` reports it signed and valid, the
/// signer is the API's agent and the author stays the sharer. With no key
/// configured the same share stores an unsigned copy.
#[sqlx::test(migrations = "../../migrations")]
async fn a_shared_copy_is_attested_by_the_api_key_and_verifies(pool: PgPool) {
    use epigraph_api::edge_signer::{resolve_signer_agent, ApiEdgeSigner};
    let (author, author_group) = fixture::seed_agent_with_group(&pool, "own16-author").await;
    let original = workflow(&pool, author, author_group).await;
    let (sharer, _) = fixture::seed_agent_with_group(&pool, "own16-sharer").await;
    let signer = epigraph_crypto::AgentSigner::generate();
    let api = resolve_signer_agent(&pool, &signer)
        .await
        .expect("the API's signer agent");
    assert_ne!(api, sharer, "PREMISE: the signer is not the author");
    let unsigned = app_state(&pool).await;
    let signed = unsigned
        .clone()
        .with_edge_signer(Some(std::sync::Arc::new(ApiEdgeSigner::new(signer, api))));

    for (kind, state, signer_id) in [("key", &signed, Some(api)), ("no key", &unsigned, None)] {
        let t = team(&pool, &format!("own16 {kind}"), &[(sharer, "writer")]).await;
        let (status, shared) = send(
            state,
            "POST",
            "/api/v1/skills/share",
            sharer,
            serde_json::json!({"workflow_id": original, "group_id": t}),
        )
        .await;
        assert_eq!(status, 201, "{kind}: {shared}");
        let copy: Uuid = shared["shared_claim_id"]
            .as_str()
            .and_then(|s| s.parse().ok())
            .unwrap_or_else(|| panic!("{kind}: a claim id: {shared}"));
        let stored: (Uuid, Uuid, Option<Uuid>) =
            sqlx::query_as("SELECT agent_id, owner_group_id, signer_id FROM claims WHERE id = $1")
                .bind(copy)
                .fetch_one(&pool)
                .await
                .expect("the copy");
        assert_eq!(stored, (sharer, t, signer_id), "{kind}");

        let uri = format!("/api/v1/claims/{copy}/verify");
        let (status, report) = send(state, "GET", &uri, sharer, Value::Null).await;
        assert_eq!(status, 200, "{kind}: {report}");
        let is_signed = signer_id.is_some();
        assert_eq!(report["signed"], is_signed, "{kind}: {report}");
        assert_eq!(report["signature_valid"], is_signed, "{kind}: {report}");
        assert_eq!(report["hash_matches"], true, "{kind}: {report}");
        assert_eq!(
            report["key_bound"], false,
            "{kind}: the server's key is not the author's: {report}"
        );
    }
}

/// Put `claim` in the review state `state` (migration 417), as a stage or a
/// decision leaves it.
async fn set_review_state(pool: &PgPool, claim: Uuid, state: &str) {
    sqlx::raw_sql(&format!(
        "SET session_replication_role = replica; \
         UPDATE claims SET candidate_state = '{state}', \
                candidate_decided_by = CASE WHEN '{state}' = 'rejected' THEN agent_id END, \
                candidate_decided_at = CASE WHEN '{state}' = 'rejected' THEN now() END, \
                candidate_reason = CASE WHEN '{state}' = 'rejected' THEN 'no' END \
          WHERE id = '{claim}'; \
         RESET session_replication_role;"
    ))
    .execute(pool)
    .await
    .expect("set the review state");
}

/// A workflow that waits for review, or was rejected, is not shared: the copy
/// would be a committed claim. Refused with 409 and nothing written. The
/// control: the same workflow, committed, is shared.
#[sqlx::test(migrations = "../../migrations")]
async fn only_a_committed_workflow_is_shared(pool: PgPool) {
    let (author, author_group) = fixture::seed_agent_with_group(&pool, "own16-author").await;
    let (sharer, _) = fixture::seed_agent_with_group(&pool, "own16-sharer").await;
    let t = team(&pool, "own16 review", &[(sharer, "writer")]).await;
    let original = workflow(&pool, author, author_group).await;
    let app = app_state(&pool).await;
    for review in ["candidate", "rejected"] {
        set_review_state(&pool, original, review).await;
        for (kind, state) in [("app", &app), ("superuser", &superuser_state(&pool).await)] {
            let (status, body) = refused_share(&pool, state, sharer, original, Some(t)).await;
            assert_eq!(status, 409, "{review}, {kind}: {body}");
            assert!(body.contains("not committed"), "{review}, {kind}: {body}");
        }
    }
    set_review_state(&pool, original, "committed").await;
    share(&pool, &app, sharer, original, Some(t))
        .await
        .expect("CONTROL: committed, it is shared");
}
