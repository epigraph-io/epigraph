#![cfg(feature = "db")]
//! `GET /api/v1/claims/:id/belief/lensed` (backlog a4fc9750): a claim's
//! belief recomputed on read under a reader-selected lens (a frame and a
//! perspective), on the APPLICATION ROLE.
//!
//! * A lens changes the value: the same claim read under a perspective that
//!   distrusts one evidence type is served a different BetP than under a
//!   perspective with no opinion.
//! * The lensed value is folded only from BBAs whose every source the
//!   reader can read. A BBA citing evidence narrowed to a group
//!   moves the member's lensed value and never a stranger's or the public
//!   reader's.
//! * Read-only: no call writes the claim's stored `truth_value` or belief
//!   cache.
//! * A claim, frame or perspective the reader cannot see is 404, like an
//!   absent one, including one that exists but is narrowed to a group the
//!   reader is not in; an unknown perspective is never served as "no
//!   opinion".
//!
//! The handler reads only on `AppState::read_as` (a viewer-stamped
//! connection on `epigraph_app`), so row security applies to every read under
//! test, as on prod. The graph is seeded on the harness pool.

mod viewer_fixture;

use std::collections::HashMap;

use axum::extract::{Path, Query, State};
use axum::Json;
use epigraph_api::errors::ApiError;
use epigraph_api::middleware::bearer::ViewerExtractor;
use epigraph_api::routes::belief::{get_lensed_belief, LensedBeliefQuery, LensedBeliefResponse};
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use sqlx::PgPool;
use uuid::Uuid;
use viewer_fixture::{
    database_url_for, public_viewer, seed_agent_with_group, seed_evidence, seed_group_claim,
    seed_public_claim,
};

async fn app_role_state(pool: &PgPool) -> AppState {
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(pool)
            .await
            .expect("read epigraph_app");
    assert!(!bypassrls, "PREMISE: epigraph_app is held to row security");
    let url = database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let mut state = AppState::with_db(pool.clone(), ApiConfig::default());
    state.scoped = Some(scoped);
    state
}

async fn frame(pool: &PgPool, name: &str) -> Uuid {
    epigraph_db::FrameRepository::create(pool, name, None, &["h0".to_string(), "h1".to_string()])
        .await
        .expect("frame")
        .id
}

/// A perspective whose source-reliability map is `reliability` (empty: no
/// opinion).
async fn perspective(pool: &PgPool, name: &str, reliability: &[(&str, f64)]) -> Uuid {
    let p =
        epigraph_db::PerspectiveRepository::create(pool, name, None, None, None, &[], None, None)
            .await
            .expect("perspective")
            .id;
    if !reliability.is_empty() {
        let map: HashMap<String, f64> = reliability
            .iter()
            .map(|(k, v)| ((*k).to_string(), *v))
            .collect();
        epigraph_db::PerspectiveRepository::set_source_reliability(pool, p, &map)
            .await
            .expect("source reliability");
    }
    p
}

/// A stored `discount` BBA of evidence type `evidence_type`: `t` on h0.
async fn bba(
    pool: &PgPool,
    claim: Uuid,
    frame: Uuid,
    agent: Uuid,
    evidence: Option<Uuid>,
    evidence_type: &str,
    t: f64,
) {
    epigraph_db::MassFunctionRepository::store_for_evidence(
        pool,
        claim,
        frame,
        Some(agent),
        evidence,
        &serde_json::json!({"0": t, "0,1": 1.0 - t}),
        None,
        Some("discount"),
        None,
        Some(evidence_type),
        "unknown",
        evidence,
    )
    .await
    .expect("store a BBA");
}

/// Evidence on `claim` narrowed to `group` (the shape `hide-evidence` leaves).
async fn narrowed_evidence(pool: &PgPool, claim: Uuid, group: Uuid, owner: Uuid) -> Uuid {
    let ev = seed_evidence(pool, claim, "document").await;
    sqlx::query(
        "INSERT INTO evidence_visibility_pins (evidence_id, pinned_by, reason) \
         VALUES ($1, $2, 'test: hidden')",
    )
    .bind(ev)
    .bind(owner)
    .execute(pool)
    .await
    .expect("pin the hidden evidence");
    sqlx::query("UPDATE evidence SET visibility = 'group', owner_group_id = $2 WHERE id = $1")
        .bind(ev)
        .bind(group)
        .execute(pool)
        .await
        .expect("narrow the evidence");
    ev
}

async fn viewer_of(pool: &PgPool, caller: Option<Uuid>) -> Viewer {
    match caller {
        Some(agent) => Viewer::resolve(pool, agent).await.expect("viewer"),
        None => public_viewer(pool).await,
    }
}

async fn lensed(
    state: &AppState,
    pool: &PgPool,
    caller: Option<Uuid>,
    claim: Uuid,
    frame_id: Uuid,
    perspective_id: Uuid,
) -> Result<LensedBeliefResponse, ApiError> {
    let viewer = viewer_of(pool, caller).await;
    get_lensed_belief(
        ViewerExtractor(viewer),
        State(state.clone()),
        Path(claim),
        Query(LensedBeliefQuery {
            frame_id,
            perspective_id,
        }),
    )
    .await
    .map(|Json(out)| out)
}

async fn served(
    state: &AppState,
    pool: &PgPool,
    caller: Option<Uuid>,
    claim: Uuid,
    frame_id: Uuid,
    perspective_id: Uuid,
) -> (f64, f64, f64) {
    let out = lensed(state, pool, caller, claim, frame_id, perspective_id)
        .await
        .unwrap_or_else(|e| panic!("get_lensed_belief failed for {caller:?}: {e:?}"));
    assert_eq!(
        (out.claim_id, out.frame_id, out.perspective_id),
        (claim, frame_id, perspective_id)
    );
    (out.pignistic_prob, out.belief, out.plausibility)
}

fn close(a: (f64, f64, f64), b: (f64, f64, f64)) -> bool {
    (a.0 - b.0).abs() < 1e-9 && (a.1 - b.1).abs() < 1e-9 && (a.2 - b.2).abs() < 1e-9
}

/// The stored belief columns of `claim`: what a read must never write.
async fn stored(pool: &PgPool, claim: Uuid) -> String {
    sqlx::query_scalar(
        "SELECT concat_ws('|', truth_value, belief, plausibility, pignistic_prob, updated_at) \
           FROM claims WHERE id = $1",
    )
    .bind(claim)
    .fetch_one(pool)
    .await
    .expect("stored columns")
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_reader_lens_changes_the_value_and_folds_only_sources_the_reader_can_read(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (member, group) = seed_agent_with_group(&pool, "lens-member").await;
    let (stranger, _) = seed_agent_with_group(&pool, "lens-stranger").await;
    let (author, _) = seed_agent_with_group(&pool, "lens-author").await;
    let (witness, _) = seed_agent_with_group(&pool, "lens-witness").await;
    let frame = frame(&pool, "lensed_route").await;
    let neutral = perspective(&pool, "lens neutral", &[]).await;
    let sceptic = perspective(&pool, "lens sceptic", &[("testimonial", 0.0)]).await;
    let target = seed_public_claim(&pool, author, "lensed target").await;

    // Two public BBAs, by two agents: one empirical, one testimonial.
    bba(&pool, target, frame, author, None, "empirical", 0.6).await;
    bba(&pool, target, frame, witness, None, "testimonial", 0.9).await;
    let before = stored(&pool, target).await;

    // A lens changes the displayed value: the sceptic discounts the
    // testimonial BBA to nothing, the neutral lens has no opinion.
    let as_neutral = served(&state, &pool, Some(stranger), target, frame, neutral).await;
    let as_sceptic = served(&state, &pool, Some(stranger), target, frame, sceptic).await;
    assert!(
        as_sceptic.0 + 1e-3 < as_neutral.0,
        "the sceptic lens must lower BetP: {as_sceptic:?} vs {as_neutral:?}"
    );

    // A BBA citing evidence narrowed to the member's group (its row stays
    // public: it inherits the claim's tenancy). Empirical, which neither
    // lens discounts, so either lens would show it if it leaked.
    let hidden = narrowed_evidence(&pool, target, group, member).await;
    bba(
        &pool,
        target,
        frame,
        member,
        Some(hidden),
        "empirical",
        0.95,
    )
    .await;

    let mine = served(&state, &pool, Some(member), target, frame, neutral).await;
    assert!(
        mine.0 > as_neutral.0 + 1e-3 && mine.1 > as_neutral.1 + 1e-3,
        "PREMISE: the member's own lensed read folds its group's evidence: \
         {mine:?} vs {as_neutral:?}"
    );
    for caller in [Some(stranger), None] {
        for (lens, was) in [(neutral, as_neutral), (sceptic, as_sceptic)] {
            let theirs = served(&state, &pool, caller, target, frame, lens).await;
            assert!(
                close(theirs, was),
                "GET /belief/lensed served {caller:?} a value moved by evidence narrowed to a \
                 group it is not in: {was:?} -> {theirs:?}"
            );
        }
    }

    assert_eq!(
        stored(&pool, target).await,
        before,
        "a lensed read wrote the claim's stored truth_value or belief cache"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_unreadable_claim_frame_or_perspective_is_not_found(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (member, group) = seed_agent_with_group(&pool, "lens404-member").await;
    let (stranger, _) = seed_agent_with_group(&pool, "lens404-stranger").await;
    let frame = frame(&pool, "lensed_route_404").await;
    let lens = perspective(&pool, "lens404", &[]).await;
    let private = seed_group_claim(&pool, member, group, "lens404 private").await;
    bba(&pool, private, frame, member, None, "empirical", 0.7).await;

    assert!(
        lensed(&state, &pool, Some(member), private, frame, lens)
            .await
            .is_ok(),
        "PREMISE: the member reads its group's claim under the lens"
    );
    let missing = |r: Result<LensedBeliefResponse, ApiError>, entity: &str| match r {
        Err(ApiError::NotFound { entity: e, .. }) => e == entity,
        _ => false,
    };
    assert!(
        missing(
            lensed(&state, &pool, Some(stranger), private, frame, lens).await,
            "claim"
        ),
        "a stranger's lensed read of a group claim must be the same 404 as a missing claim"
    );
    assert!(missing(
        lensed(&state, &pool, Some(stranger), Uuid::new_v4(), frame, lens).await,
        "claim"
    ));
    assert!(missing(
        lensed(&state, &pool, Some(member), private, Uuid::new_v4(), lens).await,
        "frame"
    ));
    assert!(
        missing(
            lensed(&state, &pool, Some(member), private, frame, Uuid::new_v4()).await,
            "perspective"
        ),
        "an unknown perspective must not be served as the unlensed value"
    );
}

/// Narrow a frame or perspective row to `group` (the harness pool seeds it
/// instance-wide).
async fn narrow(pool: &PgPool, table: &str, id: Uuid, group: Uuid) {
    sqlx::query(&format!(
        "UPDATE {table} SET visibility = 'group', owner_group_id = $2 WHERE id = $1"
    ))
    .bind(id)
    .bind(group)
    .execute(pool)
    .await
    .unwrap_or_else(|e| panic!("narrow the {table} row: {e}"));
}

/// A frame or perspective that EXISTS but is narrowed to another group is the
/// same 404 as an absent one, for a signed-in non-member and for the public
/// reader; the public reader's lensed read of a group claim is a 404 too. A
/// stranger must never fold under another group's private perspective (its
/// reliability map would shape the value served) nor be served the unlensed
/// value in its place.
#[sqlx::test(migrations = "../../migrations")]
async fn another_groups_frame_or_perspective_is_not_found(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (owner, owners_group) = seed_agent_with_group(&pool, "lensx-owner").await;
    let (stranger, _) = seed_agent_with_group(&pool, "lensx-stranger").await;
    let open_frame = frame(&pool, "lensed_route_cross_open").await;
    let neutral = perspective(&pool, "lensx neutral", &[]).await;
    let target = seed_public_claim(&pool, stranger, "lensx public target").await;
    bba(&pool, target, open_frame, stranger, None, "empirical", 0.6).await;
    let private = seed_group_claim(&pool, owner, owners_group, "lensx private").await;
    bba(&pool, private, open_frame, owner, None, "empirical", 0.7).await;

    // The owner group's private lens parts: a frame, and a perspective that
    // distrusts the only evidence type on the target.
    let private_frame = frame(&pool, "lensed_route_cross_private").await;
    narrow(&pool, "frames", private_frame, owners_group).await;
    let private_lens = perspective(&pool, "lensx private", &[("empirical", 0.0)]).await;
    narrow(&pool, "perspectives", private_lens, owners_group).await;

    // PREMISE: the owner can use both, and the private perspective moves the
    // value, so serving it to a stranger would disclose something.
    let unlensed = served(&state, &pool, Some(owner), target, open_frame, neutral).await;
    let owners_view = served(&state, &pool, Some(owner), target, open_frame, private_lens).await;
    assert!(
        owners_view.0 + 1e-3 < unlensed.0,
        "PREMISE: the group's private perspective lowers BetP for its member: \
         {owners_view:?} vs {unlensed:?}"
    );
    assert!(
        lensed(&state, &pool, Some(owner), target, private_frame, neutral)
            .await
            .is_ok(),
        "PREMISE: the member reads under its group's private frame"
    );

    let missing = |r: &Result<LensedBeliefResponse, ApiError>, entity: &str| match r {
        Err(ApiError::NotFound { entity: e, .. }) => e == entity,
        _ => false,
    };
    for caller in [Some(stranger), None] {
        let r = lensed(&state, &pool, caller, target, open_frame, private_lens).await;
        assert!(
            missing(&r, "perspective"),
            "{caller:?} was served a lensed read under another group's private \
             perspective (or the unlensed value in its place): {r:?}"
        );
        let r = lensed(&state, &pool, caller, target, private_frame, neutral).await;
        assert!(
            missing(&r, "frame"),
            "{caller:?} was served a lensed read under another group's private frame: {r:?}"
        );
    }
    let r = lensed(&state, &pool, None, private, open_frame, neutral).await;
    assert!(
        missing(&r, "claim"),
        "the public reader's lensed read of a group claim must be the same 404 as a \
         missing claim: {r:?}"
    );
}
