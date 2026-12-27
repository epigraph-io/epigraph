//! MCP `retract_bba` (operator ruling R-79, migration 184), the twin of
//! `POST /api/v1/mass-functions/:id/retract`, driven on the APPLICATION ROLE.
//!
//! Both of the server's pools are downgraded to `epigraph_app` (the shape of
//! `writer_owned_attach_app_role.rs`), so the database's refusals happen here
//! as in production. Fixtures are seeded, and state read back, on the harness
//! superuser pool.

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;
use common::*;

use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_mcp::server::EpiGraphMcpFull;
use epigraph_mcp::tools::bba_retract::{
    retract_bba, unretract_bba, RetractBbaParams, UnretractBbaParams,
};
use epigraph_mcp::tools::ds::{get_belief, scoped_belief};
use epigraph_mcp::types::{GetBeliefParams, ScopedBeliefParams};
use sqlx::PgPool;
use uuid::Uuid;

const EPS: f64 = 1e-9;

async fn app_role_server(pool: &PgPool) -> EpiGraphMcpFull {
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
    let plain = fixture::downgraded_pool(pool, "epigraph_app").await;
    build_scoped_test_server(plain, scoped)
}

async fn owned_public_claim(pool: &PgPool, agent: Uuid, group: Uuid, tag: &str) -> Uuid {
    let id = Uuid::new_v4();
    let hash: Vec<u8> = id.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id) \
         VALUES ($1, $2, $3, 0.5, $4, true, 'public', $5)",
    )
    .bind(id)
    .bind(format!("r79 mcp claim {tag} {id}"))
    .bind(&hash)
    .bind(agent)
    .bind(group)
    .execute(pool)
    .await
    .expect("seed claim");
    id
}

/// One BBA of `agent` on (claim, frame) under a fresh perspective, seeded on
/// the harness pool (tenancy follows the claim, migration 074).
async fn seed_bba(
    pool: &PgPool,
    agent: Uuid,
    claim: Uuid,
    frame: Uuid,
    masses: serde_json::Value,
) -> Uuid {
    let perspective: Uuid = sqlx::query_scalar(
        "INSERT INTO perspectives (name, owner_agent_id) VALUES ($1, $2) RETURNING id",
    )
    .bind(format!("r79-mcp-{}", Uuid::new_v4()))
    .bind(agent)
    .fetch_one(pool)
    .await
    .expect("seed perspective");
    sqlx::query_scalar(
        "INSERT INTO mass_functions (claim_id, frame_id, source_agent_id, perspective_id, \
                                     masses, source_strength) \
         VALUES ($1, $2, $3, $4, $5, 1.0) RETURNING id",
    )
    .bind(claim)
    .bind(frame)
    .bind(agent)
    .bind(perspective)
    .bind(masses)
    .fetch_one(pool)
    .await
    .expect("seed BBA")
}

/// Recompute `claim`'s cache on the harness connection with `viewer`, and read
/// it back.
async fn recomputed(pool: &PgPool, viewer: &Viewer, claim: Uuid) -> (f64, f64, f64) {
    let mut conn = pool.acquire().await.expect("acquire");
    assert!(
        epigraph_engine::edge_factor::recompute_claim_cached_belief(&mut conn, viewer, claim)
            .await
            .expect("recompute"),
        "the control's cache is written"
    );
    drop(conn);
    cached(pool, claim).await
}

async fn cached(pool: &PgPool, claim: Uuid) -> (f64, f64, f64) {
    let (b, p, t): (Option<f64>, Option<f64>, Option<f64>) =
        sqlx::query_as("SELECT belief, plausibility, pignistic_prob FROM claims WHERE id = $1")
            .bind(claim)
            .fetch_one(pool)
            .await
            .expect("read the cache");
    (
        b.expect("belief"),
        p.expect("plausibility"),
        t.expect("pignistic"),
    )
}

fn close(a: (f64, f64, f64), b: (f64, f64, f64)) -> bool {
    (a.0 - b.0).abs() < EPS && (a.1 - b.1).abs() < EPS && (a.2 - b.2).abs() < EPS
}

async fn audit_count(pool: &PgPool, id: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM security_events \
          WHERE event_type = 'mass_functions.retract' AND details->>'mass_function_id' = $1::text",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .expect("count audit rows")
}

async fn is_retracted(pool: &PgPool, id: Uuid) -> bool {
    sqlx::query_scalar("SELECT retracted_at IS NOT NULL FROM mass_functions WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("read the row")
}

fn params(id: Uuid, reason: &str) -> RetractBbaParams {
    RetractBbaParams {
        mass_function_id: id.to_string(),
        reason: reason.to_string(),
    }
}

async fn perspective_of(pool: &PgPool, bba: Uuid) -> Uuid {
    sqlx::query_scalar("SELECT perspective_id FROM mass_functions WHERE id = $1")
        .bind(bba)
        .fetch_one(pool)
        .await
        .expect("the BBA's perspective")
}

/// A stored perspective-scope belief of (claim, frame), as the evidence
/// routes write them.
async fn seed_stored_scope(pool: &PgPool, claim: Uuid, frame: Uuid, perspective: Uuid, bel: f64) {
    sqlx::query(
        "INSERT INTO ds_combined_beliefs \
                (frame_id, claim_id, scope_type, scope_id, belief, plausibility, pignistic_prob) \
         VALUES ($1, $2, 'perspective', $3, $4, 1.0, $4)",
    )
    .bind(frame)
    .bind(claim)
    .bind(perspective)
    .bind(bel)
    .execute(pool)
    .await
    .expect("seed a stored perspective belief");
}

/// `(pignistic_prob, belief, plausibility)` of a belief tool's JSON reply.
fn interval_of(json: &serde_json::Value) -> (f64, f64, f64) {
    let num = |k: &str| {
        json[k]
            .as_f64()
            .unwrap_or_else(|| panic!("missing {k} in {json}"))
    };
    (num("pignistic_prob"), num("belief"), num("plausibility"))
}

/// `scoped_belief` on a perspective scope: the stored value (no frame), or
/// the live lensed fold (with a frame).
async fn scoped(
    server: &EpiGraphMcpFull,
    viewer: &Viewer,
    claim: Uuid,
    perspective: Uuid,
    frame: Option<Uuid>,
) -> Result<serde_json::Value, String> {
    scoped_belief(
        server,
        viewer,
        ScopedBeliefParams {
            claim_id: claim.to_string(),
            scope_type: "perspective".to_string(),
            scope_id: perspective.to_string(),
            frame_id: frame.map(|f| f.to_string()),
        },
    )
    .await
    .map(|r| first_text(&r))
    .map_err(|e| e.message.to_string())
}

/// `get_belief`: the cached interval (no frame) or the live fold on a frame.
async fn belief(
    server: &EpiGraphMcpFull,
    viewer: &Viewer,
    claim: Uuid,
    frame: Option<Uuid>,
) -> (f64, f64, f64) {
    let out = get_belief(
        server,
        viewer,
        GetBeliefParams {
            claim_id: claim.to_string(),
            frame_id: frame.map(|f| f.to_string()),
            perspective_id: None,
            viewer_lens: None,
        },
    )
    .await
    .expect("get_belief");
    interval_of(&first_text(&out))
}

/// The owner retracts one of its claim's two BBAs over MCP: the claim's cache
/// becomes exactly the fold of the remaining BBA (a control claim holding only
/// that BBA), not the two-BBA fold (a control holding both). The MCP belief
/// reads follow: `get_belief` (cached and framed) and `scoped_belief`'s live
/// lensed fold equal the one-BBA control's, the stored fold of the retracted
/// BBA's perspective is no longer served, and the remaining BBA's perspective
/// still serves its own. A repeat answers `already_retracted`, with one audit
/// row in total, no recompute and the cache unchanged.
#[sqlx::test(migrations = "../../migrations")]
async fn the_owner_retracts_over_mcp_and_the_belief_is_the_remaining_bbas(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let (owner, owner_auth, owner_viewer) = seed_caller(&pool, &["claims:write"]).await;
    let group = personal_group_of(&pool, owner).await;
    let frame: Uuid = sqlx::query_scalar(
        "INSERT INTO frames (name, hypotheses) VALUES ($1, ARRAY['h0','h1']::text[]) RETURNING id",
    )
    .bind(format!("r79-mcp-{}", Uuid::new_v4()))
    .fetch_one(&pool)
    .await
    .expect("seed frame");
    let support = serde_json::json!({"0": 0.9, "0,1": 0.1});
    let refute = serde_json::json!({"1": 0.6, "0,1": 0.4});
    let claim = owned_public_claim(&pool, owner, group, "target").await;
    let only_refute = owned_public_claim(&pool, owner, group, "control one").await;
    let both = owned_public_claim(&pool, owner, group, "control two").await;
    let target = seed_bba(&pool, owner, claim, frame, support.clone()).await;
    let remaining = seed_bba(&pool, owner, claim, frame, refute.clone()).await;
    seed_bba(&pool, owner, only_refute, frame, refute.clone()).await;
    seed_bba(&pool, owner, both, frame, support).await;
    seed_bba(&pool, owner, both, frame, refute).await;
    let expected = recomputed(&pool, &owner_viewer, only_refute).await;
    let unretracted = recomputed(&pool, &owner_viewer, both).await;
    assert!(
        !close(expected, unretracted),
        "calibration: the one-BBA and two-BBA folds must differ"
    );
    let cached_before = recomputed(&pool, &owner_viewer, claim).await;
    assert!(
        close(cached_before, unretracted),
        "calibration: the claim's cache starts as the two-BBA fold"
    );
    let (target_p, remaining_p) = (
        perspective_of(&pool, target).await,
        perspective_of(&pool, remaining).await,
    );
    seed_stored_scope(&pool, claim, frame, target_p, 0.9).await;
    seed_stored_scope(&pool, claim, frame, remaining_p, 0.0).await;

    // Calibrate every read against the two controls before retracting.
    let reader = &owner_viewer;
    assert!(
        close(
            belief(&server, reader, claim, Some(frame)).await,
            belief(&server, reader, both, Some(frame)).await
        ),
        "calibration: the framed fold reads both BBAs"
    );
    let lensed_both = scoped(&server, reader, both, target_p, Some(frame))
        .await
        .expect("lensed read of the two-BBA control");
    let lensed_one = scoped(&server, reader, only_refute, target_p, Some(frame))
        .await
        .expect("lensed read of the one-BBA control");
    assert!(
        !close(interval_of(&lensed_both), interval_of(&lensed_one)),
        "calibration: the lensed folds of one and two BBAs differ"
    );
    let lensed_before = scoped(&server, reader, claim, target_p, Some(frame))
        .await
        .expect("lensed read");
    assert!(
        close(interval_of(&lensed_before), interval_of(&lensed_both)),
        "calibration: the lensed fold reads both BBAs"
    );
    let stored_target = scoped(&server, reader, claim, target_p, None)
        .await
        .expect("calibration: the retracted BBA's perspective serves its stored fold");
    assert_eq!(stored_target["belief"], 0.9, "{stored_target}");
    let stored_remaining = scoped(&server, reader, claim, remaining_p, None)
        .await
        .expect("calibration: the remaining BBA's perspective serves its stored fold");
    assert_eq!(stored_remaining["belief"], 0.0, "{stored_remaining}");

    let res = retract_bba(
        &server,
        &owner_viewer,
        params(target, "duplicate re-observation"),
        Some(&owner_auth),
    )
    .await
    .expect("the owner retracts its BBA over MCP");
    let body = first_text(&res);
    assert_eq!(body["status"], "retracted", "{body}");
    assert_eq!(body["arm"], "owner", "{body}");
    assert_eq!(body["retracted_by"], owner.to_string(), "{body}");
    assert_eq!(body["belief_recomputed"], true, "{body}");
    assert_eq!(
        body["scoped_beliefs_cleared"], 1,
        "only the retracted BBA's own perspective fold folded it: {body}"
    );
    let after = cached(&pool, claim).await;
    assert!(
        close(after, expected),
        "after the retraction the claim's belief {after:?} must be the remaining BBA's \
         {expected:?}, not the two-BBA fold {unretracted:?}"
    );
    assert!(
        is_retracted(&pool, target).await,
        "the row is kept, retracted"
    );

    // What the MCP belief reads serve after.
    let cached_read = belief(&server, reader, claim, None).await;
    let control_cached = belief(&server, reader, only_refute, None).await;
    assert!(
        close(cached_read, control_cached),
        "get_belief (cached) serves the one-BBA control's {control_cached:?}: {cached_read:?}"
    );
    let framed_read = belief(&server, reader, claim, Some(frame)).await;
    let control_framed = belief(&server, reader, only_refute, Some(frame)).await;
    assert!(
        close(framed_read, control_framed),
        "get_belief (framed) folds only the remaining BBA: {framed_read:?} vs \
         {control_framed:?}"
    );
    let lensed_after = scoped(&server, reader, claim, target_p, Some(frame))
        .await
        .expect("lensed read");
    assert!(
        close(interval_of(&lensed_after), interval_of(&lensed_one)),
        "scoped_belief's lensed fold reads only the remaining BBA: {lensed_after}"
    );
    let gone = scoped(&server, reader, claim, target_p, None).await;
    assert!(
        matches!(&gone, Err(m) if m.contains("no scoped belief")),
        "the retracted BBA's stored perspective fold is no longer served: {gone:?}"
    );
    let kept = scoped(&server, reader, claim, remaining_p, None)
        .await
        .expect("the remaining BBA's perspective keeps its stored fold");
    assert_eq!(kept["belief"], 0.0, "{kept}");
    assert_eq!(body["belief_vacated"], false, "{body}");

    let again = retract_bba(
        &server,
        &owner_viewer,
        params(target, "again"),
        Some(&owner_auth),
    )
    .await
    .expect("a repeat is not an error");
    let again = first_text(&again);
    assert_eq!(again["status"], "already_retracted", "{again}");
    assert_eq!(again["belief_recomputed"], false, "{again}");
    assert_eq!(again["belief_vacated"], false, "{again}");
    assert_eq!(again["scoped_beliefs_cleared"], 0, "{again}");
    assert!(
        close(cached(&pool, claim).await, after),
        "a repeat leaves the cache as it was"
    );
    assert_eq!(
        audit_count(&pool, target).await,
        1,
        "one audit row in total"
    );
}

/// Ruling R-80 applied to a retraction, over MCP: retracting a claim's ONLY
/// BBA leaves the explicit vacuous cache (Bel 0, Pl 1, BetP 0.5,
/// `not_enough_info`), never the retracted BBA's fold and never NULL, and
/// the reply says so.
#[sqlx::test(migrations = "../../migrations")]
async fn retracting_a_claims_only_bba_over_mcp_vacates_its_cache(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let (owner, owner_auth, owner_viewer) = seed_caller(&pool, &["claims:write"]).await;
    let group = personal_group_of(&pool, owner).await;
    let frame: Uuid = sqlx::query_scalar(
        "INSERT INTO frames (name, hypotheses) VALUES ($1, ARRAY['h0','h1']::text[]) RETURNING id",
    )
    .bind(format!("r79-mcp-{}", Uuid::new_v4()))
    .fetch_one(&pool)
    .await
    .expect("seed frame");
    let claim = owned_public_claim(&pool, owner, group, "only").await;
    let only = seed_bba(
        &pool,
        owner,
        claim,
        frame,
        serde_json::json!({"0": 0.8, "0,1": 0.2}),
    )
    .await;
    let before = recomputed(&pool, &owner_viewer, claim).await;
    assert!(
        !close(before, (0.0, 1.0, 0.5)),
        "calibration: the cache {before:?} is the BBA's fold, not vacuous"
    );

    let res = retract_bba(
        &server,
        &owner_viewer,
        params(only, "withdrawn"),
        Some(&owner_auth),
    )
    .await
    .expect("the owner retracts the claim's only BBA");
    let body = first_text(&res);
    assert_eq!(body["status"], "retracted", "{body}");
    assert_eq!(body["belief_recomputed"], false, "{body}");
    let after = cached(&pool, claim).await;
    assert!(
        close(after, (0.0, 1.0, 0.5)),
        "the cache is the explicit vacuous value, not {before:?}: {after:?}"
    );
    let label: Option<String> =
        sqlx::query_scalar("SELECT classification FROM claims WHERE id = $1")
            .bind(claim)
            .fetch_one(&pool)
            .await
            .expect("classification");
    assert_eq!(label.as_deref(), Some("not_enough_info"));
    assert_eq!(body["belief_vacated"], true, "{body}");
}

/// A claim that never had a cache is not given one: retracting its only BBA
/// leaves the cache NULL (as R-80's recompute vacate reads it), and the reply
/// says nothing was recomputed or vacated.
#[sqlx::test(migrations = "../../migrations")]
async fn retracting_the_only_bba_of_a_claim_without_a_cache_leaves_it_without_one(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let (owner, owner_auth, owner_viewer) = seed_caller(&pool, &["claims:write"]).await;
    let group = personal_group_of(&pool, owner).await;
    let frame: Uuid = sqlx::query_scalar(
        "INSERT INTO frames (name, hypotheses) VALUES ($1, ARRAY['h0','h1']::text[]) RETURNING id",
    )
    .bind(format!("r79-mcp-{}", Uuid::new_v4()))
    .fetch_one(&pool)
    .await
    .expect("seed frame");
    let claim = owned_public_claim(&pool, owner, group, "no cache").await;
    let only = seed_bba(
        &pool,
        owner,
        claim,
        frame,
        serde_json::json!({"0": 0.8, "0,1": 0.2}),
    )
    .await;
    let cache_of = |pool: PgPool| async move {
        sqlx::query_as::<_, (Option<f64>, Option<f64>, Option<f64>)>(
            "SELECT belief, plausibility, pignistic_prob FROM claims WHERE id = $1",
        )
        .bind(claim)
        .fetch_one(&pool)
        .await
        .expect("read the cache")
    };
    assert_eq!(
        cache_of(pool.clone()).await,
        (None, None, None),
        "calibration: the claim has no cache"
    );

    let res = retract_bba(
        &server,
        &owner_viewer,
        params(only, "withdrawn"),
        Some(&owner_auth),
    )
    .await
    .expect("the owner retracts the claim's only BBA");
    let body = first_text(&res);
    assert_eq!(body["status"], "retracted", "{body}");
    assert_eq!(
        cache_of(pool.clone()).await,
        (None, None, None),
        "no cache is created"
    );
    assert_eq!(body["belief_recomputed"], false, "{body}");
    assert_eq!(body["belief_vacated"], false, "{body}");
}

/// Refusals over MCP: a stranger that can read the owner's public BBA is
/// refused; a BBA on a group-private claim it cannot read is "not found", in
/// the SAME words as a random id; nothing is written. A `claims:admin` token
/// whose client record holds the grant retracts it, recorded as the admin.
#[sqlx::test(migrations = "../../migrations")]
async fn a_stranger_is_refused_an_unreadable_bba_is_not_found_and_an_admin_retracts(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let (owner, _, _) = seed_caller(&pool, &["claims:write"]).await;
    let group = personal_group_of(&pool, owner).await;
    let (_, stranger_auth, stranger_viewer) = seed_caller(&pool, &["claims:write"]).await;
    let (admin, mut admin_auth, admin_viewer) =
        seed_caller(&pool, &["claims:write", "claims:admin"]).await;
    admin_auth.client_type = epigraph_auth::ClientType::Human;
    seed_admin_grant(&pool, &admin_auth).await;
    let frame: Uuid = sqlx::query_scalar(
        "INSERT INTO frames (name, hypotheses) VALUES ($1, ARRAY['h0','h1']::text[]) RETURNING id",
    )
    .bind(format!("r79-mcp-{}", Uuid::new_v4()))
    .fetch_one(&pool)
    .await
    .expect("seed frame");
    let claim = owned_public_claim(&pool, owner, group, "public").await;
    let target = seed_bba(
        &pool,
        owner,
        claim,
        frame,
        serde_json::json!({"0": 0.7, "0,1": 0.3}),
    )
    .await;
    let private_claim = fixture::seed_group_claim(&pool, owner, group, "r79 mcp private").await;
    let hidden = seed_bba(
        &pool,
        owner,
        private_claim,
        frame,
        serde_json::json!({"0": 0.5, "0,1": 0.5}),
    )
    .await;

    let refused = retract_bba(
        &server,
        &stranger_viewer,
        params(target, "not mine"),
        Some(&stranger_auth),
    )
    .await
    .expect_err("a stranger may not retract the owner's BBA");
    assert!(
        refused
            .message
            .contains("only a writer of the mass function's owning group"),
        "{refused:?}"
    );
    let hidden_err = retract_bba(
        &server,
        &stranger_viewer,
        params(hidden, "hidden"),
        Some(&stranger_auth),
    )
    .await
    .expect_err("an unreadable BBA is not found");
    let random = Uuid::new_v4();
    let random_err = retract_bba(
        &server,
        &stranger_viewer,
        params(random, "random"),
        Some(&stranger_auth),
    )
    .await
    .expect_err("a random id is not found");
    assert_eq!(
        hidden_err.message.replace(&hidden.to_string(), "<id>"),
        random_err.message.replace(&random.to_string(), "<id>"),
        "an unreadable BBA and a random id get the same answer"
    );
    let blank = retract_bba(
        &server,
        &stranger_viewer,
        params(target, "   "),
        Some(&stranger_auth),
    )
    .await
    .expect_err("a blank reason is refused");
    assert_eq!(
        blank.code,
        rmcp::model::ErrorCode::INVALID_PARAMS,
        "{blank:?}"
    );
    assert!(
        blank.message.contains("reason"),
        "the refusal names the reason: {blank:?}"
    );
    for id in [target, hidden] {
        assert!(!is_retracted(&pool, id).await);
        assert_eq!(audit_count(&pool, id).await, 0);
    }

    let res = retract_bba(
        &server,
        &admin_viewer,
        params(target, "promotion duplicate"),
        Some(&admin_auth),
    )
    .await
    .expect("a live claims:admin grant retracts another owner's BBA");
    let body = first_text(&res);
    assert_eq!(body["arm"], "admin", "{body}");
    assert_eq!(body["retracted_by"], admin.to_string(), "{body}");
    assert_eq!(audit_count(&pool, target).await, 1);
}

/// Ruling R-103's way back over MCP: `unretract_bba` on a claim's ONLY BBA,
/// whose retraction left the explicit vacuous cache, restores the cache to
/// the BBA's fold as it was before the retraction. A stranger is refused
/// first, writing nothing. The un-retraction is audited once with its
/// reason; a repeat answers `not_retracted`.
#[sqlx::test(migrations = "../../migrations")]
async fn unretracting_a_claims_only_bba_over_mcp_restores_its_cache(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let (owner, owner_auth, owner_viewer) = seed_caller(&pool, &["claims:write"]).await;
    let (_, stranger_auth, stranger_viewer) = seed_caller(&pool, &["claims:write"]).await;
    let group = personal_group_of(&pool, owner).await;
    let frame: Uuid = sqlx::query_scalar(
        "INSERT INTO frames (name, hypotheses) VALUES ($1, ARRAY['h0','h1']::text[]) RETURNING id",
    )
    .bind(format!("r103-mcp-{}", Uuid::new_v4()))
    .fetch_one(&pool)
    .await
    .expect("seed frame");
    let claim = owned_public_claim(&pool, owner, group, "unretract").await;
    let only = seed_bba(
        &pool,
        owner,
        claim,
        frame,
        serde_json::json!({"0": 0.8, "0,1": 0.2}),
    )
    .await;
    let before = recomputed(&pool, &owner_viewer, claim).await;
    retract_bba(
        &server,
        &owner_viewer,
        params(only, "withdrawn"),
        Some(&owner_auth),
    )
    .await
    .expect("the owner retracts the claim's only BBA");
    assert!(
        close(cached(&pool, claim).await, (0.0, 1.0, 0.5)),
        "CALIBRATION: the retraction vacated the cache"
    );
    let unparams = |reason: &str| UnretractBbaParams {
        mass_function_id: only.to_string(),
        reason: reason.to_string(),
    };
    let unretract_audits = || async {
        sqlx::query_scalar::<_, serde_json::Value>(
            "SELECT details FROM security_events \
              WHERE event_type = 'mass_functions.unretract' \
                AND details->>'mass_function_id' = $1::text",
        )
        .bind(only)
        .fetch_all(&pool)
        .await
        .expect("read unretract audits")
    };

    let refused = unretract_bba(
        &server,
        &stranger_viewer,
        unparams("not mine"),
        Some(&stranger_auth),
    )
    .await
    .expect_err("a stranger is refused");
    assert_eq!(
        refused.code,
        rmcp::model::ErrorCode::INVALID_PARAMS,
        "{refused:?}"
    );
    assert!(is_retracted(&pool, only).await, "the refusal wrote nothing");
    assert!(unretract_audits().await.is_empty());

    let res = unretract_bba(
        &server,
        &owner_viewer,
        unparams("withdrawn in error"),
        Some(&owner_auth),
    )
    .await
    .expect("the owner un-retracts its BBA");
    let body = first_text(&res);
    assert_eq!(body["status"], "unretracted", "{body}");
    assert_eq!(body["arm"], "owner", "{body}");
    assert_eq!(body["belief_recomputed"], true, "{body}");
    assert_eq!(body["previous_retract_reason"], "withdrawn", "{body}");
    assert!(!is_retracted(&pool, only).await);
    let after = cached(&pool, claim).await;
    assert!(
        close(after, before),
        "the cache is the BBA's fold again {before:?}, not vacuous: {after:?}"
    );
    let audits = unretract_audits().await;
    assert_eq!(audits.len(), 1, "{audits:?}");
    assert_eq!(audits[0]["reason"], "withdrawn in error");

    let again = unretract_bba(&server, &owner_viewer, unparams("again"), Some(&owner_auth))
        .await
        .expect("a repeat is answered");
    assert_eq!(first_text(&again)["status"], "not_retracted");
    assert_eq!(unretract_audits().await.len(), 1);
}

/// Backlog 0dc20fad over MCP, on the application role: a compound (owned by
/// the caller's group) whose only child is private to a group the caller is
/// not in, decomposed by the caller's OWN group so the role counts (migration
/// 442; an outsider's edge would be ignored, pinned in the db layer and
/// `assess_app_role`). Its cache is a query over its leaves, never a
/// fold of the BBAs on it, so retracting its only BBA must not VACATE it
/// (ruling R-80's vacate is for a claim that lost its last cache-owning
/// input, and a compound has no owner), and un-retracting it must not refold
/// it. Before migration 193 the caller's row security hid the decomposition
/// from the owner lookup, which then read the compound as a standalone claim.
/// CALIBRATION: a standalone twin holding the same BBA, under the same
/// sentinel, IS vacated by the same tool.
#[sqlx::test(migrations = "../../migrations")]
async fn retract_and_unretract_leave_a_compound_whose_decomposition_is_hidden_unchanged(
    pool: PgPool,
) {
    let server = app_role_server(&pool).await;
    let (owner, owner_auth, owner_viewer) = seed_caller(&pool, &["claims:write"]).await;
    let (other, _, _) = seed_caller(&pool, &["claims:write"]).await;
    let group = personal_group_of(&pool, owner).await;
    let other_group = personal_group_of(&pool, other).await;
    let frame: Uuid = sqlx::query_scalar(
        "INSERT INTO frames (name, hypotheses) VALUES ($1, ARRAY['h0','h1']::text[]) RETURNING id",
    )
    .bind(format!("0dc20fad-mcp-{}", Uuid::new_v4()))
    .fetch_one(&pool)
    .await
    .expect("seed frame");
    let compound = owned_public_claim(&pool, owner, group, "compound").await;
    let child: Uuid = sqlx::query_scalar(
        "INSERT INTO claims (content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id) \
         VALUES ($1, sha256($1::bytea), 0.5, $2, true, 'group', $3) RETURNING id",
    )
    .bind(format!("0dc20fad private child {}", Uuid::new_v4()))
    .bind(other)
    .bind(other_group)
    .fetch_one(&pool)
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
    .fetch_one(&pool)
    .await
    .expect("seed decomposes_to");
    sqlx::query(
        "UPDATE edges SET visibility = 'group', owner_group_id = $2, co_owner_group_id = NULL \
         WHERE id = $1",
    )
    .bind(edge)
    // The caller's OWN group owns the decomposition edge (the child stays
    // private to the other group), so it counts toward the compound role.
    .bind(group)
    .execute(&pool)
    .await
    .expect("make the edge the owner's own, into a child hidden in another group");
    let twin = owned_public_claim(&pool, owner, group, "standalone twin").await;
    let masses = serde_json::json!({"0": 0.8, "0,1": 0.2});
    let only = seed_bba(&pool, owner, compound, frame, masses.clone()).await;
    let twin_only = seed_bba(&pool, owner, twin, frame, masses).await;
    let sentinel = (0.613, 0.887, 0.741);
    for c in [compound, twin] {
        sqlx::query(
            "UPDATE claims SET belief = $2, plausibility = $3, pignistic_prob = $4, \
                    belief_frame_id = $5 WHERE id = $1",
        )
        .bind(c)
        .bind(sentinel.0)
        .bind(sentinel.1)
        .bind(sentinel.2)
        .bind(frame)
        .execute(&pool)
        .await
        .expect("set the sentinel cache");
    }

    let res = retract_bba(
        &server,
        &owner_viewer,
        params(twin_only, "twin"),
        Some(&owner_auth),
    )
    .await
    .expect("retract the twin's only BBA");
    assert_eq!(
        first_text(&res)["belief_vacated"],
        true,
        "calibration: the standalone twin is vacated"
    );
    assert!(close(cached(&pool, twin).await, (0.0, 1.0, 0.5)));
    // CALIBRATION of the un-retract leg: on the standalone twin the same tool
    // DOES refold (so `belief_recomputed:false` below is the guard, not an
    // un-retract that never refreshes).
    let res = unretract_bba(
        &server,
        &owner_viewer,
        UnretractBbaParams {
            mass_function_id: twin_only.to_string(),
            reason: "twin restored".to_string(),
        },
        Some(&owner_auth),
    )
    .await
    .expect("un-retract the twin's only BBA");
    assert_eq!(
        first_text(&res)["belief_recomputed"],
        true,
        "calibration: un-retracting on the standalone twin refolds it"
    );
    let twin_after = cached(&pool, twin).await;
    assert!(
        !close(twin_after, (0.0, 1.0, 0.5)),
        "calibration: the twin's cache moved off the vacuous value: {twin_after:?}"
    );

    let res = retract_bba(
        &server,
        &owner_viewer,
        params(only, "withdrawn"),
        Some(&owner_auth),
    )
    .await
    .expect("the owner retracts the compound's only BBA");
    let body = first_text(&res);
    assert_eq!(body["status"], "retracted", "{body}");
    assert_eq!(body["belief_recomputed"], false, "{body}");
    assert_eq!(
        body["belief_vacated"], false,
        "0dc20fad: a compound is never vacated: {body}"
    );
    let after = cached(&pool, compound).await;
    assert!(
        close(after, sentinel),
        "0dc20fad: the retraction rewrote the compound's cache: {after:?}"
    );

    let res = unretract_bba(
        &server,
        &owner_viewer,
        UnretractBbaParams {
            mass_function_id: only.to_string(),
            reason: "withdrawn in error".to_string(),
        },
        Some(&owner_auth),
    )
    .await
    .expect("the owner un-retracts the compound's BBA");
    let body = first_text(&res);
    assert_eq!(body["status"], "unretracted", "{body}");
    assert_eq!(
        body["belief_recomputed"], false,
        "0dc20fad: a compound is never refolded: {body}"
    );
    let after = cached(&pool, compound).await;
    assert!(
        close(after, sentinel),
        "0dc20fad: the un-retraction refolded the compound's own BBA: {after:?}"
    );
}
