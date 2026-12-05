#![cfg(feature = "db")]
//! The CDST seeds of `POST /api/v1/bp/propagate` (`propagate_beliefs`, mode
//! `cdst`): each claim's stored BBAs, combined, anchor that claim's BP value.
//!
//! * Ruling R-22 (backlog fef24216, generalised by the security review and
//!   confirmed as R-71): a read-only run (`apply_updates: false`, the default
//!   diagnostic) serves BetP values to its caller, so a claim's seed folds only
//!   the BBAs whose every source THAT caller can read; a run that writes
//!   caches seeds each claim with the BBAs its cache may hold.
//! * Ruling R-36 (backlog fe3ec493): the seed combine is a BBA-combining path,
//!   so agreeing BBAs of two agents of one human never multiply there either.
//!
//! # What was wrong, measured before this file
//!
//! The read-only run seeded every visible BBA row, and a row on a public
//! claim is public whatever it was derived from: a stranger's BP value moved
//! with a BBA citing evidence narrowed to a group. Every seed was the
//! pairwise `adaptive_combine` of all of a claim's rows, so sibling agents'
//! rows multiplied.
//!
//! # The oracle
//!
//! Components are isolated (one factor between a seeded claim and an unseeded
//! partner), so a claim's BP value depends only on its seed. Two claims whose
//! seeds must be equal therefore get equal BP values, and the values are
//! compared between such pairs, never to a hand-computed BP number.
//!
//! The handler runs on the `#[sqlx::test]` superuser pools (the viewer
//! predicates decide).

mod viewer_fixture;

use axum::extract::State;
use axum::Json;
use epigraph_api::middleware::bearer::ViewerExtractor;
use epigraph_api::routes::computation::{propagate_beliefs, PropagateRequest};
use epigraph_api::state::{ApiConfig, AppState, BpApply};
use epigraph_db::visibility::Viewer;
use sqlx::PgPool;
use uuid::Uuid;
use viewer_fixture::{
    scoped_pool, seed_agent_with_group, seed_evidence, seed_human_operator, seed_public_claim,
};

/// The canonical `binary_truth` frame, the only frame whose BBAs seed BP.
async fn frame(pool: &PgPool) -> Uuid {
    epigraph_db::FrameRepository::create(
        pool,
        "binary_truth",
        None,
        &["TRUE".to_string(), "FALSE".to_string()],
    )
    .await
    .expect("frame")
    .id
}

/// The readable edge a seeded factor row is keyed to
/// (`properties.source_edge_id`): since backlog afc304eb the BP loader
/// (`FactorRepository::load_bp_scope`) loads no factor row that names no edge.
/// `elaborates` mints no factor of its own, and the edge takes the tenancy the
/// edge trigger derives from its two claims, so it is readable exactly where
/// both claims are. One edge per ordered pair, reused by a second factor.
async fn factor_key_edge(pool: &PgPool, a: Uuid, b: Uuid) -> Uuid {
    sqlx::query_scalar(
        "WITH ins AS (INSERT INTO edges (source_id, source_type, target_id, target_type, \
                                         relationship) \
                      VALUES ($1, 'claim', $2, 'claim', 'elaborates') \
                      ON CONFLICT DO NOTHING RETURNING id) \
         SELECT id FROM ins \
         UNION ALL \
         SELECT id FROM edges \
          WHERE source_id = $1 AND target_id = $2 AND relationship = 'elaborates' \
         LIMIT 1",
    )
    .bind(a)
    .bind(b)
    .fetch_one(pool)
    .await
    .expect("seed the edge a factor is keyed to")
}

async fn factor(pool: &PgPool, frame: Uuid, a: Uuid, b: Uuid) {
    let edge = factor_key_edge(pool, a, b).await;
    sqlx::query(
        "INSERT INTO factors (id, factor_type, variable_ids, potential, frame_id, properties) \
         VALUES ($1, 'evidential_support', $2, $3, $4, $5)",
    )
    .bind(Uuid::new_v4())
    .bind(vec![a, b])
    .bind(serde_json::json!({"strength": 0.8}))
    .bind(frame)
    .bind(serde_json::json!({"source_edge_id": edge}))
    .execute(pool)
    .await
    .expect("seed factor");
}

/// A stored BBA on `claim`: `t` on "supported", the rest on the frame.
async fn bba(pool: &PgPool, claim: Uuid, frame: Uuid, agent: Uuid, evidence: Option<Uuid>, t: f64) {
    stored_bba(
        pool,
        claim,
        frame,
        agent,
        evidence,
        &serde_json::json!({"0": t, "0,1": 1.0 - t}),
        1.0,
    )
    .await;
}

/// A stored BBA with explicit masses and a stored `source_strength` (no
/// `evidence_type`, so the stored strength is its reliability).
async fn stored_bba(
    pool: &PgPool,
    claim: Uuid,
    frame: Uuid,
    agent: Uuid,
    evidence: Option<Uuid>,
    masses: &serde_json::Value,
    source_strength: f64,
) {
    epigraph_db::MassFunctionRepository::store_for_evidence(
        pool,
        claim,
        frame,
        Some(agent),
        evidence,
        masses,
        None,
        Some("auto_wire"),
        Some(source_strength),
        None,
        "unknown",
        evidence,
    )
    .await
    .expect("store a BBA");
}

async fn run(
    pool: &PgPool,
    caller: Uuid,
    frame: Uuid,
    apply: bool,
    bp_apply: bool,
) -> serde_json::Value {
    let mut state = AppState::with_db(pool.clone(), ApiConfig::default());
    state.scoped = Some(scoped_pool(pool).await);
    if bp_apply {
        state.bp_apply = BpApply::On;
    }
    let viewer = Viewer::resolve(pool, caller).await.expect("caller viewer");
    let request: PropagateRequest = serde_json::from_value(serde_json::json!({
        "frame_id": frame,
        "apply_updates": apply,
        "mode": "cdst",
        "max_iterations": 10,
    }))
    .expect("request");
    let Json(body) = propagate_beliefs(
        ViewerExtractor(viewer),
        bearer(caller, &["claims:write"]),
        State(state),
        Json(request),
    )
    .await
    .unwrap_or_else(|e| panic!("propagate_beliefs failed: {e:?}"));
    body
}

fn served(body: &serde_json::Value, claim: Uuid) -> f64 {
    body["updated_beliefs"]
        .as_array()
        .expect("updated_beliefs")
        .iter()
        .find(|b| b["claim_id"].as_str() == Some(claim.to_string().as_str()))
        .and_then(|b| b["betp"].as_f64())
        .unwrap_or_else(|| panic!("no BP value for {claim}: {body}"))
}

async fn cached_betp(pool: &PgPool, claim: Uuid) -> Option<f64> {
    sqlx::query_scalar("SELECT pignistic_prob FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("read BetP")
}

/// A public claim with a public BBA and one citing evidence narrowed to the
/// member's group, in a component with a public partner. Returns
/// `(frame, target, member, stranger, public_only_served)` where the last is
/// the stranger's BP value for the target BEFORE the narrowed BBA existed.
async fn public_claim_with_a_narrowed_bba(pool: &PgPool) -> (Uuid, Uuid, Uuid, Uuid, f64) {
    let (member, group) = seed_agent_with_group(pool, "r22-bp-seed-member").await;
    let (stranger, _) = seed_agent_with_group(pool, "r22-bp-seed-stranger").await;
    let frame = frame(pool).await;
    // The member authors both claims so that an applying run may write them.
    let target = seed_public_claim(pool, member, "r22 bp seed target").await;
    let partner = seed_public_claim(pool, member, "r22 bp seed partner").await;
    factor(pool, frame, target, partner).await;

    let public_ev = seed_evidence(pool, target, "observation").await;
    bba(pool, target, frame, member, Some(public_ev), 0.6).await;
    let public_only = served(&run(pool, stranger, frame, false, false).await, target);

    let hidden_ev = seed_evidence(pool, target, "document").await;
    // Pinned, as `epigraph-operator hide-evidence` pins it (migration 110):
    // without the pin the next evidence INSERT on the claim re-publishes it.
    sqlx::query(
        "INSERT INTO evidence_visibility_pins (evidence_id, pinned_by, reason) \
         VALUES ($1, $2, 'test: hidden')",
    )
    .bind(hidden_ev)
    .bind(member)
    .execute(pool)
    .await
    .expect("pin the hidden evidence");
    sqlx::query("UPDATE evidence SET visibility = 'group', owner_group_id = $2 WHERE id = $1")
        .bind(hidden_ev)
        .bind(group)
        .execute(pool)
        .await
        .expect("narrow the evidence to the group");
    bba(pool, target, frame, member, Some(hidden_ev), 0.8).await;
    (frame, target, member, stranger, public_only)
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_read_only_bp_run_serves_a_stranger_no_seed_from_narrowed_evidence(pool: PgPool) {
    let (frame, target, member, stranger, public_only) =
        public_claim_with_a_narrowed_bba(&pool).await;

    let mine = served(&run(&pool, member, frame, false, false).await, target);
    assert!(
        mine > public_only + 1e-3,
        "PREMISE: the narrowed BBA moves the member's BP value ({mine} vs {public_only})"
    );
    let theirs = served(&run(&pool, stranger, frame, false, false).await, target);
    assert!(
        (theirs - public_only).abs() < 1e-9,
        "a read-only BP run served a stranger a value moved by evidence narrowed to a group: \
         {public_only} -> {theirs}"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_applying_cdst_run_seeds_a_public_claim_without_its_narrowed_bba(pool: PgPool) {
    let (frame, target, member, _stranger, public_only) =
        public_claim_with_a_narrowed_bba(&pool).await;

    // The member can read the narrowed evidence, but the claim's cache is read
    // by everyone: an applying run seeds it as its own recompute would.
    let body = run(&pool, member, frame, true, true).await;
    assert_eq!(
        body["skipped_less_readable_inputs"].as_u64(),
        Some(0),
        "PREMISE: an all-public component is applied: {body}"
    );
    let written = cached_betp(&pool, target)
        .await
        .expect("BP wrote the claim");
    assert!(
        (written - public_only).abs() < 1e-9,
        "BP apply seeded a public claim's cache from evidence narrowed to a group: \
         {public_only} -> {written} ({body})"
    );
}

async fn link(pool: &PgPool, agent: Uuid, human: Uuid) {
    let mut conn = pool.acquire().await.expect("acquire");
    let out = epigraph_db::AgentRepository::link_operator(&mut conn, agent, human)
        .await
        .expect("link the agent to its human");
    assert!(out.link_live, "{out:?}");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_bp_seed_never_multiplies_two_agents_of_one_human(pool: PgPool) {
    let frame = frame(&pool).await;
    let (human, _) = seed_human_operator(&pool, "r36-bp-human").await;
    let (one, _) = seed_agent_with_group(&pool, "r36-bp-one").await;
    let (two, _) = seed_agent_with_group(&pool, "r36-bp-two").await;
    link(&pool, one, human).await;
    link(&pool, two, human).await;
    let (stranger, _) = seed_agent_with_group(&pool, "r36-bp-stranger").await;
    let (author, _) = seed_agent_with_group(&pool, "r36-bp-author").await;

    // Four isolated components: a seeded claim and an unseeded partner each.
    let claim = |label: &'static str| {
        let pool = pool.clone();
        async move {
            let c = seed_public_claim(&pool, author, label).await;
            let p = seed_public_claim(&pool, author, &format!("{label} partner")).await;
            factor(&pool, frame, c, p).await;
            c
        }
    };
    let siblings = claim("r36 bp siblings").await;
    let stronger_alone = claim("r36 bp stronger sibling alone").await;
    let different_owners = claim("r36 bp different owners").await;
    let premultiplied = claim("r36 bp one row holding the product").await;

    // The stronger sibling written first, so "the latest row wins" cannot
    // pass for the rule.
    bba(&pool, siblings, frame, two, None, 0.7).await;
    bba(&pool, siblings, frame, one, None, 0.6).await;
    bba(&pool, stronger_alone, frame, two, None, 0.7).await;
    bba(&pool, different_owners, frame, two, None, 0.7).await;
    bba(&pool, different_owners, frame, stranger, None, 0.6).await;
    // Dempster's product of 0.7 and 0.6 on one hypothesis, as one row: what
    // the seed of two independent agents' rows has always been.
    bba(&pool, premultiplied, frame, author, None, 1.0 - 0.3 * 0.4).await;

    let body = run(&pool, author, frame, false, false).await;
    let (s, alone, d, product) = (
        served(&body, siblings),
        served(&body, stronger_alone),
        served(&body, different_owners),
        served(&body, premultiplied),
    );
    assert!(
        (s - alone).abs() < 1e-9,
        "two agents of one human multiplied in the BP seed: {s} vs the stronger alone {alone}"
    );
    assert!(
        (d - product).abs() < 1e-9,
        "agents of different owners must still seed as independent evidence, exactly as \
         before: {d} vs {product}"
    );
    assert!(
        d > alone + 1e-3,
        "PREMISE: independent agents reinforce ({d} vs {alone})"
    );
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM mass_functions WHERE claim_id = $1")
        .bind(siblings)
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(rows, 2, "history kept: both sibling rows stay stored");
}

/// Backlog 42be8a60: a claim's BP seed is the fold of its `binary_truth`
/// BBAs, each discounted by its reliability, as the served fold computes it.
///
/// The seed used to parse every row of the claim on BP's binary frame by
/// index, whatever frame it was stored on, and to skip the discount. So a
/// BBA on a three-hypothesis frame was folded in as support, and a row's
/// reliability was ignored.
///
/// Isolated components again (a seeded claim, an unseeded partner), so equal
/// seeds give equal BP values.
#[sqlx::test(migrations = "../../migrations")]
async fn a_bp_seed_folds_only_binary_truth_bbas_each_discounted(pool: PgPool) {
    let frame = frame(&pool).await;
    let three = epigraph_db::FrameRepository::create(
        &pool,
        "bp_seed_three_hypotheses",
        None,
        &["a".to_string(), "b".to_string(), "c".to_string()],
    )
    .await
    .expect("three-hypothesis frame")
    .id;
    let (author, _) = seed_agent_with_group(&pool, "bp-seed-frame-author").await;
    let (other, _) = seed_agent_with_group(&pool, "bp-seed-frame-other").await;
    let claim = |label: &'static str| {
        let pool = pool.clone();
        async move {
            let c = seed_public_claim(&pool, author, label).await;
            let p = seed_public_claim(&pool, author, &format!("{label} partner")).await;
            factor(&pool, frame, c, p).await;
            c
        }
    };
    let plain = claim("bp seed frame plain").await;
    let with_off_frame = claim("bp seed frame plus a three-hypothesis BBA").await;
    let weak = claim("bp seed frame weak source").await;
    let pre_discounted = claim("bp seed frame pre-discounted").await;

    bba(&pool, plain, frame, author, None, 0.6).await;
    bba(&pool, with_off_frame, frame, author, None, 0.6).await;
    // On the three-hypothesis frame: 0.9 on {a}, 0.1 on {a, b}. Both focal
    // sets are also valid indices on the binary frame ({supported} and
    // the whole frame), so the old parse read it as strong support.
    stored_bba(
        &pool,
        with_off_frame,
        three,
        other,
        None,
        &serde_json::json!({"0": 0.9, "0,1": 0.1}),
        1.0,
    )
    .await;
    // 0.6 from a source of reliability 0.3: Shafer's discount leaves 0.18 on
    // {supported}, exactly the row below at full reliability.
    stored_bba(
        &pool,
        weak,
        frame,
        author,
        None,
        &serde_json::json!({"0": 0.6, "0,1": 0.4}),
        0.3,
    )
    .await;
    bba(&pool, pre_discounted, frame, author, None, 0.6 * 0.3).await;

    let body = run(&pool, author, frame, false, false).await;
    let (p, o, w, d) = (
        served(&body, plain),
        served(&body, with_off_frame),
        served(&body, weak),
        served(&body, pre_discounted),
    );
    assert!(
        (p - 0.5).abs() > 1e-3 && (p - d).abs() > 1e-3,
        "PREMISE: the seeds move BP values apart ({p} plain, {d} pre-discounted): {body}"
    );
    assert!(
        (o - p).abs() < 1e-9,
        "a BBA stored on a three-hypothesis frame seeded BP as binary support: {o} vs {p}"
    );
    assert!(
        (w - d).abs() < 1e-9,
        "a BP seed ignored its row's reliability: {w}, expected the discounted {d} (full \
         strength gives {p})"
    );
}

/// The bearer's `AuthContext` extension `propagate_beliefs` takes (backlog
/// f00d75ab: `apply_updates: true` needs `claims:write`).
fn bearer(
    agent: Uuid,
    scopes: &[&str],
) -> axum::Extension<epigraph_api::middleware::bearer::AuthContext> {
    axum::Extension(epigraph_api::middleware::bearer::AuthContext {
        client_id: agent,
        agent_id: Some(agent),
        owner_id: Some(agent),
        client_type: epigraph_api::middleware::ClientType::Service,
        scopes: scopes.iter().map(|s| s.to_string()).collect(),
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    })
}
