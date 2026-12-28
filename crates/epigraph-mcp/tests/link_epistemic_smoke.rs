//! End-to-end smoke test for the `link_epistemic` MCP tool.
//!
//! Drives `do_link_epistemic` directly against a `sqlx::test` pool so the
//! happy / belief-moves / idempotent / validation / 404-equivalent paths all
//! exercise the same repo + engine layer the production rmcp dispatcher uses.
//!
//! Unlike `link_hierarchical` (inert), this tool wires belief: a `supports`
//! edge must RAISE the target's combined `pignistic_prob`, a `contradicts`
//! edge must LOWER it, and an idempotent re-hit must NOT re-apply. The
//! belief-move assertions mirror the engine fixture
//! `crates/epigraph-engine/tests/intra_source_discount_regression.rs`:
//!
//!   * the SOURCE claim must carry a populated belief interval (belief =
//!     plausibility = 0.9), else `auto_wire_ds_for_edge` short-circuits to
//!     `SourceFactorless` and writes no BBA;
//!   * the move is asserted against the target's cached `pignistic_prob`
//!     column (the column the recompute writes), read directly, so the
//!     assertion does not depend on the unframed `belief_query::get_belief_conn`
//!     path (which reads the same columns and falls back to a `truth_value`
//!     prior only while they are NULL).

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;

use common::{build_scoped_test_server, first_text, seed_claim, seed_claim_with_belief};
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_mcp::server::EpiGraphMcpFull;
use epigraph_mcp::tools::batch_link_epistemic::batch_link_epistemic;
use epigraph_mcp::tools::link_epistemic::do_link_epistemic;
use epigraph_mcp::types::{BatchLinkEpistemicEdge, BatchLinkEpistemicParams, LinkEpistemicParams};
use sqlx::PgPool;
use uuid::Uuid;

#[derive(serde::Deserialize)]
struct Belief {
    #[allow(dead_code)]
    belief: f64,
    #[allow(dead_code)]
    plausibility: f64,
    pignistic_prob: f64,
}

#[derive(serde::Deserialize)]
struct LinkEpistemicResponse {
    edge_id: String,
    was_created: bool,
    relationship: String,
    belief_wired: bool,
    belief_target_claim_id: String,
    target_belief: Option<Belief>,
}

fn parse_response(result: &rmcp::model::CallToolResult) -> LinkEpistemicResponse {
    let text = result
        .content
        .first()
        .expect("at least one content block")
        .as_text()
        .expect("text content")
        .text
        .clone();
    serde_json::from_str(&text)
        .unwrap_or_else(|e| panic!("LinkEpistemicResponse JSON: {e}; raw={text}"))
}

/// Read the target's cached pignistic probability directly from the column the
/// edge-wiring recompute writes (mirrors `read_betp` in the engine fixture).
/// Returns `None` when the column is still NULL (no BBA combined yet).
async fn read_betp(pool: &PgPool, claim_id: Uuid) -> Option<f64> {
    sqlx::query_scalar::<_, Option<f64>>("SELECT pignistic_prob FROM claims WHERE id = $1")
        .bind(claim_id)
        .fetch_one(pool)
        .await
        .expect("read pignistic_prob")
}

/// Read the target's cached `belief` (Bel of TRUE) from the same recompute
/// output as [`read_betp`]. `None` while the column is still NULL.
async fn read_belief(pool: &PgPool, claim_id: Uuid) -> Option<f64> {
    sqlx::query_scalar::<_, Option<f64>>("SELECT belief FROM claims WHERE id = $1")
        .bind(claim_id)
        .fetch_one(pool)
        .await
        .expect("read belief")
}

async fn edge_count(pool: &PgPool, source: Uuid, target: Uuid, relationship: &str) -> i64 {
    sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM edges \
         WHERE source_id = $1 AND target_id = $2 AND relationship = $3 \
           AND source_type = 'claim' AND target_type = 'claim'",
    )
    .bind(source)
    .bind(target)
    .bind(relationship)
    .fetch_one(pool)
    .await
    .expect("count edges")
}

// ── supports raises the target's belief, and is idempotent ──────────────────

#[sqlx::test(migrations = "../../migrations")]
async fn supports_raises_target_belief_and_is_idempotent(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    // `link_epistemic`'s belief wiring now REFUSES on a server with no
    // `ScopedPool` rather than falling back to the unstamped pool, so
    // `belief_wired` would be false for a reason that is not about this test.
    let server = build_scoped_test_server(pool.clone(), fixture::scoped_pool(&pool).await);
    // High-commitment source so the wire produces `Wired` (not SourceFactorless).
    let source = seed_claim_with_belief(&pool, 0.9, 0.9, Some(0.9)).await;
    // Target starts neutral: NULL DS columns, truth_value 0.5.
    let target = seed_claim(&pool, "target claim", 0.5).await;

    assert!(
        read_betp(&pool, target).await.is_none(),
        "target must start with NULL pignistic_prob (no BBA yet)"
    );

    let first = do_link_epistemic(
        &server,
        &viewer,
        LinkEpistemicParams {
            source_claim_id: source.to_string(),
            target_claim_id: target.to_string(),
            relationship: "supports".to_string(),
            properties: Some(serde_json::json!({"note": "evidence A"})),
        },
        None,
    )
    .await
    .expect("supports wire succeeds");
    let first_resp = parse_response(&first);

    assert!(
        first_resp.was_created,
        "first call must report was_created=true"
    );
    assert!(
        first_resp.belief_wired,
        "supports from a high-belief source must wire belief (engine outcome Wired)"
    );
    assert_eq!(first_resp.relationship, "supports");

    // The target's combined belief must have moved UP from the 0.5 neutral
    // point — this is the whole point of an epistemic (vs hierarchical) edge.
    let betp = read_betp(&pool, target)
        .await
        .expect("target must have a computed pignistic_prob after the supports wire");
    assert!(
        betp > 0.5,
        "supports edge must raise the target's pignistic_prob above the 0.5 neutral point, got {betp}"
    );
    // The response's target_belief must reflect that same post-recompute value.
    let resp_betp = first_resp
        .target_belief
        .as_ref()
        .expect("response must carry target_belief after a successful wire")
        .pignistic_prob;
    assert!(
        (resp_betp - betp).abs() < 1e-9,
        "response target_belief.pignistic_prob ({resp_betp}) must match the DB column ({betp})"
    );

    // Edge row exists exactly once with the round-tripped properties.
    let props: serde_json::Value = sqlx::query_scalar(
        "SELECT properties FROM edges WHERE source_id = $1 AND target_id = $2 AND relationship = 'supports'",
    )
    .bind(source)
    .bind(target)
    .fetch_one(&pool)
    .await
    .expect("edge row");
    assert_eq!(
        props,
        serde_json::json!({"note": "evidence A"}),
        "properties must round-trip onto the edge row"
    );

    // ── Idempotent re-hit: same triple → was_created=false, no re-wire ──
    let pre_betp = read_betp(&pool, target).await.expect("betp present");
    let second = do_link_epistemic(
        &server,
        &viewer,
        LinkEpistemicParams {
            source_claim_id: source.to_string(),
            target_claim_id: target.to_string(),
            relationship: "supports".to_string(),
            properties: Some(serde_json::json!({"note": "evidence A"})),
        },
        None,
    )
    .await
    .expect("idempotent re-run succeeds");
    let second_resp = parse_response(&second);

    assert!(
        !second_resp.was_created,
        "second identical call must report was_created=false (dedup hit)"
    );
    assert!(
        !second_resp.belief_wired,
        "idempotent re-hit must NOT re-wire belief"
    );
    assert_eq!(
        second_resp.edge_id, first_resp.edge_id,
        "dedup hit must return the existing edge_id"
    );
    assert_eq!(
        edge_count(&pool, source, target, "supports").await,
        1,
        "exactly one edge row after the idempotent re-run"
    );
    let post_betp = read_betp(&pool, target).await.expect("betp present");
    assert!(
        (post_betp - pre_betp).abs() < 1e-9,
        "idempotent re-hit must NOT change the target's belief: before={pre_betp}, after={post_betp}"
    );
}

// ── contradicts lowers the target's belief ──────────────────────────────────

#[sqlx::test(migrations = "../../migrations")]
async fn contradicts_lowers_target_belief(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    // `link_epistemic`'s belief wiring now REFUSES on a server with no
    // `ScopedPool` rather than falling back to the unstamped pool, so
    // `belief_wired` would be false for a reason that is not about this test.
    let server = build_scoped_test_server(pool.clone(), fixture::scoped_pool(&pool).await);
    let source = seed_claim_with_belief(&pool, 0.9, 0.9, Some(0.9)).await;
    let target = seed_claim(&pool, "target under attack", 0.5).await;

    let resp = parse_response(
        &do_link_epistemic(
            &server,
            &viewer,
            LinkEpistemicParams {
                source_claim_id: source.to_string(),
                target_claim_id: target.to_string(),
                relationship: "contradicts".to_string(),
                properties: None,
            },
            None,
        )
        .await
        .expect("contradicts wire succeeds"),
    );

    assert!(resp.was_created);
    assert!(
        resp.belief_wired,
        "contradicts from a high-belief source must wire belief"
    );

    let betp = read_betp(&pool, target)
        .await
        .expect("target must have a computed pignistic_prob after the contradicts wire");
    assert!(
        betp < 0.5,
        "contradicts edge must lower the target's pignistic_prob below the 0.5 neutral point, got {betp}"
    );
}

/// The direction the guard above leaves open: a contradictor that is itself
/// DISBELIEVED (bel 0.05, pl 0.20). `contradicts` means mutual exclusion (the
/// two cannot both be true; migration 001 labels it `'mutual_exclusion'`), so
/// only the source's belief may transfer, as disbelief in the target. The
/// source's disbelief says nothing about the target and must not become
/// support for it.
///
/// Under the old complement law (`restrict_epistemic_negative` as a polarity
/// flip) this edge wrote a BBA with m(TRUE) = (1 - 0.20) * 0.90 = 0.72 onto the
/// target, so filing a weak or refuted claim as a contradictor made its target
/// MORE believed (backlog I014, drain U075).
#[sqlx::test(migrations = "../../migrations")]
async fn contradicts_from_disbelieved_source_does_not_raise_target_belief(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = build_scoped_test_server(pool.clone(), fixture::scoped_pool(&pool).await);
    let source = seed_claim_with_belief(&pool, 0.05, 0.20, Some(0.125)).await;
    let target = seed_claim(&pool, "target of a weak contradictor", 0.5).await;

    let resp = parse_response(
        &do_link_epistemic(
            &server,
            &viewer,
            LinkEpistemicParams {
                source_claim_id: source.to_string(),
                target_claim_id: target.to_string(),
                relationship: "contradicts".to_string(),
                properties: None,
            },
            None,
        )
        .await
        .expect("contradicts wire succeeds"),
    );

    // The restricted interval is not vacuous under either law (width 0.235
    // under the complement, 0.955 under mutual exclusion; the cutoff is
    // 0.999), so a BBA really is written: this cannot pass by not wiring.
    assert!(resp.was_created);
    assert!(
        resp.belief_wired,
        "contradicts from a source with bel 0.05 must still wire belief"
    );

    let belief = read_belief(&pool, target)
        .await
        .expect("target must have a computed belief after the contradicts wire");
    assert!(
        belief < 1e-9,
        "a contradicts edge from a disbelieved source (bel 0.05, pl 0.20) must put no mass on the \
         target being TRUE; got target belief {belief}"
    );
    let betp = read_betp(&pool, target)
        .await
        .expect("target must have a computed pignistic_prob after the contradicts wire");
    assert!(
        betp <= 0.5 + 1e-9,
        "a contradicts edge from a disbelieved source (bel 0.05, pl 0.20) must not raise its \
         target above neutral; got {betp}"
    );
}

/// The most-inverted case on the complement law: a fully REFUTED claim
/// (bel 0, pl 0) filed as a contradictor. The complement law restricted it to
/// [0.9, 1.0] at f = 0.9 and wired m(TRUE) = 0.9 onto the target, so refuting
/// a claim and filing it against another made that other claim near-certain.
///
/// Under mutual exclusion the refuted source transfers nothing: its restricted
/// interval is [0, 1], which `auto_wire_ds_for_edge` short-circuits as
/// `EdgeFactorOutcome::Vacuous`. The edge is still written, but no BBA is
/// stored and `belief_wired` is false (the `link_epistemic` contract lists
/// this reason).
#[sqlx::test(migrations = "../../migrations")]
async fn contradicts_from_refuted_source_writes_no_belief(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = build_scoped_test_server(pool.clone(), fixture::scoped_pool(&pool).await);
    let source = seed_claim_with_belief(&pool, 0.0, 0.0, Some(0.0)).await;
    let target = seed_claim(&pool, "target of a refuted contradictor", 0.5).await;

    let resp = parse_response(
        &do_link_epistemic(
            &server,
            &viewer,
            LinkEpistemicParams {
                source_claim_id: source.to_string(),
                target_claim_id: target.to_string(),
                relationship: "contradicts".to_string(),
                properties: None,
            },
            None,
        )
        .await
        .expect("contradicts wire succeeds"),
    );
    assert!(resp.was_created, "the durable edge is written either way");
    let edge_id = Uuid::parse_str(&resp.edge_id).expect("edge_id is a uuid");

    // The inversion first, so a regression names it: no target belief and no
    // edge-factor BBA.
    let belief = read_belief(&pool, target).await;
    assert!(
        belief.is_none_or(|b| b < 1e-9),
        "a refuted contradictor (bel 0, pl 0) must put no mass on the target being TRUE; \
         got target belief {belief:?}"
    );
    let betp = read_betp(&pool, target).await;
    assert!(
        betp.is_none_or(|p| p <= 0.5 + 1e-9),
        "a refuted contradictor must not raise its target above neutral; got {betp:?}"
    );
    let bba_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM mass_functions WHERE slot_kind = 'edge' AND slot_id = $1",
    )
    .bind(edge_id)
    .fetch_one(&pool)
    .await
    .expect("count edge-factor BBA rows");
    assert_eq!(
        bba_count, 0,
        "a refuted contradictor restricts to the vacuous [0, 1]: no BBA may be stored"
    );
    assert!(
        !resp.belief_wired,
        "no belief moved, so belief_wired must be false (restricted mass is vacuous)"
    );
}

// ── SourceFactorless: durable edge written even when belief is NOT wired ─────

/// The common production case: the SOURCE claim has an agent but no stored
/// belief interval (NULL DS columns), so `auto_wire_ds_for_edge` short-circuits
/// to `SourceFactorless` and materializes no BBA. The key resilience guarantee
/// (spec §7) is that the durable edge row + `edge.added` event are STILL written
/// and the call still succeeds — `was_created=true` WITH `belief_wired=false` —
/// while the target's belief is left untouched. The other belief tests only
/// reach `belief_wired=false` via the idempotent re-hit (where `was_created` is
/// also false), so this pins the distinct created-but-not-wired branch.
///
/// This is ONLY the first half of the lifecycle. See
/// `factorless_source_wakes_up_when_it_later_gains_belief` below for what must
/// happen when the source subsequently acquires a belief interval and the same
/// edge is re-asserted (backlog 8ef5cf61): the durable edge already exists
/// (`was_created=false` on the second call), and the fix under test wires the
/// edge anyway because no BBA has ever been materialized for it.
#[sqlx::test(migrations = "../../migrations")]
async fn factorless_source_writes_durable_edge_without_wiring(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    // `link_epistemic`'s belief wiring now REFUSES on a server with no
    // `ScopedPool` rather than falling back to the unstamped pool, so
    // `belief_wired` would be false for a reason that is not about this test.
    let server = build_scoped_test_server(pool.clone(), fixture::scoped_pool(&pool).await);
    // `seed_claim` plants an agent_id but leaves belief/plausibility/pignistic
    // NULL → the engine finds no source interval → SourceFactorless.
    let source = seed_claim(&pool, "factorless source", 0.5).await;
    let target = seed_claim(&pool, "untouched target", 0.5).await;

    let resp = parse_response(
        &do_link_epistemic(
            &server,
            &viewer,
            LinkEpistemicParams {
                source_claim_id: source.to_string(),
                target_claim_id: target.to_string(),
                relationship: "supports".to_string(),
                properties: Some(serde_json::json!({"note": "no source belief"})),
            },
            None,
        )
        .await
        .expect("link must succeed even when the source has no belief interval"),
    );

    assert!(
        resp.was_created,
        "the durable edge must be created even though belief is not wired"
    );
    assert!(
        !resp.belief_wired,
        "a source with no stored belief interval must short-circuit to \
         SourceFactorless — no BBA, no wire"
    );
    assert!(
        resp.target_belief.is_none(),
        "no BBA combined → response target_belief must be None"
    );
    assert!(
        read_betp(&pool, target).await.is_none(),
        "the target's pignistic_prob must remain NULL — no recompute happened"
    );
    assert_eq!(
        edge_count(&pool, source, target, "supports").await,
        1,
        "the durable edge row must persist exactly once despite the no-op wire"
    );

    // Properties still round-trip onto the durable edge.
    let props: serde_json::Value = sqlx::query_scalar(
        "SELECT properties FROM edges WHERE source_id = $1 AND target_id = $2 AND relationship = 'supports'",
    )
    .bind(source)
    .bind(target)
    .fetch_one(&pool)
    .await
    .expect("edge row");
    assert_eq!(
        props,
        serde_json::json!({"note": "no source belief"}),
        "properties must round-trip even when belief is not wired"
    );
}

// ── Backlog 8ef5cf61: factorless edges must wake up once the source gains belief ─

/// Regression for backlog claim 8ef5cf61-7382-43a4-85cb-565d76ba3f06.
///
/// Sequence:
///   1. Write A --supports--> B while A has NO belief interval (factorless).
///      The durable edge is created but nothing is wired (asserted above,
///      mirroring `factorless_source_writes_durable_edge_without_wiring`).
///   2. A subsequently acquires a belief interval (e.g. it gains its own
///      evidence later in its lifecycle).
///   3. The SAME (A, supports, B) edge is re-asserted via `link_epistemic`.
///      The edge already exists, so `was_created=false` on this call — but
///      because no BBA has EVER been materialized for this edge_id, the fix
///      must still fire the wake-up wire: B's belief must move and
///      `belief_wired` must report `true`.
///
/// Before the fix, `auto_wire_edge_if_epistemic` (and its caller here) only
/// fired on `was_created=true`, so this second call was a permanent no-op —
/// B's belief would NEVER reflect A's later-acquired belief, even though the
/// edge exists durably. This test must FAIL against that code (RED) and PASS
/// once the gate is switched from "was this edge just created" to "does an
/// edge-factor BBA already exist for this edge_id" (GREEN).
#[sqlx::test(migrations = "../../migrations")]
async fn factorless_source_wakes_up_when_it_later_gains_belief(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    // `link_epistemic`'s belief wiring now REFUSES on a server with no
    // `ScopedPool` rather than falling back to the unstamped pool, so
    // `belief_wired` would be false for a reason that is not about this test.
    let server = build_scoped_test_server(pool.clone(), fixture::scoped_pool(&pool).await);
    let source = seed_claim(&pool, "will gain belief later", 0.5).await;
    let target = seed_claim(&pool, "dependent on source", 0.5).await;

    // ── Step 1: write the edge while A is still factorless ──────────────
    let first = parse_response(
        &do_link_epistemic(
            &server,
            &viewer,
            LinkEpistemicParams {
                source_claim_id: source.to_string(),
                target_claim_id: target.to_string(),
                relationship: "supports".to_string(),
                properties: None,
            },
            None,
        )
        .await
        .expect("factorless link must still succeed"),
    );
    assert!(first.was_created, "first call creates the durable edge");
    assert!(
        !first.belief_wired,
        "factorless source must not wire belief on first write"
    );
    assert!(
        read_betp(&pool, target).await.is_none(),
        "target belief must remain untouched while the source is factorless"
    );

    // ── Step 2: the source LATER gains a belief interval ─────────────────
    sqlx::query(
        "UPDATE claims SET belief = 0.9, plausibility = 0.9, pignistic_prob = 0.9 WHERE id = $1",
    )
    .bind(source)
    .execute(&pool)
    .await
    .expect("give the source a belief interval");

    // ── Step 3: re-assert the SAME edge — must wake up and wire now ──────
    let second = parse_response(
        &do_link_epistemic(
            &server,
            &viewer,
            LinkEpistemicParams {
                source_claim_id: source.to_string(),
                target_claim_id: target.to_string(),
                relationship: "supports".to_string(),
                properties: None,
            },
            None,
        )
        .await
        .expect("re-assert of the existing edge must succeed"),
    );

    assert!(
        !second.was_created,
        "the edge already exists — this call must not create a duplicate"
    );
    assert_eq!(
        edge_count(&pool, source, target, "supports").await,
        1,
        "re-asserting must not create a second edge row"
    );
    assert!(
        second.belief_wired,
        "backlog 8ef5cf61: a factorless edge must wake up and wire once its \
         source later gains belief, even though was_created=false on this call"
    );

    let betp = read_betp(&pool, target)
        .await
        .expect("target must now have a computed pignistic_prob");
    assert!(
        betp > 0.5,
        "the wake-up wire must raise the target's pignistic_prob above the \
         0.5 neutral point, got {betp}"
    );

    // Exactly one edge-factor BBA row must exist for this edge — the wake-up
    // must not be re-triggerable into duplicate rows on a further re-hit.
    let bba_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM mass_functions mf \
         JOIN edges e ON mf.slot_kind = 'edge' AND e.id = mf.slot_id \
         WHERE e.source_id = $1 AND e.target_id = $2 AND e.relationship = 'supports'",
    )
    .bind(source)
    .bind(target)
    .fetch_one(&pool)
    .await
    .expect("count edge-factor BBA rows");
    assert_eq!(
        bba_count, 1,
        "exactly one edge-factor BBA must exist after the wake-up wire"
    );

    // ── Step 4: a THIRD re-hit must be a stable no-op (idempotent wake-up) ─
    let pre_betp = read_betp(&pool, target).await.expect("betp present");
    let third = parse_response(
        &do_link_epistemic(
            &server,
            &viewer,
            LinkEpistemicParams {
                source_claim_id: source.to_string(),
                target_claim_id: target.to_string(),
                relationship: "supports".to_string(),
                properties: None,
            },
            None,
        )
        .await
        .expect("third re-assert must succeed"),
    );
    assert!(!third.was_created);
    assert!(
        !third.belief_wired,
        "once wired, further re-hits must not re-wire (BBA already exists for this edge)"
    );
    let post_betp = read_betp(&pool, target).await.expect("betp present");
    assert!(
        (post_betp - pre_betp).abs() < 1e-9,
        "a third re-hit must not move belief again: before={pre_betp}, after={post_betp}"
    );
    let bba_count_after_third: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM mass_functions mf \
         JOIN edges e ON mf.slot_kind = 'edge' AND e.id = mf.slot_id \
         WHERE e.source_id = $1 AND e.target_id = $2 AND e.relationship = 'supports'",
    )
    .bind(source)
    .bind(target)
    .fetch_one(&pool)
    .await
    .expect("count edge-factor BBA rows after third hit");
    assert_eq!(
        bba_count_after_third, 1,
        "no duplicate BBA row after a third re-hit on an already-wired edge"
    );
}

// ── validation: relationship not in the epistemic set ───────────────────────

#[sqlx::test(migrations = "../../migrations")]
async fn structural_relationship_is_rejected(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    // `link_epistemic`'s belief wiring now REFUSES on a server with no
    // `ScopedPool` rather than falling back to the unstamped pool, so
    // `belief_wired` would be false for a reason that is not about this test.
    let server = build_scoped_test_server(pool.clone(), fixture::scoped_pool(&pool).await);
    let source = seed_claim(&pool, "s", 0.5).await;
    let target = seed_claim(&pool, "t", 0.5).await;

    let err = do_link_epistemic(
        &server,
        &viewer,
        LinkEpistemicParams {
            source_claim_id: source.to_string(),
            target_claim_id: target.to_string(),
            // structural relationship — valid for link_hierarchical, rejected here
            relationship: "decomposes_to".to_string(),
            properties: None,
        },
        None,
    )
    .await
    .expect_err("decomposes_to must be rejected by the epistemic allow-list");
    let msg = err.message.to_string();
    assert!(msg.contains("invalid relationship"), "got: {msg}");
    assert!(
        msg.contains("supports"),
        "error should list the valid set; got: {msg}"
    );
    assert_eq!(
        edge_count(&pool, source, target, "decomposes_to").await,
        0,
        "no edge written on validation failure"
    );
}

// ── cites is accepted (structural, non-belief-affecting) — backlog 47afad2e ──

/// `cites` is accepted via the separate `STRUCTURAL_RELATIONSHIPS` allow-list
/// (kept apart from `EPISTEMIC_RELATIONSHIPS` so the coverage guard's
/// all-non-Neutral invariant stays intact — see `link_epistemic.rs`'s
/// `cites_is_structural_and_maps_to_neutral` unit test for that half). This
/// test proves the END-TO-END behavior through the same MCP path
/// `supports_raises_target_belief_and_is_idempotent` exercises above: the
/// edge is created, but — unlike `supports` — the target's belief does NOT
/// move, because `cites` maps to `RestrictionKind::Neutral` and
/// `auto_wire_edge_if_epistemic` no-ops on Neutral relationships.
#[sqlx::test(migrations = "../../migrations")]
async fn cites_edge_is_created_but_does_not_move_belief(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    // `link_epistemic`'s belief wiring now REFUSES on a server with no
    // `ScopedPool` rather than falling back to the unstamped pool, so
    // `belief_wired` would be false for a reason that is not about this test.
    let server = build_scoped_test_server(pool.clone(), fixture::scoped_pool(&pool).await);
    // Same high-commitment source as the `supports` test, so a failure to
    // no-op couldn't hide behind `SourceFactorless`.
    let source = seed_claim_with_belief(&pool, 0.9, 0.9, Some(0.9)).await;
    let target = seed_claim(&pool, "cited claim", 0.5).await;

    assert!(
        read_betp(&pool, target).await.is_none(),
        "target must start with NULL pignistic_prob (no BBA yet)"
    );

    let result = do_link_epistemic(
        &server,
        &viewer,
        LinkEpistemicParams {
            source_claim_id: source.to_string(),
            target_claim_id: target.to_string(),
            relationship: "cites".to_string(),
            properties: None,
        },
        None,
    )
    .await
    .expect("cites must be accepted by link_epistemic");
    let resp = parse_response(&result);

    assert!(resp.was_created, "first cites call must create the edge");
    assert_eq!(resp.relationship, "cites");
    assert!(
        !resp.belief_wired,
        "cites is structural/Neutral — it must NOT wire belief"
    );
    assert_eq!(
        edge_count(&pool, source, target, "cites").await,
        1,
        "exactly one cites edge must exist"
    );
    assert!(
        read_betp(&pool, target).await.is_none(),
        "target's pignistic_prob must remain NULL — a cites edge must not materialize a BBA"
    );

    // Idempotent re-hit: same as the epistemic relationships, a second call
    // with the same (source, target, relationship) must not create a
    // duplicate edge or attempt to re-wire.
    let second = do_link_epistemic(
        &server,
        &viewer,
        LinkEpistemicParams {
            source_claim_id: source.to_string(),
            target_claim_id: target.to_string(),
            relationship: "cites".to_string(),
            properties: None,
        },
        None,
    )
    .await
    .expect("re-hit must succeed (idempotent)");
    let second_resp = parse_response(&second);
    assert!(
        !second_resp.was_created,
        "re-hit must report was_created=false"
    );
    assert_eq!(
        edge_count(&pool, source, target, "cites").await,
        1,
        "re-hit must not create a duplicate edge"
    );
}

// ── qualifies is accepted (belief-neutral scope caveat) — backlog 99582af7 ──

/// `A qualifies B`: A bounds the conditions under which B applies, without
/// saying B is false. Before this relation existed a scope caveat could only be
/// wired as `contradicts`/`refutes`, which pushes B's belief down for a reason
/// that is not about B's truth.
///
/// Stronger than the `cites` test above on purpose: the target already CARRIES
/// a belief (wired by a `supports` edge in this same test, which also proves
/// this fixture wires a non-neutral relation), and the caveat's source has a
/// 0.9 interval. A `qualifies` that leaked into the Negative or Positive arm
/// would move that number; a NULL-belief target could hide it.
#[sqlx::test(migrations = "../../migrations")]
async fn qualifies_edge_is_created_but_does_not_move_belief(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = build_scoped_test_server(pool.clone(), fixture::scoped_pool(&pool).await);
    let evidence = seed_claim_with_belief(&pool, 0.9, 0.9, Some(0.9)).await;
    let caveat = seed_claim_with_belief(&pool, 0.9, 0.9, Some(0.9)).await;
    let hub = seed_claim(&pool, "anchor-design hub", 0.5).await;

    let support = do_link_epistemic(
        &server,
        &viewer,
        LinkEpistemicParams {
            source_claim_id: evidence.to_string(),
            target_claim_id: hub.to_string(),
            relationship: "supports".to_string(),
            properties: None,
        },
        None,
    )
    .await
    .expect("supports wire succeeds");
    assert!(
        parse_response(&support).belief_wired,
        "fixture: the supports edge must wire, so the hub has a belief to protect"
    );
    let before = read_betp(&pool, hub)
        .await
        .expect("hub has a pignistic_prob after the supports wire");

    let result = do_link_epistemic(
        &server,
        &viewer,
        LinkEpistemicParams {
            source_claim_id: caveat.to_string(),
            target_claim_id: hub.to_string(),
            relationship: "qualifies".to_string(),
            properties: Some(serde_json::json!({"condition": "1 M monovalent NaCl only"})),
        },
        None,
    )
    .await;
    assert!(
        result.is_ok(),
        "link_epistemic must accept 'qualifies', got {result:?}"
    );
    let resp = parse_response(&result.unwrap());

    assert!(
        resp.was_created,
        "first qualifies call must create the edge"
    );
    assert_eq!(resp.relationship, "qualifies");
    assert!(
        !resp.belief_wired,
        "qualifies is a belief-neutral scope caveat — it must NOT wire belief"
    );
    assert_eq!(
        resp.belief_target_claim_id,
        hub.to_string(),
        "qualifies is directional: the caveat points at the claim it bounds"
    );
    assert_eq!(edge_count(&pool, caveat, hub, "qualifies").await, 1);

    let after = read_betp(&pool, hub).await.expect("hub keeps its belief");
    assert!(
        (after - before).abs() < 1e-12,
        "a qualifies edge must not move the qualified claim's belief: {before} -> {after}"
    );
    let bbas: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM mass_functions mf \
         JOIN edges e ON mf.slot_kind = 'edge' AND e.id = mf.slot_id \
         WHERE e.source_id = $1 AND e.target_id = $2 AND e.relationship = 'qualifies'",
    )
    .bind(caveat)
    .bind(hub)
    .fetch_one(&pool)
    .await
    .expect("count qualifies BBAs");
    assert_eq!(
        bbas, 0,
        "no mass function may be materialized for a qualifies edge"
    );

    // Directionality, by behaviour: `hub qualifies caveat` is a DIFFERENT fact
    // from `caveat qualifies hub`, so it must be a new row. A symmetric
    // relation (`contradicts`, `corroborates`) dedups the unordered pair and
    // would return the forward edge with was_created=false here.
    let reverse = do_link_epistemic(
        &server,
        &viewer,
        LinkEpistemicParams {
            source_claim_id: hub.to_string(),
            target_claim_id: caveat.to_string(),
            relationship: "qualifies".to_string(),
            properties: None,
        },
        None,
    )
    .await
    .expect("the reverse qualifies call succeeds");
    let reverse = parse_response(&reverse);
    assert!(
        reverse.was_created,
        "'hub qualifies caveat' is not 'caveat qualifies hub': it must create its own edge, \
         not dedup onto the forward one"
    );
    assert_ne!(
        reverse.edge_id, resp.edge_id,
        "the reverse qualifies must be a distinct edge"
    );
    assert_eq!(edge_count(&pool, caveat, hub, "qualifies").await, 1);
    assert_eq!(edge_count(&pool, hub, caveat, "qualifies").await, 1);
}

// ── SAME_MEANING_AS is accepted (belief-neutral identity) — backlog c64875db ──

/// `A SAME_MEANING_AS B`: the two claims say the same thing and BOTH stay
/// current. It is the identity link that `EQUIVALENT_TO` used to be (backlog
/// f07e9624) under a name that does not differ from the evidential
/// `equivalent_to` only by case. `same_as` and `corroborates` both MOVE belief:
/// the `edges_auto_factor` trigger maps `same_as` (and the lower-case
/// `equivalent_to`) to a 0.95 `evidential_support` BP factor.
///
/// Pins the three neutral halves on a target that already carries a belief:
/// no BBA, no change to the target's pignistic probability, and no BP factor
/// row keyed on the edge. The relationship is stored in its exact upper-case
/// spelling. It is directional: the reverse call writes its own edge.
#[sqlx::test(migrations = "../../migrations")]
async fn same_meaning_as_edge_is_created_without_belief_or_bp_factor(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = build_scoped_test_server(pool.clone(), fixture::scoped_pool(&pool).await);
    let evidence = seed_claim_with_belief(&pool, 0.9, 0.9, Some(0.9)).await;
    let twin = seed_claim_with_belief(&pool, 0.9, 0.9, Some(0.9)).await;
    let hub = seed_claim(&pool, "restated finding", 0.5).await;

    let support = do_link_epistemic(
        &server,
        &viewer,
        LinkEpistemicParams {
            source_claim_id: evidence.to_string(),
            target_claim_id: hub.to_string(),
            relationship: "supports".to_string(),
            properties: None,
        },
        None,
    )
    .await
    .expect("supports wire succeeds");
    assert!(
        parse_response(&support).belief_wired,
        "fixture: the supports edge must wire, so the hub has a belief to protect"
    );
    let before = read_betp(&pool, hub)
        .await
        .expect("hub has a pignistic_prob after the supports wire");

    let result = do_link_epistemic(
        &server,
        &viewer,
        LinkEpistemicParams {
            source_claim_id: twin.to_string(),
            target_claim_id: hub.to_string(),
            relationship: "SAME_MEANING_AS".to_string(),
            properties: None,
        },
        None,
    )
    .await;
    assert!(
        result.is_ok(),
        "link_epistemic must accept 'SAME_MEANING_AS', got {result:?}"
    );
    let resp = parse_response(&result.unwrap());
    assert!(
        resp.was_created,
        "first SAME_MEANING_AS call must create the edge"
    );
    assert_eq!(resp.relationship, "SAME_MEANING_AS");
    assert!(
        !resp.belief_wired,
        "SAME_MEANING_AS is belief-neutral — it must NOT wire belief"
    );
    assert_eq!(
        edge_count(&pool, twin, hub, "SAME_MEANING_AS").await,
        1,
        "stored in the exact upper-case spelling"
    );

    let after = read_betp(&pool, hub).await.expect("hub keeps its belief");
    assert!(
        (after - before).abs() < 1e-12,
        "a SAME_MEANING_AS edge must not move the target's belief: {before} -> {after}"
    );
    let bbas: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM mass_functions WHERE slot_kind = 'edge' AND slot_id = $1::uuid",
    )
    .bind(&resp.edge_id)
    .fetch_one(&pool)
    .await
    .expect("count SAME_MEANING_AS BBAs");
    assert_eq!(
        bbas, 0,
        "no mass function may be materialized for SAME_MEANING_AS"
    );
    let factors: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM factors WHERE properties->>'source_edge_id' = $1")
            .bind(&resp.edge_id)
            .fetch_one(&pool)
            .await
            .expect("count BP factors keyed on the edge");
    assert_eq!(
        factors, 0,
        "no BP factor may be created for a SAME_MEANING_AS edge (it is the neutral link)"
    );

    // Directional: the reverse is a second edge, not a dedup onto the first.
    let reverse = parse_response(
        &do_link_epistemic(
            &server,
            &viewer,
            LinkEpistemicParams {
                source_claim_id: hub.to_string(),
                target_claim_id: twin.to_string(),
                relationship: "SAME_MEANING_AS".to_string(),
                properties: None,
            },
            None,
        )
        .await
        .expect("the reverse SAME_MEANING_AS is accepted"),
    );
    assert!(reverse.was_created, "SAME_MEANING_AS is directional");
    assert_ne!(reverse.edge_id, resp.edge_id);
}

/// Every spelling of `equivalent_to` is refused BY NAME, with a pointer to
/// both choices (backlog c64875db): `SAME_MEANING_AS` for the identity link,
/// the lower-case `equivalent_to` (HTTP) for evidence of equivalence. Nothing
/// is written: no edge, no `edge.added` event, no BP factor, no BBA. That
/// includes the re-hit of a pair that already holds a legacy `EQUIVALENT_TO`
/// row, which before answered `was_created=false` and now leaves the row
/// exactly as it was.
#[sqlx::test(migrations = "../../migrations")]
async fn every_spelling_of_equivalent_to_is_refused_with_both_choices(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = build_scoped_test_server(pool.clone(), fixture::scoped_pool(&pool).await);
    let twin = seed_claim_with_belief(&pool, 0.9, 0.9, Some(0.9)).await;
    let hub = seed_claim(&pool, "restated finding", 0.5).await;
    let legacy_a = seed_claim_with_belief(&pool, 0.9, 0.9, Some(0.9)).await;
    let legacy_b = seed_claim(&pool, "legacy restatement", 0.5).await;
    // A legacy EQUIVALENT_TO row as link_epistemic wrote it before the rename:
    // attested with this server's key.
    let legacy_edge = {
        let key = server
            .edge_signing_key()
            .await
            .expect("the server's edge key");
        let mut conn = pool.acquire().await.expect("conn");
        let (row, created) = epigraph_db::EdgeRepository::create_if_not_exists_signed_conn(
            &mut conn,
            Some(key),
            legacy_a,
            "claim",
            legacy_b,
            "claim",
            "EQUIVALENT_TO",
            None,
            None,
            None,
        )
        .await
        .expect("seed a signed legacy EQUIVALENT_TO row");
        assert!(created);
        row.id
    };
    let legacy_check = |pool: PgPool| async move {
        let (_scoped, admin) = fixture::bypass(&pool).await;
        let mut conn = pool.acquire().await.expect("conn");
        epigraph_db::repos::edge_signature::EdgeSignatureRepository::verify_conn(
            &mut conn,
            &admin,
            legacy_edge,
        )
        .await
        .expect("verify")
        .expect("the legacy edge is readable")
    };
    let signed = legacy_check(pool.clone()).await;
    assert!(
        signed.signed && signed.signature_valid && signed.content_matches == Some(true),
        "fixture: the legacy EQUIVALENT_TO edge is attested: {signed:?}"
    );
    let legacy_row = |pool: PgPool| async move {
        sqlx::query_as::<
            _,
            (
                String,
                Option<chrono::DateTime<chrono::Utc>>,
                Option<serde_json::Value>,
            ),
        >("SELECT relationship, valid_to, properties FROM edges WHERE id = $1")
        .bind(legacy_edge)
        .fetch_one(&pool)
        .await
        .expect("read the legacy row")
    };
    let legacy_before = legacy_row(pool.clone()).await;

    let totals = |pool: PgPool| async move {
        let edges: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM edges")
            .fetch_one(&pool)
            .await
            .expect("count edges");
        let events: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM events WHERE event_type = 'edge.added'")
                .fetch_one(&pool)
                .await
                .expect("count edge.added events");
        let factors: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM factors")
            .fetch_one(&pool)
            .await
            .expect("count factors");
        let bbas: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mass_functions")
            .fetch_one(&pool)
            .await
            .expect("count mass functions");
        (edges, events, factors, bbas)
    };
    let before = totals(pool.clone()).await;

    for (source, target, relationship) in [
        (twin, hub, "EQUIVALENT_TO"),
        (twin, hub, "equivalent_to"),
        (twin, hub, "Equivalent_To"),
        (legacy_a, legacy_b, "EQUIVALENT_TO"),
    ] {
        let err = do_link_epistemic(
            &server,
            &viewer,
            LinkEpistemicParams {
                source_claim_id: source.to_string(),
                target_claim_id: target.to_string(),
                relationship: relationship.to_string(),
                properties: None,
            },
            None,
        )
        .await
        .expect_err("every spelling of equivalent_to must be refused");
        assert_eq!(
            err.code,
            rmcp::model::ErrorCode::INVALID_PARAMS,
            "{relationship}: {err:?}"
        );
        assert_eq!(
            err.message,
            epigraph_core::edge::relationships::EQUIVALENT_TO_NOT_WRITTEN,
            "{relationship}: the refusal names both choices"
        );
        for choice in ["SAME_MEANING_AS", "equivalent_to", "evidential_support"] {
            assert!(
                err.message.contains(choice),
                "{relationship}: {}",
                err.message
            );
        }
    }

    assert_eq!(
        totals(pool.clone()).await,
        before,
        "a refused equivalent_to write must write nothing (edges, events, factors, BBAs)"
    );
    assert_eq!(edge_count(&pool, twin, hub, "EQUIVALENT_TO").await, 0);

    // The identity link over the legacy pair is written under its new name,
    // beside the legacy row rather than over it.
    let renamed = parse_response(
        &do_link_epistemic(
            &server,
            &viewer,
            LinkEpistemicParams {
                source_claim_id: legacy_a.to_string(),
                target_claim_id: legacy_b.to_string(),
                relationship: "SAME_MEANING_AS".to_string(),
                properties: None,
            },
            None,
        )
        .await
        .expect("SAME_MEANING_AS over the legacy pair is accepted"),
    );
    assert!(renamed.was_created);
    assert_ne!(renamed.edge_id, legacy_edge.to_string());

    assert_eq!(
        legacy_row(pool.clone()).await,
        legacy_before,
        "the legacy EQUIVALENT_TO row is not modified"
    );
    let still = legacy_check(pool.clone()).await;
    assert!(
        still.signed && still.signature_valid && still.content_matches == Some(true),
        "the legacy EQUIVALENT_TO edge still verifies against its stored row: {still:?}"
    );
}

/// The contract text an agent reads names the neutral identity link and the
/// evidential equivalence, and no longer offers `EQUIVALENT_TO`.
#[test]
fn the_contract_advertises_same_meaning_as_and_equivalent_to() {
    let tools = epigraph_mcp::EpiGraphMcpFull::all_tools_json();
    let tool = tools
        .as_array()
        .expect("all_tools_json returns an array")
        .iter()
        .find(|t| t["name"] == "link_epistemic")
        .expect("link_epistemic is registered")
        .clone();
    let description = tool["description"].as_str().expect("description");
    let relationship = tool["inputSchema"]["properties"]["relationship"]["description"]
        .as_str()
        .expect("relationship parameter has a description");
    for (what, text) in [("description", description), ("relationship", relationship)] {
        assert!(
            text.contains(
                "SAME_MEANING_AS (an identity assertion: the two claims say the same thing and \
                 both stay current; moves no belief)"
            ),
            "link_epistemic's {what} must advertise SAME_MEANING_AS as belief-neutral; got: {text}"
        );
        assert!(
            text.contains("equivalent_to") && text.contains("evidential_support"),
            "link_epistemic's {what} must say where the evidential equivalent_to goes; got: {text}"
        );
        assert!(
            !text.contains("EQUIVALENT_TO (the two claims"),
            "link_epistemic's {what} must no longer offer EQUIVALENT_TO; got: {text}"
        );
    }
}

// ── validation: supersedes is excluded (belongs to supersede_claim) ─────────

#[sqlx::test(migrations = "../../migrations")]
async fn supersedes_is_rejected(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    // `link_epistemic`'s belief wiring now REFUSES on a server with no
    // `ScopedPool` rather than falling back to the unstamped pool, so
    // `belief_wired` would be false for a reason that is not about this test.
    let server = build_scoped_test_server(pool.clone(), fixture::scoped_pool(&pool).await);
    let source = seed_claim(&pool, "newer", 0.5).await;
    let target = seed_claim(&pool, "older", 0.5).await;

    let err = do_link_epistemic(
        &server,
        &viewer,
        LinkEpistemicParams {
            source_claim_id: source.to_string(),
            target_claim_id: target.to_string(),
            relationship: "supersedes".to_string(),
            properties: None,
        },
        None,
    )
    .await
    .expect_err("supersedes must be rejected — it has dedicated semantics in supersede_claim");
    assert!(
        err.message.to_string().contains("invalid relationship"),
        "got: {}",
        err.message
    );
    assert_eq!(
        edge_count(&pool, source, target, "supersedes").await,
        0,
        "no supersedes edge written"
    );
}

// ── validation: AUTHORED is the act's alone (backlog 5fb527c4) ──────────────

/// Backlog 5fb527c4 (a): `link_epistemic` refuses `AUTHORED` by name and code
/// (AUT01), in every spelling but the lower-case `authored`, rather than with
/// the allow-list's generic "invalid relationship", and writes nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn authored_is_refused_by_name_and_code(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = build_scoped_test_server(pool.clone(), fixture::scoped_pool(&pool).await);
    let source = seed_claim(&pool, "an authored source", 0.5).await;
    let target = seed_claim(&pool, "an authored target", 0.5).await;

    for relationship in ["AUTHORED", "Authored"] {
        let err = do_link_epistemic(
            &server,
            &viewer,
            LinkEpistemicParams {
                source_claim_id: source.to_string(),
                target_claim_id: target.to_string(),
                relationship: relationship.to_string(),
                properties: None,
            },
            None,
        )
        .await
        .expect_err("AUTHORED is written only by the act paths");
        assert_eq!(
            err.message,
            epigraph_db::AUTHORED_ACT_ONLY_REFUSAL,
            "{relationship}: the coded act-only refusal"
        );
        assert_eq!(
            edge_count(&pool, source, target, relationship).await,
            0,
            "{relationship}: nothing written"
        );
    }
}

// ── validation: CORROBORATED is the re-assertion acts' alone (P4) ───────────

/// Ownership spec P4: `link_epistemic` refuses `CORROBORATED` by name and
/// code (COR01) in EVERY spelling, the lower-case one included, rather than
/// with the allow-list's generic "invalid relationship", and writes nothing.
/// `link_epistemic` and `batch_link_epistemic` refuse the act-only
/// `CORROBORATED` in every ASCII spelling with the coded text, and write
/// nothing. CONTROL: `corroborates`, in either spelling, passes the shared
/// check and is written. Run on the superuser harness and on the application
/// role (both pools `epigraph_app`), so the refusal cannot depend on the login.
async fn assert_corroborated_refused_by_both_link_tools(pool: &PgPool, server: &EpiGraphMcpFull) {
    let viewer = fixture::public_viewer(pool).await;
    let source = seed_claim(pool, "a corroborated source", 0.5).await;
    let target = seed_claim(pool, "a corroborated target", 0.5).await;

    for relationship in [
        "CORROBORATED",
        "Corroborated",
        "corroborated",
        "cOrRoBoRaTeD",
    ] {
        let err = do_link_epistemic(
            server,
            &viewer,
            LinkEpistemicParams {
                source_claim_id: source.to_string(),
                target_claim_id: target.to_string(),
                relationship: relationship.to_string(),
                properties: None,
            },
            None,
        )
        .await
        .expect_err("CORROBORATED is written only by the re-assertion acts");
        assert_eq!(
            err.message,
            epigraph_db::CORROBORATED_ACT_ONLY_REFUSAL,
            "{relationship}: link_epistemic answers the coded act-only refusal"
        );

        let resp = first_text(
            &batch_link_epistemic(
                server,
                &viewer,
                BatchLinkEpistemicParams {
                    edges: vec![BatchLinkEpistemicEdge {
                        source_claim_id: source.to_string(),
                        target_claim_id: target.to_string(),
                        relationship: relationship.to_string(),
                        properties: None,
                    }],
                    mode: None,
                    dry_run: None,
                },
                None,
            )
            .await
            .expect("a per_edge batch reports a rejected row, it does not fail the call"),
        );
        let row = &resp["results"][0];
        assert_eq!(row["status"], "rejected", "{relationship}: {resp}");
        assert_eq!(
            row["error"].as_str(),
            Some(epigraph_db::CORROBORATED_ACT_ONLY_REFUSAL),
            "{relationship}: batch_link_epistemic answers the coded refusal: {resp}"
        );
        assert_eq!(
            edge_count(pool, source, target, relationship).await,
            0,
            "{relationship}: nothing written"
        );
    }
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM edges WHERE source_id = $1 AND target_id = $2"
        )
        .bind(source)
        .bind(target)
        .fetch_one(pool)
        .await
        .expect("count edges"),
        0,
        "no edge of any spelling between the pair"
    );

    for relationship in ["corroborates", "CORROBORATES"] {
        epigraph_mcp::tools::link_epistemic::check_link_request(
            &source.to_string(),
            &target.to_string(),
            relationship,
            None,
        )
        .unwrap_or_else(|e| panic!("CONTROL: {relationship} passes the check: {}", e.message));
    }
    do_link_epistemic(
        server,
        &viewer,
        LinkEpistemicParams {
            source_claim_id: source.to_string(),
            target_claim_id: target.to_string(),
            relationship: "corroborates".to_string(),
            properties: None,
        },
        None,
    )
    .await
    .expect("CONTROL: corroborates is written");
    // A symmetric relationship may be stored in either orientation.
    assert_eq!(
        edge_count(pool, source, target, "corroborates").await
            + edge_count(pool, target, source, "corroborates").await,
        1,
        "CONTROL: one corroborates edge"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn corroborated_is_refused_by_name_and_code(pool: PgPool) {
    let server = build_scoped_test_server(pool.clone(), fixture::scoped_pool(&pool).await);
    assert_corroborated_refused_by_both_link_tools(&pool, &server).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn corroborated_is_refused_by_name_and_code_on_the_app_role(pool: PgPool) {
    let url = fixture::database_url_for(&pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let plain = fixture::downgraded_pool(&pool, "epigraph_app").await;
    let (role, bypass): (String, bool) = sqlx::query_as(
        "SELECT current_user::text, rolbypassrls FROM pg_roles WHERE rolname = current_user",
    )
    .fetch_one(&plain)
    .await
    .expect("read the role");
    assert!(
        role == "epigraph_app" && !bypass,
        "PREMISE: the server runs on the application role without bypass ({role}, {bypass})"
    );
    let server = build_scoped_test_server(plain, scoped);
    assert_corroborated_refused_by_both_link_tools(&pool, &server).await;
}

// ── validation: self-loop ───────────────────────────────────────────────────

#[sqlx::test(migrations = "../../migrations")]
async fn self_loop_is_rejected(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    // `link_epistemic`'s belief wiring now REFUSES on a server with no
    // `ScopedPool` rather than falling back to the unstamped pool, so
    // `belief_wired` would be false for a reason that is not about this test.
    let server = build_scoped_test_server(pool.clone(), fixture::scoped_pool(&pool).await);
    let claim = seed_claim(&pool, "loop", 0.5).await;

    let err = do_link_epistemic(
        &server,
        &viewer,
        LinkEpistemicParams {
            source_claim_id: claim.to_string(),
            target_claim_id: claim.to_string(),
            relationship: "supports".to_string(),
            properties: None,
        },
        None,
    )
    .await
    .expect_err("self-loops must be rejected");
    assert!(
        err.message.to_lowercase().contains("self-loop"),
        "error should mention self-loops; got: {}",
        err.message
    );
}

// ── 404-equivalent: missing target claim ────────────────────────────────────

#[sqlx::test(migrations = "../../migrations")]
async fn missing_target_claim_is_rejected(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    // `link_epistemic`'s belief wiring now REFUSES on a server with no
    // `ScopedPool` rather than falling back to the unstamped pool, so
    // `belief_wired` would be false for a reason that is not about this test.
    let server = build_scoped_test_server(pool.clone(), fixture::scoped_pool(&pool).await);
    let source = seed_claim_with_belief(&pool, 0.9, 0.9, Some(0.9)).await;
    let bogus = Uuid::new_v4();

    let err = do_link_epistemic(
        &server,
        &viewer,
        LinkEpistemicParams {
            source_claim_id: source.to_string(),
            target_claim_id: bogus.to_string(),
            relationship: "supports".to_string(),
            properties: None,
        },
        None,
    )
    .await
    .expect_err("missing target claim must error");
    let msg = err.message.to_string();
    assert!(
        msg.contains("target_claim_id") && msg.contains(&bogus.to_string()),
        "error should identify the missing side and its UUID; got: {msg}"
    );
}

// ── symmetric relationships dedup on the UNORDERED pair (backlog 9a0bd3e2) ──

/// Count `relationship` edges between `a` and `b` in EITHER direction. It
/// counts ROWS describing the pair, as any row-counting measure would, which is
/// exactly the number the directional write path inflated. (The silence alarm
/// no longer counts rows: `epigraph_db::ConflictDensityRepository` counts
/// unordered claim pairs.)
async fn symmetric_edge_count(pool: &PgPool, a: Uuid, b: Uuid, relationship: &str) -> i64 {
    sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM edges \
         WHERE ((source_id = $1 AND target_id = $2) OR (source_id = $2 AND target_id = $1)) \
           AND relationship = $3",
    )
    .bind(a)
    .bind(b)
    .bind(relationship)
    .fetch_one(pool)
    .await
    .expect("count symmetric edges")
}

/// `contradicts` is semantically symmetric: "A contradicts B" and "B
/// contradicts A" are ONE disagreement. Filing both orders must leave ONE row.
///
/// Pre-fix, `do_link_epistemic` routed every relationship through the
/// directional `EdgeRepository::create_if_not_exists`, whose idempotency key is
/// the ordered `(source, target, relationship)` triple — so the reverse call
/// matched nothing and inserted a second row, so any measure that counts rows
/// read one dispute as two.
#[sqlx::test(migrations = "../../migrations")]
async fn contradicts_filed_in_both_orders_collapses_to_one_edge(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    // `link_epistemic`'s belief wiring now REFUSES on a server with no
    // `ScopedPool` rather than falling back to the unstamped pool, so
    // `belief_wired` would be false for a reason that is not about this test.
    let server = build_scoped_test_server(pool.clone(), fixture::scoped_pool(&pool).await);
    let a = seed_claim_with_belief(&pool, 0.9, 0.9, Some(0.9)).await;
    let b = seed_claim(&pool, "the disputed claim", 0.5).await;

    let forward = parse_response(
        &do_link_epistemic(
            &server,
            &viewer,
            LinkEpistemicParams {
                source_claim_id: a.to_string(),
                target_claim_id: b.to_string(),
                relationship: "contradicts".to_string(),
                properties: None,
            },
            None,
        )
        .await
        .expect("A contradicts B"),
    );
    assert!(forward.was_created, "the first order creates the row");
    assert_eq!(
        forward.belief_target_claim_id,
        b.to_string(),
        "on a fresh insert the belief target is the caller's target"
    );

    // Same fact, opposite argument order.
    let reverse = parse_response(
        &do_link_epistemic(
            &server,
            &viewer,
            LinkEpistemicParams {
                source_claim_id: b.to_string(),
                target_claim_id: a.to_string(),
                relationship: "contradicts".to_string(),
                properties: None,
            },
            None,
        )
        .await
        .expect("B contradicts A"),
    );

    assert!(
        !reverse.was_created,
        "the reverse order describes the SAME disagreement — it must not create \
         a second row"
    );
    assert_eq!(
        reverse.edge_id, forward.edge_id,
        "the reverse call must resolve to the edge the forward call created"
    );
    assert_eq!(
        symmetric_edge_count(&pool, a, b, "contradicts").await,
        1,
        "one disagreement must be ONE row — this count is what any \
         row-counting measure reads"
    );
}

/// The same collapse for `corroborates`, the other semantically symmetric
/// member of the epistemic set.
///
/// NOTE the casing caveat documented on `SYMMETRIC_RELATIONSHIPS`: this
/// unifies the two call ORDERS of `link_epistemic`'s lowercase
/// `corroborates`. It does NOT unify with the cross-source matcher's
/// upper-case `CORROBORATES`, which dedup treats as a different relationship
/// entirely — asserted below so the limit of this fix is pinned, not implied.
#[sqlx::test(migrations = "../../migrations")]
async fn corroborates_filed_in_both_orders_collapses_to_one_edge(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    // `link_epistemic`'s belief wiring now REFUSES on a server with no
    // `ScopedPool` rather than falling back to the unstamped pool, so
    // `belief_wired` would be false for a reason that is not about this test.
    let server = build_scoped_test_server(pool.clone(), fixture::scoped_pool(&pool).await);
    let a = seed_claim_with_belief(&pool, 0.9, 0.9, Some(0.9)).await;
    let b = seed_claim(&pool, "the corroborated claim", 0.5).await;

    for (src, tgt) in [(a, b), (b, a)] {
        do_link_epistemic(
            &server,
            &viewer,
            LinkEpistemicParams {
                source_claim_id: src.to_string(),
                target_claim_id: tgt.to_string(),
                relationship: "corroborates".to_string(),
                properties: None,
            },
            None,
        )
        .await
        .expect("corroborates link");
    }

    assert_eq!(
        symmetric_edge_count(&pool, a, b, "corroborates").await,
        1,
        "both orders of `corroborates` must collapse to one row"
    );
    assert_eq!(
        symmetric_edge_count(&pool, a, b, "CORROBORATES").await,
        0,
        "scope pin: dedup is byte-exact on `relationship`, so the lowercase \
         link_epistemic edge is NOT the matcher's upper-case CORROBORATES"
    );
}

/// The mirror-image guard: DIRECTIONAL relationships must NOT be collapsed.
///
/// "A supports B" and "B supports A" are two different assertions (mutual
/// support), and each is its own DS factor — one on B's belief, one on A's.
/// Adding `supports` (or `refutes`/`generalizes`/`specializes`/`elaborates`)
/// to `SYMMETRIC_RELATIONSHIPS` would silently erase one of them. This test
/// fails the moment someone does.
#[sqlx::test(migrations = "../../migrations")]
async fn supports_filed_in_both_orders_stays_two_directional_edges(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    // `link_epistemic`'s belief wiring now REFUSES on a server with no
    // `ScopedPool` rather than falling back to the unstamped pool, so
    // `belief_wired` would be false for a reason that is not about this test.
    let server = build_scoped_test_server(pool.clone(), fixture::scoped_pool(&pool).await);
    let a = seed_claim_with_belief(&pool, 0.9, 0.9, Some(0.9)).await;
    let b = seed_claim_with_belief(&pool, 0.9, 0.9, Some(0.9)).await;

    for (src, tgt) in [(a, b), (b, a)] {
        let resp = parse_response(
            &do_link_epistemic(
                &server,
                &viewer,
                LinkEpistemicParams {
                    source_claim_id: src.to_string(),
                    target_claim_id: tgt.to_string(),
                    relationship: "supports".to_string(),
                    properties: None,
                },
                None,
            )
            .await
            .expect("supports link"),
        );
        assert!(
            resp.was_created,
            "each direction of `supports` is a distinct assertion and must \
             create its own row"
        );
    }

    assert_eq!(
        symmetric_edge_count(&pool, a, b, "supports").await,
        2,
        "mutual support is TWO assertions — collapsing them would erase one \
         claim's evidence for the other"
    );
    assert_eq!(edge_count(&pool, a, b, "supports").await, 1);
    assert_eq!(edge_count(&pool, b, a, "supports").await, 1);
}

/// Belief semantics of the collapse, not just the row count.
///
/// The BBA an epistemic edge materializes is keyed on `edge_id` and encodes
/// "source's interval restricts target". Once both orders share ONE row, a
/// reverse-order re-assertion must wire the STORED orientation, otherwise the
/// factor attached to that edge_id would describe the opposite of the row it
/// hangs on.
///
/// Sequenced to force the decision to matter: the row is written while its
/// stored source A is factorless (no BBA materialized, nothing wired), A then
/// gains belief, and the wake-up is triggered by a call in the REVERSE order.
/// The wire must therefore run A→B — moving B's belief, not A's — even though
/// this caller named A as its target.
#[sqlx::test(migrations = "../../migrations")]
async fn reverse_order_rehit_wires_the_stored_orientation(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    // `link_epistemic`'s belief wiring now REFUSES on a server with no
    // `ScopedPool` rather than falling back to the unstamped pool, so
    // `belief_wired` would be false for a reason that is not about this test.
    let server = build_scoped_test_server(pool.clone(), fixture::scoped_pool(&pool).await);
    let a = seed_claim(&pool, "stored source, factorless at first", 0.5).await;
    let b = seed_claim(&pool, "stored target", 0.5).await;

    // Row is written A → B, but A has no interval yet so nothing is wired.
    let first = parse_response(
        &do_link_epistemic(
            &server,
            &viewer,
            LinkEpistemicParams {
                source_claim_id: a.to_string(),
                target_claim_id: b.to_string(),
                relationship: "contradicts".to_string(),
                properties: None,
            },
            None,
        )
        .await
        .expect("A contradicts B"),
    );
    assert!(first.was_created && !first.belief_wired);

    // BOTH claims now gain identical belief intervals. This is what makes the
    // test discriminating rather than merely descriptive: with either endpoint
    // able to act as a source, the two candidate orientations produce
    // OPPOSITE, mutually exclusive outcomes on the same edge_id —
    //   stored  (A -> B): B is recomputed and drops, A keeps its 0.9
    //   caller  (B -> A): A is recomputed and drops, B keeps its 0.9
    // and `auto_wire_edge_if_epistemic` materializes at most one BBA per
    // edge_id, so exactly one of them can happen.
    sqlx::query(
        "UPDATE claims SET belief = 0.9, plausibility = 0.9, pignistic_prob = 0.9 \
         WHERE id = ANY($1)",
    )
    .bind(vec![a, b])
    .execute(&pool)
    .await
    .expect("give both claims a belief interval");

    // Wake-up arrives in the REVERSE order: caller says "B contradicts A".
    let reverse = parse_response(
        &do_link_epistemic(
            &server,
            &viewer,
            LinkEpistemicParams {
                source_claim_id: b.to_string(),
                target_claim_id: a.to_string(),
                relationship: "contradicts".to_string(),
                properties: None,
            },
            None,
        )
        .await
        .expect("B contradicts A"),
    );

    assert!(!reverse.was_created, "same disagreement, one row");
    assert!(
        reverse.belief_wired,
        "no BBA has ever been materialized for this edge, and both endpoints \
         now carry an interval, so the wake-up must fire"
    );
    assert_eq!(
        reverse.belief_target_claim_id,
        b.to_string(),
        "the wire follows the ROW's orientation (A -> B), so the belief that \
         moved is B's — the caller's SOURCE, not its target. The response must \
         say so rather than leave the caller to assume its own target_claim_id"
    );

    let b_betp = read_betp(&pool, b)
        .await
        .expect("B is the stored target, so B is what the recompute wrote");
    assert!(
        b_betp < 0.5,
        "a contradicts factor from a high-belief source must push B below the \
         0.5 neutral point, got {b_betp}"
    );
    let a_betp = read_betp(&pool, a)
        .await
        .expect("A still carries the interval the UPDATE gave it");
    assert!(
        (a_betp - 0.9).abs() < 1e-9,
        "A is the stored SOURCE and must be left exactly as seeded (0.9). \
         Wiring the caller's orientation (B -> A) instead would have recomputed \
         A downward, so any drift here means the orientation was taken from the \
         argument order rather than the row. Got {a_betp}"
    );
}

// ── the contract an agent reads ─────────────────────────────────────────────

/// An agent picks a relationship from the tool description and the
/// `relationship` parameter's schema text, not from the source. A `qualifies`
/// the validator accepts but neither text names would leave caveats filed as
/// `contradicts` exactly as before (backlog 99582af7). Pins both texts
/// positively: the relation is named, and so is the fact that it moves no
/// belief.
#[test]
fn the_contract_advertises_qualifies_as_a_belief_neutral_scope_caveat() {
    let tools = epigraph_mcp::EpiGraphMcpFull::all_tools_json();
    let tool = tools
        .as_array()
        .expect("all_tools_json returns an array")
        .iter()
        .find(|t| t["name"] == "link_epistemic")
        .expect("link_epistemic is registered")
        .clone();
    let description = tool["description"]
        .as_str()
        .expect("link_epistemic has a description");
    let relationship = tool["inputSchema"]["properties"]["relationship"]["description"]
        .as_str()
        .expect("relationship parameter has a description");
    for (what, text) in [("description", description), ("relationship", relationship)] {
        assert!(
            text.contains(
                "qualifies (a scope caveat: the source bounds the conditions under which the target applies; moves no belief)"
            ),
            "link_epistemic's {what} must advertise qualifies as a belief-neutral scope caveat; got: {text}"
        );
    }
}

// ── belief_wired=false names its reason (backlog 0a996437) ──────────────────

/// Call `link_epistemic` and return the raw response JSON, so the reason field
/// is read as a key (absent on a pre-fix build, which then fails on the
/// assertion rather than on the build).
async fn link_raw(
    server: &epigraph_mcp::EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    source: Uuid,
    target: Uuid,
    relationship: &str,
) -> serde_json::Value {
    let result = do_link_epistemic(
        server,
        viewer,
        LinkEpistemicParams {
            source_claim_id: source.to_string(),
            target_claim_id: target.to_string(),
            relationship: relationship.to_string(),
            properties: None,
        },
        None,
    )
    .await
    .unwrap_or_else(|e| panic!("link_epistemic {relationship}: {e:?}"));
    let text = result
        .content
        .first()
        .and_then(|c| c.as_text())
        .map(|t| t.text.clone())
        .expect("text content");
    serde_json::from_str(&text).expect("response JSON")
}

/// Every `belief_wired=false` used to look the same. Each cause the tool can
/// tell apart now comes back as `belief_wired_reason`; a successful wire
/// carries none.
#[sqlx::test(migrations = "../../migrations")]
async fn belief_wired_false_names_its_reason(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = build_scoped_test_server(pool.clone(), fixture::scoped_pool(&pool).await);

    // 1. A source with a truth_value but NULL belief columns.
    let factorless = seed_claim(&pool, "0a996437 factorless source", 0.63).await;
    let t1 = seed_claim(&pool, "0a996437 target 1", 0.5).await;
    let r = link_raw(&server, &viewer, factorless, t1, "supports").await;
    assert_eq!(r["belief_wired"], false, "{r}");
    assert_eq!(r["belief_wired_reason"], "source_has_no_belief", "{r}");

    // 2. A successful wire carries no reason; its re-hit is `already_wired`.
    let believed = seed_claim_with_belief(&pool, 0.9, 0.9, Some(0.9)).await;
    let t2 = seed_claim(&pool, "0a996437 target 2", 0.5).await;
    let wired = link_raw(&server, &viewer, believed, t2, "supports").await;
    assert_eq!(wired["belief_wired"], true, "{wired}");
    assert!(
        wired
            .get("belief_wired_reason")
            .is_none_or(serde_json::Value::is_null),
        "a successful wire names no failure reason: {wired}"
    );
    let rehit = link_raw(&server, &viewer, believed, t2, "supports").await;
    assert_eq!(rehit["was_created"], false, "{rehit}");
    assert_eq!(rehit["belief_wired"], false, "{rehit}");
    assert_eq!(rehit["belief_wired_reason"], "already_wired", "{rehit}");

    // 3. A structural relationship never wires.
    let t3 = seed_claim(&pool, "0a996437 target 3", 0.5).await;
    let cites = link_raw(&server, &viewer, believed, t3, "cites").await;
    assert_eq!(cites["belief_wired"], false, "{cites}");
    assert_eq!(
        cites["belief_wired_reason"], "structural_relationship",
        "{cites}"
    );

    // 4. A refuted contradictor restricts to the vacuous interval.
    let refuted = seed_claim_with_belief(&pool, 0.0, 0.0, Some(0.0)).await;
    let t4 = seed_claim(&pool, "0a996437 target 4", 0.5).await;
    let vac = link_raw(&server, &viewer, refuted, t4, "contradicts").await;
    assert_eq!(vac["belief_wired"], false, "{vac}");
    assert_eq!(vac["belief_wired_reason"], "vacuous_source_mass", "{vac}");

    // 5. A wiring that FAILS inside the engine is `refused_or_failed`, not
    // `already_wired`: the edge is new, so the pre-read knows it was not
    // wired, and the engine's own write of the edge's mass function is made
    // to raise. The engine rolls back to its savepoint, so the edge itself
    // still commits.
    sqlx::query(
        "CREATE FUNCTION test_0a996437_refuse_bba() RETURNS trigger \
         LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'test: BBA write refused'; END $$",
    )
    .execute(&pool)
    .await
    .expect("create refusing trigger function");
    sqlx::query(
        "CREATE TRIGGER test_0a996437_refuse_bba BEFORE INSERT ON mass_functions \
         FOR EACH ROW EXECUTE FUNCTION test_0a996437_refuse_bba()",
    )
    .execute(&pool)
    .await
    .expect("create refusing trigger");
    let t5 = seed_claim(&pool, "0a996437 target 5", 0.5).await;
    let failed = link_raw(&server, &viewer, believed, t5, "supports").await;
    assert_eq!(failed["was_created"], true, "{failed}");
    assert_eq!(failed["belief_wired"], false, "{failed}");
    assert_eq!(
        failed["belief_wired_reason"], "refused_or_failed",
        "{failed}"
    );
    let edge_id: Uuid = failed["edge_id"]
        .as_str()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("edge_id: {failed}"));
    let edge_rows: i64 = sqlx::query_scalar("SELECT count(*) FROM edges WHERE id = $1")
        .bind(edge_id)
        .fetch_one(&pool)
        .await
        .expect("count edge");
    assert_eq!(
        edge_rows, 1,
        "a failed wiring leaves the edge committed: {failed}"
    );
    let bba_rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM mass_functions WHERE slot_kind = 'edge' AND slot_id = $1",
    )
    .bind(edge_id)
    .fetch_one(&pool)
    .await
    .expect("count edge BBA");
    assert_eq!(bba_rows, 0, "the failed wiring stored no BBA: {failed}");
}

// ── case-folded relationships in any case — backlog 3ce5e00c ────────────────

/// `link_epistemic` is the MCP twin of `POST /api/v1/edges`, which accepts the
/// case-folded relationships (`supports`, `contradicts`, `corroborates`,
/// `refutes`) in any ASCII case and stores them lower case. Before, the MCP
/// allow-list was byte-exact, so `CONTRADICTS` (the spelling the HTTP route
/// used to store) was refused here. Now it is accepted and stored, reported and
/// deduped as `contradicts`; a non-folded relationship in the wrong case is
/// still refused.
#[sqlx::test(migrations = "../../migrations")]
async fn upper_case_folded_relationship_is_stored_lower_case(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = build_scoped_test_server(pool.clone(), fixture::scoped_pool(&pool).await);
    let source = seed_claim_with_belief(&pool, 0.9, 0.9, Some(0.9)).await;
    let target = seed_claim(&pool, "upper-case contradicted", 0.5).await;

    let link = |rel: &str| LinkEpistemicParams {
        source_claim_id: source.to_string(),
        target_claim_id: target.to_string(),
        relationship: rel.to_string(),
        properties: None,
    };
    let first = parse_response(
        &do_link_epistemic(&server, &viewer, link("CONTRADICTS"), None)
            .await
            .expect("CONTRADICTS is accepted"),
    );
    assert!(first.was_created);
    assert_eq!(first.relationship, "contradicts");
    assert_eq!(edge_count(&pool, source, target, "contradicts").await, 1);
    assert_eq!(edge_count(&pool, source, target, "CONTRADICTS").await, 0);

    // The lower-case spelling is the same edge.
    let second = parse_response(
        &do_link_epistemic(&server, &viewer, link("contradicts"), None)
            .await
            .expect("contradicts is accepted"),
    );
    assert!(
        !second.was_created,
        "same relationship, other spelling: a dedup hit"
    );
    assert_eq!(second.edge_id, first.edge_id);

    // Not folded: `ELABORATES` stays an unknown relationship.
    let err = do_link_epistemic(&server, &viewer, link("ELABORATES"), None)
        .await
        .expect_err("a non-folded relationship is matched exactly");
    assert!(
        err.message.contains("invalid relationship"),
        "{}",
        err.message
    );
}

/// A claim pair can hold one link twice. Asserting it again when the copy found
/// has no belief entry and the other copy has one wires nothing: the fact is
/// counted already, and the reason says so.
#[sqlx::test(migrations = "../../migrations")]
async fn a_repeat_of_a_wired_link_is_not_woken(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = build_scoped_test_server(pool.clone(), fixture::scoped_pool(&pool).await);
    let source = seed_claim_with_belief(&pool, 0.9, 0.9, Some(0.9)).await;
    let target = seed_claim(&pool, "stated twice", 0.5).await;
    let ask = || LinkEpistemicParams {
        source_claim_id: source.to_string(),
        target_claim_id: target.to_string(),
        relationship: "supports".to_string(),
        properties: None,
    };
    let first = do_link_epistemic(&server, &viewer, ask(), None)
        .await
        .expect("the first link");
    assert!(parse_response(&first).belief_wired, "PREMISE: wired");
    let before = read_betp(&pool, target).await;

    // Which copy the dedup finds is not specified, so ask it, then leave the
    // entry on the other one.
    let copy: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', 'supports') RETURNING id",
    )
    .bind(source)
    .bind(target)
    .fetch_one(&pool)
    .await
    .expect("store the link again");
    let again = do_link_epistemic(&server, &viewer, ask(), None)
        .await
        .expect("asserted again");
    let found: Uuid = parse_response(&again).edge_id.parse().expect("an edge id");
    let other = if found == copy {
        parse_response(&first).edge_id.parse().expect("an edge id")
    } else {
        copy
    };
    sqlx::query("UPDATE mass_functions SET slot_id = $1 WHERE slot_kind = 'edge' AND slot_id = $2")
        .bind(other)
        .bind(found)
        .execute(&pool)
        .await
        .expect("the copy the call does not find holds the entry");

    let again = do_link_epistemic(&server, &viewer, ask(), None)
        .await
        .expect("asserted again");
    let resp = parse_response(&again);
    assert_eq!(resp.edge_id, found.to_string(), "PREMISE: the same copy");
    assert!(!resp.belief_wired, "the fact is counted on the other copy");
    let text = &again.content[0].as_text().expect("text").text;
    assert!(text.contains("already_wired"), "{text}");
    assert_eq!(read_betp(&pool, target).await, before);
    let entries: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM mass_functions WHERE claim_id = $1 AND slot_kind = 'edge'",
    )
    .bind(target)
    .fetch_one(&pool)
    .await
    .expect("count entries");
    assert_eq!(entries, 1);
}
