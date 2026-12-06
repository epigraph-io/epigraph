//! MCP `compare_methods` as a perspective lens with a fixed, reported fold
//! order (backlog 171acd37).
//!
//! # What was wrong, measured before this file
//!
//! - The non-associative rules (Yager open and closed, Dubois-Prade,
//!   Inagaki) folded the stored BBAs in whatever order the repository
//!   returned them: `ORDER BY created_at` alone, so rows written in one
//!   transaction (one `now()`) came back in an order Postgres does not
//!   promise, and the response did not say which order it had used.
//! - The tool took no perspective: it could not show how a reliability lens
//!   moves each rule, and its Dempster row did not come from the inputs the
//!   served lensed read (`scoped_belief` with a frame) folds.
//!
//! # The oracles
//!
//! - Fold order: the rows' masses folded left to right in `(created_at, id)`
//!   order with the rule itself (`combination::redistribute`). A guard checks
//!   that the reverse order gives a different value, so the fixture can tell
//!   the two orders apart.
//! - Lens: `scoped_belief` (perspective scope, same frame) is the served
//!   lensed read; the Dempster row under the same perspective must equal it.

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;

use epigraph_crypto::AgentSigner;
use epigraph_db::PerspectiveRepository;
use epigraph_ds::{combination, measures, FocalElement, FrameOfDiscernment, MassFunction};
use epigraph_mcp::types::{CompareMethodsParams, ScopedBeliefParams};
use epigraph_mcp::{embed::McpEmbedder, tools, EpiGraphMcpFull};
use serde_json::{json, Value};
use sqlx::PgPool;
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

async fn server(pool: &PgPool) -> EpiGraphMcpFull {
    let signer = AgentSigner::from_bytes(&[0x71; 32]).expect("signer");
    let scoped = fixture::scoped_pool(pool).await;
    let embedder = McpEmbedder::new(pool.clone(), None).with_scoped_pool(scoped.clone());
    EpiGraphMcpFull::new(pool.clone(), signer, embedder, false).with_scoped_pool(scoped)
}

async fn two_hypothesis_frame(pool: &PgPool, label: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO frames (name, hypotheses) VALUES ($1, ARRAY['h0','h1']::text[]) RETURNING id",
    )
    .bind(format!("{label}-{}", Uuid::new_v4()))
    .fetch_one(pool)
    .await
    .expect("seed frame")
}

/// One stored BBA with a chosen id, timestamp and evidence type, by an agent
/// bound to no human (its own owner) and with no evidence row (no
/// same-source key), so it is one independent input of every rule.
#[allow(clippy::too_many_arguments)]
async fn seed_row(
    pool: &PgPool,
    id: Uuid,
    created_at: &str,
    agent: Uuid,
    claim: Uuid,
    frame: Uuid,
    masses: &Value,
    evidence_type: Option<&str>,
) {
    sqlx::query(
        "INSERT INTO mass_functions (id, claim_id, frame_id, source_agent_id, masses, \
                                     source_strength, evidence_type, created_at) \
         VALUES ($1, $2, $3, $4, $5, 1.0, $6, $7::timestamptz)",
    )
    .bind(id)
    .bind(claim)
    .bind(frame)
    .bind(agent)
    .bind(masses)
    .bind(evidence_type)
    .bind(created_at)
    .execute(pool)
    .await
    .expect("seed BBA row");
}

/// The tool's raw text and its JSON. The params are built from JSON so this
/// file compiles against a params type without `perspective_id`.
async fn compare(
    server: &EpiGraphMcpFull,
    pool: &PgPool,
    claim: Uuid,
    frame: Uuid,
    perspective: Option<Uuid>,
) -> (String, Value) {
    let viewer = fixture::public_viewer(pool).await;
    let mut args = json!({
        "claim_id": claim.to_string(),
        "frame_id": frame.to_string(),
        "hypothesis_index": 0,
    });
    if let Some(p) = perspective {
        args["perspective_id"] = json!(p.to_string());
    }
    let params: CompareMethodsParams = serde_json::from_value(args).expect("params");
    let out = tools::ds::compare_methods(server, &viewer, params)
        .await
        .expect("compare_methods");
    let text = out
        .content
        .first()
        .and_then(|c| c.as_text())
        .map(|t| t.text.clone())
        .expect("a text block");
    let body = serde_json::from_str(&text).expect("JSON");
    (text, body)
}

type Row = (f64, f64, f64, f64);

/// Per method: (belief, plausibility, pignistic_prob, mass_on_conflict).
fn rows(body: &Value) -> BTreeMap<String, Row> {
    body["results"]
        .as_array()
        .unwrap_or_else(|| panic!("results: {body}"))
        .iter()
        .map(|r| {
            let n = |k: &str| r[k].as_f64().unwrap_or_else(|| panic!("{k} in {r}"));
            (
                r["method"].as_str().expect("method").to_string(),
                (
                    n("belief"),
                    n("plausibility"),
                    n("pignistic_prob"),
                    n("mass_on_conflict"),
                ),
            )
        })
        .collect()
}

fn fod() -> FrameOfDiscernment {
    FrameOfDiscernment::new("oracle".to_string(), vec!["h0".into(), "h1".into()]).expect("frame")
}

/// `masses` folded left to right by `method`, measured on h0.
fn fold(masses: &[&Value], method: combination::CombinationMethod) -> (f64, f64, f64) {
    let mfs: Vec<MassFunction> = masses
        .iter()
        .map(|m| MassFunction::from_json_masses(fod(), m).expect("masses"))
        .collect();
    let mut acc = mfs[0].clone();
    for m in &mfs[1..] {
        acc = combination::redistribute(&acc, m, method, None).expect("fold step");
    }
    let target = FocalElement::positive(BTreeSet::from([0usize]));
    (
        measures::belief(&acc, &target),
        measures::plausibility(&acc, &target),
        measures::pignistic_probability(&acc, 0),
    )
}

fn near3(a: (f64, f64, f64), b: (f64, f64, f64)) -> bool {
    (a.0 - b.0).abs() < 1e-12 && (a.1 - b.1).abs() < 1e-12 && (a.2 - b.2).abs() < 1e-12
}

/// Three rows written at ONE instant, inserted in DESCENDING id order: the
/// non-associative rules must fold them in `(created_at, id)` order (here:
/// ascending id), report that order as `fold_order`, and answer the same
/// bytes on a second read.
#[sqlx::test(migrations = "../../migrations")]
async fn compare_methods_folds_in_a_fixed_reported_order(pool: PgPool) {
    use combination::CombinationMethod as M;

    let server = server(&pool).await;
    let frame = two_hypothesis_frame(&pool, "fold-order").await;
    let (author, _) = fixture::seed_agent_with_group(&pool, "fold-order-author").await;
    let claim = fixture::seed_public_claim(&pool, author, "fold order claim").await;

    let a = json!({"0": 0.6, "1": 0.3, "0,1": 0.1});
    let b = json!({"0": 0.2, "1": 0.7, "0,1": 0.1});
    let c = json!({"0": 0.5, "1": 0.1, "0,1": 0.4});
    let ids = [
        Uuid::from_u128(0x1000_0000_0000_4000_8000_0000_0000_0001),
        Uuid::from_u128(0x2000_0000_0000_4000_8000_0000_0000_0002),
        Uuid::from_u128(0x3000_0000_0000_4000_8000_0000_0000_0003),
    ];
    let at = "2026-01-01T00:00:00Z";
    // Descending id order on insert, so heap order is NOT the fold order.
    for (id, masses, label) in [(ids[2], &c, "c"), (ids[1], &b, "b"), (ids[0], &a, "a")] {
        let (agent, _) =
            fixture::seed_agent_with_group(&pool, &format!("fold-order-{label}")).await;
        seed_row(&pool, id, at, agent, claim, frame, masses, None).await;
    }

    let (first_text, body) = compare(&server, &pool, claim, frame, None).await;
    assert_eq!(
        body["fold_order"],
        json!(ids.iter().map(Uuid::to_string).collect::<Vec<_>>()),
        "the fold order is (created_at, id) and is reported: {body}"
    );

    let got = rows(&body);
    for method in [M::YagerOpen, M::YagerClosed, M::DuboisPrade, M::Inagaki] {
        let forward = fold(&[&a, &b, &c], method);
        let reverse = fold(&[&c, &b, &a], method);
        let name = format!("{method:?}");
        let row = got[&name];
        assert!(
            near3((row.0, row.1, row.2), forward),
            "{name}: must fold in (created_at, id) order {forward:?}, got {row:?}"
        );
        if matches!(method, M::YagerOpen | M::YagerClosed | M::DuboisPrade) {
            assert!(
                !near3(forward, reverse),
                "fixture: {name} must depend on the order, or this test cannot see it"
            );
        }
    }

    let (second_text, _) = compare(&server, &pool, claim, frame, None).await;
    assert_eq!(
        first_text, second_text,
        "the same claim read twice must answer the same bytes"
    );
}

/// A perspective that discounts one source moves EVERY rule's value, and the
/// Dempster row under it equals the served lensed read (`scoped_belief` with
/// a frame) for the same claim, frame and perspective.
#[sqlx::test(migrations = "../../migrations")]
async fn a_perspective_moves_every_rule_and_dempster_matches_scoped_belief(pool: PgPool) {
    let server = server(&pool).await;
    let frame = two_hypothesis_frame(&pool, "lens").await;
    let (author, _) = fixture::seed_agent_with_group(&pool, "lens-author").await;
    let claim = fixture::seed_public_claim(&pool, author, "lens claim").await;

    let seeds = [
        (
            "2026-01-01T00:00:01Z",
            json!({"0": 0.6, "1": 0.1, "0,1": 0.3}),
            "testimonial",
        ),
        (
            "2026-01-01T00:00:02Z",
            json!({"0": 0.3, "1": 0.4, "0,1": 0.3}),
            "empirical",
        ),
        (
            "2026-01-01T00:00:03Z",
            json!({"0": 0.5, "1": 0.2, "0,1": 0.3}),
            "empirical",
        ),
    ];
    for (i, (at, masses, etype)) in seeds.iter().enumerate() {
        let (agent, _) = fixture::seed_agent_with_group(&pool, &format!("lens-{i}")).await;
        seed_row(
            &pool,
            Uuid::new_v4(),
            at,
            agent,
            claim,
            frame,
            masses,
            Some(etype),
        )
        .await;
    }

    // The global weight of `testimonial` is not this, so the lens bites.
    let lens = PerspectiveRepository::create(
        &pool,
        "testimony skeptic",
        None,
        None,
        Some("analytical"),
        &[],
        None,
        None,
    )
    .await
    .expect("perspective");
    PerspectiveRepository::set_source_reliability(
        &pool,
        lens.id,
        &std::collections::HashMap::from([("testimonial".to_string(), 0.05)]),
    )
    .await
    .expect("reliability map");

    let (_, plain) = compare(&server, &pool, claim, frame, None).await;
    let (_, lensed_body) = compare(&server, &pool, claim, frame, Some(lens.id)).await;
    assert_eq!(
        lensed_body["perspective_id"],
        json!(lens.id.to_string()),
        "the lens is echoed: {lensed_body}"
    );
    let unlensed = rows(&plain);
    let lensed = rows(&lensed_body);
    assert_eq!(unlensed.len(), 6, "{plain}");
    assert_eq!(lensed.len(), 6, "{lensed_body}");
    for (method, before) in &unlensed {
        let after = lensed[method];
        let moved = (after.0 - before.0).abs() > 1e-6
            || (after.1 - before.1).abs() > 1e-6
            || (after.2 - before.2).abs() > 1e-6;
        assert!(
            moved,
            "{method}: a lens that discounts one source must move the value: {before:?} -> \
             {after:?}"
        );
    }

    let viewer = fixture::public_viewer(&pool).await;
    let scoped = tools::ds::scoped_belief(
        &server,
        &viewer,
        ScopedBeliefParams {
            claim_id: claim.to_string(),
            scope_type: "perspective".to_string(),
            scope_id: lens.id.to_string(),
            frame_id: Some(frame.to_string()),
        },
    )
    .await
    .expect("scoped_belief");
    let scoped: Value = serde_json::from_str(
        &scoped
            .content
            .first()
            .and_then(|c| c.as_text())
            .map(|t| t.text.clone())
            .expect("text"),
    )
    .expect("JSON");
    let served = (
        scoped["belief"].as_f64().expect("belief"),
        scoped["plausibility"].as_f64().expect("plausibility"),
        scoped["pignistic_prob"].as_f64().expect("pignistic_prob"),
        scoped["mass_on_conflict"]
            .as_f64()
            .expect("mass_on_conflict"),
    );
    assert_eq!(
        lensed["Dempster"], served,
        "the Dempster row under the lens must be the served lensed read"
    );
    assert_eq!(
        lensed_body["conflict_k"].as_f64(),
        Some(served.3),
        "conflict_k is the served fold's conflict: {lensed_body}"
    );
}

/// An unknown perspective is refused, not read as "no opinion": a lensed
/// answer that silently equals the unlensed one would mislead.
#[sqlx::test(migrations = "../../migrations")]
async fn an_unknown_perspective_is_refused(pool: PgPool) {
    let server = server(&pool).await;
    let frame = two_hypothesis_frame(&pool, "unknown-lens").await;
    let (author, _) = fixture::seed_agent_with_group(&pool, "unknown-lens-author").await;
    let claim = fixture::seed_public_claim(&pool, author, "unknown lens claim").await;
    seed_row(
        &pool,
        Uuid::new_v4(),
        "2026-01-01T00:00:00Z",
        author,
        claim,
        frame,
        &json!({"0": 0.6, "0,1": 0.4}),
        None,
    )
    .await;
    let missing = Uuid::new_v4();
    let viewer = fixture::public_viewer(&pool).await;
    let params: CompareMethodsParams = serde_json::from_value(json!({
        "claim_id": claim.to_string(),
        "frame_id": frame.to_string(),
        "hypothesis_index": 0,
        "perspective_id": missing.to_string(),
    }))
    .expect("params");
    let refused = tools::ds::compare_methods(&server, &viewer, params)
        .await
        .expect_err("an unknown perspective is refused");
    assert_eq!(refused.message, format!("perspective {missing} not found"));
}

/// A group-private perspective is a lens for its group's members only. Read
/// on a server whose pools are downgraded to the application role (row
/// security in force, not only the in-query predicate): a member's lensed
/// read answers and moves the value, while a stranger who passes the same id
/// gets exactly the refusal an unknown id gets, so the answer discloses
/// neither the perspective nor its reliability map.
#[sqlx::test(migrations = "../../migrations")]
async fn a_perspective_the_caller_cannot_see_is_refused_as_unknown(pool: PgPool) {
    use epigraph_db::visibility::Viewer;
    use epigraph_db::{ScopedPool, SessionGucMode};

    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(&pool)
            .await
            .expect("read epigraph_app");
    assert!(
        !bypassrls,
        "epigraph_app holds BYPASSRLS: this test is vacuous"
    );
    let url = fixture::database_url_for(&pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let plain = fixture::downgraded_pool(&pool, "epigraph_app").await;
    let server = common::build_scoped_test_server(plain, scoped);

    // Seeding runs on the harness (superuser) pool.
    let frame = two_hypothesis_frame(&pool, "private-lens").await;
    let (member, group) = fixture::seed_agent_with_group(&pool, "private-lens-member").await;
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "private-lens-stranger").await;
    let claim = fixture::seed_public_claim(&pool, member, "private lens claim").await;
    seed_row(
        &pool,
        Uuid::new_v4(),
        "2026-01-01T00:00:00Z",
        member,
        claim,
        frame,
        &json!({"0": 0.6, "1": 0.1, "0,1": 0.3}),
        Some("testimonial"),
    )
    .await;
    let private: Uuid = sqlx::query_scalar(
        "INSERT INTO perspectives (name, owner_group_id, visibility) \
         VALUES ($1, $2, 'group') RETURNING id",
    )
    .bind(format!("private lens {}", Uuid::new_v4()))
    .bind(group)
    .fetch_one(&pool)
    .await
    .expect("seed a group-private perspective");
    PerspectiveRepository::set_source_reliability(
        &pool,
        private,
        &std::collections::HashMap::from([("testimonial".to_string(), 0.05)]),
    )
    .await
    .expect("reliability map");

    let member_viewer = Viewer::resolve(&pool, member).await.expect("member viewer");
    let stranger_viewer = Viewer::resolve(&pool, stranger)
        .await
        .expect("stranger viewer");

    // Control: the member reads the lens, and it bites.
    let unlensed = body_of(
        call(&server, &member_viewer, claim, frame, None)
            .await
            .expect("member, no lens"),
    );
    let lensed = body_of(
        call(&server, &member_viewer, claim, frame, Some(private))
            .await
            .expect("a member reads its group's perspective"),
    );
    assert_eq!(
        lensed["perspective_id"],
        json!(private.to_string()),
        "{lensed}"
    );
    assert_ne!(
        rows(&lensed)["Dempster"],
        rows(&unlensed)["Dempster"],
        "fixture: the private map must move the member's value, or the stranger's refusal \
         below cannot be told from a lens with no opinion"
    );

    // The stranger can read the claim (it is public) but not the lens.
    call(&server, &stranger_viewer, claim, frame, None)
        .await
        .expect("the stranger reads the public claim unlensed");
    let refused = call(&server, &stranger_viewer, claim, frame, Some(private))
        .await
        .expect_err("a perspective the caller cannot see is refused");
    let unknown = Uuid::new_v4();
    let refused_unknown = call(&server, &stranger_viewer, claim, frame, Some(unknown))
        .await
        .expect_err("an unknown perspective is refused");
    assert_eq!(refused.message, format!("perspective {private} not found"));
    assert_eq!(
        refused.message.replace(&private.to_string(), "<id>"),
        refused_unknown
            .message
            .replace(&unknown.to_string(), "<id>"),
        "an invisible perspective and an unknown one get one answer"
    );
    assert_eq!(refused.code, refused_unknown.code);
}

/// `compare_methods` as `viewer`, unwrapped to the tool's own result.
async fn call(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    claim: Uuid,
    frame: Uuid,
    perspective: Option<Uuid>,
) -> Result<rmcp::model::CallToolResult, epigraph_mcp::errors::McpError> {
    let mut args = json!({
        "claim_id": claim.to_string(),
        "frame_id": frame.to_string(),
        "hypothesis_index": 0,
    });
    if let Some(p) = perspective {
        args["perspective_id"] = json!(p.to_string());
    }
    let params: CompareMethodsParams = serde_json::from_value(args).expect("params");
    tools::ds::compare_methods(server, viewer, params).await
}

fn body_of(out: rmcp::model::CallToolResult) -> Value {
    serde_json::from_str(
        &out.content
            .first()
            .and_then(|c| c.as_text())
            .map(|t| t.text.clone())
            .expect("a text block"),
    )
    .expect("JSON")
}
