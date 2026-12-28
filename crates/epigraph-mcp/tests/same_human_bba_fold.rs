//! Ruling R-36 (backlog fe3ec493): agents of one human replace or contest,
//! never aggregate, on EVERY path that combines stored BBAs, not only on
//! `/claims/:id/assess`.
//!
//! # What was wrong, measured at origin/main before this file
//!
//! `submit_ds_evidence` and `update_with_evidence` key each BBA by the WRITING
//! agent, and every combine (`edge_factor::compute_combined_belief` behind the
//! former, `ds_auto::auto_wire_ds_update` for the latter) folded two sibling
//! agents' agreeing BBAs as independent evidence: Dempster's product, so one
//! human with two agents counted twice.
//!
//! # The oracle
//!
//! The stronger sibling's BBA ALONE, written by the same tool on a fresh claim
//! of the same shape. Under the rule the weaker sibling adds nothing, so the
//! two-sibling claim's cached BetP equals that baseline exactly; Dempster's
//! product is strictly higher. A control pins that agents of two DIFFERENT
//! humans still reinforce (the rule is about owners, not about any two
//! agents).

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_crypto::AgentSigner;
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_mcp::tools::ds_auto::ensure_binary_frame;
use epigraph_mcp::types::{SubmitDsEvidenceParams, UpdateWithEvidenceParams};
use epigraph_mcp::{embed::McpEmbedder, tools, EpiGraphMcpFull};
use sqlx::PgPool;
use uuid::Uuid;

/// A server whose signing key names a fresh agent row; returns it and the
/// agent. Scoped (the DS tools write on an author-stamped transaction).
async fn server_for_new_agent(pool: &PgPool, seed: u8) -> (EpiGraphMcpFull, Uuid) {
    let signer = AgentSigner::from_bytes(&[seed; 32]).expect("signer");
    let agent: Uuid = sqlx::query_scalar(
        "INSERT INTO agents (public_key, display_name) VALUES ($1, 'mcp-agent') RETURNING id",
    )
    .bind(signer.public_key().as_slice())
    .fetch_one(pool)
    .await
    .expect("the server's agent row");
    let scoped = fixture::scoped_pool(pool).await;
    let embedder = McpEmbedder::new(pool.clone(), None).with_scoped_pool(scoped.clone());
    let server =
        EpiGraphMcpFull::new(pool.clone(), signer, embedder, false).with_scoped_pool(scoped);
    (server, agent)
}

/// [`server_for_new_agent`] on the APPLICATION ROLE: both of the server's
/// pools are downgraded to `epigraph_app`, so row security and the stamps
/// decide every read `compare_methods` makes (on the harness superuser, which
/// holds BYPASSRLS, they decide nothing). Fixtures are still seeded on the
/// superuser pool.
async fn app_role_server_for_new_agent(pool: &PgPool, seed: u8) -> EpiGraphMcpFull {
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(pool)
            .await
            .expect("read epigraph_app");
    assert!(
        !bypassrls,
        "epigraph_app holds BYPASSRLS: an app-role arm would be vacuous"
    );
    let signer = AgentSigner::from_bytes(&[seed; 32]).expect("signer");
    sqlx::query("INSERT INTO agents (public_key, display_name) VALUES ($1, 'mcp-agent')")
        .bind(signer.public_key().as_slice())
        .execute(pool)
        .await
        .expect("the server's agent row");
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let plain = fixture::downgraded_pool(pool, "epigraph_app").await;
    let embedder = McpEmbedder::new(plain.clone(), None).with_scoped_pool(scoped.clone());
    EpiGraphMcpFull::new(plain, signer, embedder, false).with_scoped_pool(scoped)
}

/// Link `agent` to human operator `human` (migration 107's live link).
async fn link(pool: &PgPool, agent: Uuid, human: Uuid) {
    let mut conn = pool.acquire().await.expect("acquire");
    let out = epigraph_db::AgentRepository::link_operator(&mut conn, agent, human)
        .await
        .expect("link the agent to its human");
    assert!(out.link_live, "{out:?}");
}

/// A public claim authored by an agent bound to nobody in this test, so no
/// row the tools write (the truth-value seed included) belongs to a sibling.
async fn fresh_claim(pool: &PgPool, label: &str) -> Uuid {
    let (author, _) = fixture::seed_agent_with_group(pool, "same-human-author").await;
    fixture::seed_public_claim(pool, author, &format!("{label} {}", Uuid::new_v4())).await
}

async fn cached_betp(pool: &PgPool, claim: Uuid) -> f64 {
    sqlx::query_scalar::<_, Option<f64>>("SELECT pignistic_prob FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("read the cache")
        .expect("the DS write filled the cache")
}

async fn submit(server: &EpiGraphMcpFull, pool: &PgPool, claim: Uuid, frame: Uuid, t: f64) {
    let viewer = fixture::public_viewer(pool).await;
    tools::ds::submit_ds_evidence(
        server,
        &viewer,
        SubmitDsEvidenceParams {
            claim_id: claim.to_string(),
            frame_id: frame.to_string(),
            hypothesis_index: 0,
            // The open-world shape callers of this tool write.
            masses: serde_json::json!({"0": t, "~": 1.0 - t}),
            reliability: Some(1.0),
            combination_method: None,
            gamma: None,
            perspective_id: None,
            evidence_type: None,
            locality_tag: None,
        },
        None,
    )
    .await
    .expect("submit_ds_evidence");
}

/// Stored BBA rows of (claim, frame), counted per writing agent.
async fn rows_by_agent(
    pool: &PgPool,
    claim: Uuid,
    frame: Uuid,
) -> std::collections::BTreeMap<Uuid, i64> {
    let rows: Vec<(Uuid, i64)> = sqlx::query_as(
        "SELECT source_agent_id, count(*) FROM mass_functions \
          WHERE claim_id = $1 AND frame_id = $2 AND source_agent_id IS NOT NULL \
          GROUP BY source_agent_id",
    )
    .bind(claim)
    .bind(frame)
    .fetch_all(pool)
    .await
    .expect("count rows");
    rows.into_iter().collect()
}

async fn binary_frame(pool: &PgPool) -> Uuid {
    let viewer = fixture::public_viewer(pool).await;
    ensure_binary_frame(&mut pool.acquire().await.expect("acquire"), &viewer)
        .await
        .expect("binary frame")
}

#[sqlx::test(migrations = "../../migrations")]
async fn submit_ds_evidence_by_two_agents_of_one_human_does_not_aggregate(pool: PgPool) {
    let frame = binary_frame(&pool).await;
    let (human, _) = fixture::seed_human_operator(&pool, "same-human-ds").await;
    let (one, a1) = server_for_new_agent(&pool, 0x31).await;
    let (two, a2) = server_for_new_agent(&pool, 0x32).await;
    link(&pool, a1, human).await;
    link(&pool, a2, human).await;
    let (stranger, _) = server_for_new_agent(&pool, 0x33).await;

    let baseline_claim = fresh_claim(&pool, "same-human ds baseline").await;
    submit(&two, &pool, baseline_claim, frame, 0.7).await;
    let baseline = cached_betp(&pool, baseline_claim).await;

    // The STRONGER sibling first: if the second write replaced the first
    // ("the latest owner row wins"), the cache would read 0.6's value, not
    // the stronger sibling's.
    let claim = fresh_claim(&pool, "same-human ds siblings").await;
    submit(&two, &pool, claim, frame, 0.7).await;
    submit(&one, &pool, claim, frame, 0.6).await;
    let siblings = cached_betp(&pool, claim).await;
    let stored = rows_by_agent(&pool, claim, frame).await;
    assert_eq!(
        (stored.get(&a1).copied(), stored.get(&a2).copied()),
        (Some(1), Some(1)),
        "history kept: one stored row per sibling agent, none replaced"
    );
    assert!(
        (siblings - baseline).abs() < 1e-9,
        "two agents of one human must keep the stronger BBA ({baseline}), not aggregate: \
         got {siblings}"
    );

    // Control: an agent of no human is its own owner, so it reinforces.
    let control = fresh_claim(&pool, "same-human ds control").await;
    submit(&stranger, &pool, control, frame, 0.6).await;
    submit(&two, &pool, control, frame, 0.7).await;
    let independent = cached_betp(&pool, control).await;
    assert!(
        independent > baseline + 1e-3,
        "agents of different owners must still reinforce: {independent} vs {baseline}"
    );
}

async fn update(server: &EpiGraphMcpFull, pool: &PgPool, claim: Uuid, strength: f64, note: &str) {
    let viewer = fixture::public_viewer(pool).await;
    tools::claims::update_with_evidence(
        server,
        &viewer,
        UpdateWithEvidenceParams {
            submission_id: None,
            canonical_name: None,
            step_index: None,
            claim_id: claim.to_string(),
            evidence_type: "empirical".to_string(),
            evidence_data: format!("{note} {}", Uuid::new_v4()),
            source_url: None,
            supports: true,
            strength,
            labels: vec![],
        },
        None,
    )
    .await
    .expect("update_with_evidence");
}

#[sqlx::test(migrations = "../../migrations")]
async fn update_with_evidence_by_two_agents_of_one_human_does_not_aggregate(pool: PgPool) {
    let (human, _) = fixture::seed_human_operator(&pool, "same-human-uwe").await;
    let (one, a1) = server_for_new_agent(&pool, 0x41).await;
    let (two, a2) = server_for_new_agent(&pool, 0x42).await;
    link(&pool, a1, human).await;
    link(&pool, a2, human).await;
    let (stranger, _) = server_for_new_agent(&pool, 0x43).await;

    let baseline_claim = fresh_claim(&pool, "same-human uwe baseline").await;
    update(&two, &pool, baseline_claim, 0.8, "baseline").await;
    let baseline = cached_betp(&pool, baseline_claim).await;

    // The weaker sibling first, so the supports=true monotonicity clamp (the
    // prior BetP) cannot be what holds the value down.
    let claim = fresh_claim(&pool, "same-human uwe siblings").await;
    update(&one, &pool, claim, 0.5, "first sibling").await;
    update(&two, &pool, claim, 0.8, "second sibling").await;
    let siblings = cached_betp(&pool, claim).await;
    assert!(
        (siblings - baseline).abs() < 1e-9,
        "two agents of one human must keep the stronger BBA ({baseline}), not aggregate: \
         got {siblings}"
    );

    let control = fresh_claim(&pool, "same-human uwe control").await;
    update(&stranger, &pool, control, 0.5, "stranger").await;
    update(&two, &pool, control, 0.8, "sibling").await;
    let independent = cached_betp(&pool, control).await;
    assert!(
        independent > baseline + 1e-3,
        "agents of different owners must still reinforce: {independent} vs {baseline}"
    );
}

/// One stored BBA of `agent` on (claim, frame), seeded on the harness pool.
async fn seed_row(
    pool: &PgPool,
    agent: Uuid,
    claim: Uuid,
    frame: Uuid,
    masses: &serde_json::Value,
) {
    sqlx::query(
        "INSERT INTO mass_functions (claim_id, frame_id, source_agent_id, masses, \
                                     source_strength) \
         VALUES ($1, $2, $3, $4, 1.0)",
    )
    .bind(claim)
    .bind(frame)
    .bind(agent)
    .bind(masses)
    .execute(pool)
    .await
    .expect("seed BBA row");
}

/// `compare_methods` on (claim, frame, hypothesis 0): per method name, its
/// `(belief, plausibility, pignistic_prob)`.
async fn compare(
    server: &EpiGraphMcpFull,
    pool: &PgPool,
    claim: Uuid,
    frame: Uuid,
) -> std::collections::BTreeMap<String, (f64, f64, f64)> {
    let viewer = fixture::public_viewer(pool).await;
    let out = tools::ds::compare_methods(
        server,
        &viewer,
        epigraph_mcp::types::CompareMethodsParams {
            claim_id: claim.to_string(),
            frame_id: frame.to_string(),
            hypothesis_index: 0,
            perspective_id: None,
        },
    )
    .await
    .expect("compare_methods");
    let text = out
        .content
        .first()
        .and_then(|c| c.as_text())
        .map(|t| t.text.clone())
        .expect("a text block");
    let body: serde_json::Value = serde_json::from_str(&text).expect("JSON");
    body["results"]
        .as_array()
        .expect("results")
        .iter()
        .map(|r| {
            (
                r["method"].as_str().expect("method").to_string(),
                (
                    r["belief"].as_f64().expect("belief"),
                    r["plausibility"].as_f64().expect("plausibility"),
                    r["pignistic_prob"].as_f64().expect("pignistic_prob"),
                ),
            )
        })
        .collect()
}

/// Ruling R-36 on MCP `compare_methods` (the fe3ec493 residual): two sibling
/// agents of one human that stored the SAME masses are one owner's evidence,
/// so every combination method reports exactly what one of those BBAs alone
/// gives (the cautious rule is idempotent), never the methods' product of the
/// two. CONTROL: the same two rows by agents of two different owners still
/// combine (Dempster's belief rises above the single BBA's).
#[sqlx::test(migrations = "../../migrations")]
async fn compare_methods_does_not_aggregate_two_agents_of_one_human(pool: PgPool) {
    let (server, _) = server_for_new_agent(&pool, 0x51).await;
    let frame: Uuid = sqlx::query_scalar(
        "INSERT INTO frames (name, hypotheses) VALUES ($1, ARRAY['h0','h1']::text[]) RETURNING id",
    )
    .bind(format!("same-human-compare-{}", Uuid::new_v4()))
    .fetch_one(&pool)
    .await
    .expect("seed frame");
    let (human, _) = fixture::seed_human_operator(&pool, "same-human-compare").await;
    let (a1, _) = fixture::seed_agent_with_group(&pool, "same-human-compare-one").await;
    let (a2, _) = fixture::seed_agent_with_group(&pool, "same-human-compare-two").await;
    link(&pool, a1, human).await;
    link(&pool, a2, human).await;
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "same-human-compare-x").await;
    let masses = serde_json::json!({"0": 0.7, "0,1": 0.3});

    let baseline_claim = fresh_claim(&pool, "same-human compare baseline").await;
    seed_row(&pool, a1, baseline_claim, frame, &masses).await;
    let baseline = compare(&server, &pool, baseline_claim, frame).await;
    assert!(
        (baseline["Dempster"].0 - 0.7).abs() < 1e-9,
        "calibration: one BBA's belief is its own mass: {baseline:?}"
    );

    let claim = fresh_claim(&pool, "same-human compare siblings").await;
    seed_row(&pool, a1, claim, frame, &masses).await;
    seed_row(&pool, a2, claim, frame, &masses).await;
    let siblings = compare(&server, &pool, claim, frame).await;
    assert_eq!(siblings.len(), baseline.len(), "{siblings:?}");
    for (method, single) in &baseline {
        let got = siblings[method];
        assert!(
            (got.0 - single.0).abs() < 1e-9
                && (got.1 - single.1).abs() < 1e-9
                && (got.2 - single.2).abs() < 1e-9,
            "{method}: two agents of one human must report one BBA's {single:?}, not \
             aggregate: got {got:?}"
        );
    }

    let control = fresh_claim(&pool, "same-human compare control").await;
    seed_row(&pool, a1, control, frame, &masses).await;
    seed_row(&pool, stranger, control, frame, &masses).await;
    let independent = compare(&server, &pool, control, frame).await;
    assert!(
        independent["Dempster"].0 > baseline["Dempster"].0 + 1e-3,
        "agents of different owners still combine: {independent:?} vs {baseline:?}"
    );
}

/// The fe3ec493 wiring with DISTINCT sibling masses, so a reducer that keeps
/// one sibling's row (first-wins, max, dedupe-per-owner) cannot pass: two
/// agents of one human store different BBAs, and every `compare_methods`
/// row must equal the R-76(a) cautious reduction of the pair (computed here
/// with the engine's own `source_dependence::cautious_reduce`), which is
/// neither sibling's BBA. CONTROL: the same two masses by agents of two
/// different owners combine to something else again.
#[sqlx::test(migrations = "../../migrations")]
async fn compare_methods_reduces_distinct_sibling_bbas_by_the_cautious_rule(pool: PgPool) {
    let (server, _) = server_for_new_agent(&pool, 0x52).await;
    assert_cautious_sibling_reduction(&server, &pool).await;
}

/// The cautious-reduction arm above on an APPLICATION-ROLE server (backlog
/// 7a2cfa54): the rows, the frame and each source agent's live human are read
/// under real row security and the caller's stamp, and the same-human rule
/// still reduces two agents of one human. CALIBRATION, the read itself: one
/// BBA alone reports its own masses, so the rows are visible to the app role
/// (an empty or partial read cannot pass as a reduction).
#[sqlx::test(migrations = "../../migrations")]
async fn compare_methods_reduces_sibling_bbas_on_an_application_role_server(pool: PgPool) {
    let server = app_role_server_for_new_agent(&pool, 0x53).await;
    let frame: Uuid = sqlx::query_scalar(
        "INSERT INTO frames (name, hypotheses) VALUES ($1, ARRAY['h0','h1']::text[]) RETURNING id",
    )
    .bind(format!("same-human-app-role-{}", Uuid::new_v4()))
    .fetch_one(&pool)
    .await
    .expect("seed frame");
    let (alone, _) = fixture::seed_agent_with_group(&pool, "same-human-app-role-alone").await;
    let claim = fresh_claim(&pool, "same-human app-role calibration").await;
    seed_row(
        &pool,
        alone,
        claim,
        frame,
        &serde_json::json!({"0": 0.7, "0,1": 0.3}),
    )
    .await;
    let single = compare(&server, &pool, claim, frame).await;
    assert!(
        (single["Dempster"].0 - 0.7).abs() < 1e-9,
        "calibration: the app role reads the one BBA, whose belief is its own mass: {single:?}"
    );

    assert_cautious_sibling_reduction(&server, &pool).await;
}

/// Two agents of one human store DIFFERENT BBAs on a fresh claim; every
/// `compare_methods` row must equal the engine's cautious reduction of the
/// pair (neither sibling's BBA), and the same two masses by agents of two
/// different owners must combine to something else.
async fn assert_cautious_sibling_reduction(server: &EpiGraphMcpFull, pool: &PgPool) {
    use epigraph_ds::{measures, FocalElement, FrameOfDiscernment, MassFunction};
    use std::collections::BTreeSet;

    let frame: Uuid = sqlx::query_scalar(
        "INSERT INTO frames (name, hypotheses) VALUES ($1, ARRAY['h0','h1']::text[]) RETURNING id",
    )
    .bind(format!("same-human-cautious-{}", Uuid::new_v4()))
    .fetch_one(pool)
    .await
    .expect("seed frame");
    let (human, _) = fixture::seed_human_operator(pool, "same-human-cautious").await;
    let (a1, _) = fixture::seed_agent_with_group(pool, "same-human-cautious-one").await;
    let (a2, _) = fixture::seed_agent_with_group(pool, "same-human-cautious-two").await;
    link(pool, a1, human).await;
    link(pool, a2, human).await;
    let (stranger, _) = fixture::seed_agent_with_group(pool, "same-human-cautious-x").await;
    let s1 = serde_json::json!({"0": 0.5, "1": 0.2, "0,1": 0.3});
    let s2 = serde_json::json!({"0": 0.3, "1": 0.3, "0,1": 0.4});

    // The oracle: the engine's cautious reduction of the two, measured on h0.
    let fod = FrameOfDiscernment::new("oracle".to_string(), vec!["h0".into(), "h1".into()])
        .expect("frame");
    let m1 = MassFunction::from_json_masses(fod.clone(), &s1).expect("s1");
    let m2 = MassFunction::from_json_masses(fod.clone(), &s2).expect("s2");
    let target = FocalElement::positive(BTreeSet::from([0usize]));
    let measure = |m: &MassFunction| {
        (
            measures::belief(m, &target),
            measures::plausibility(m, &target),
            measures::pignistic_probability(m, 0),
        )
    };
    let (reduced, _) =
        epigraph_engine::source_dependence::cautious_reduce(&[m1.clone(), m2.clone()])
            .expect("cautious rule")
            .expect("the cautious rule is defined on two non-dogmatic binary BBAs");
    let expected = measure(&reduced);
    let near = |a: (f64, f64, f64), b: (f64, f64, f64)| {
        (a.0 - b.0).abs() < 1e-9 && (a.1 - b.1).abs() < 1e-9 && (a.2 - b.2).abs() < 1e-9
    };
    for (which, single) in [("s1", measure(&m1)), ("s2", measure(&m2))] {
        assert!(
            !near(expected, single),
            "fixture: the reduction {expected:?} must differ from {which} {single:?}, or a \
             keep-one reducer would pass"
        );
    }

    let claim = fresh_claim(pool, "same-human cautious siblings").await;
    seed_row(pool, a1, claim, frame, &s1).await;
    seed_row(pool, a2, claim, frame, &s2).await;
    let siblings = compare(server, pool, claim, frame).await;
    assert!(!siblings.is_empty(), "compare_methods returned no methods");
    for (method, got) in &siblings {
        assert!(
            near(*got, expected),
            "{method}: two agents of one human must report the cautious reduction \
             {expected:?} of their BBAs, got {got:?}"
        );
    }

    let control = fresh_claim(pool, "same-human cautious control").await;
    seed_row(pool, a1, control, frame, &s1).await;
    seed_row(pool, stranger, control, frame, &s2).await;
    let independent = compare(server, pool, control, frame).await;
    assert!(
        !near(independent["Dempster"], expected),
        "control: agents of different owners combine by Dempster, not the cautious rule: \
         {independent:?} vs {expected:?}"
    );
}
