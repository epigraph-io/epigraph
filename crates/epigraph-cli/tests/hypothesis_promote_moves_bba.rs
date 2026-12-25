//! `hypothesis promote <id>` MOVES the `hypothesis_assessment` BBAs onto
//! `research_validity` (backlog 846b808e). Since migration 422 (backlog
//! 4146768d) every row moves in place through the definer, not only the
//! latest one by copy and retire.
//!
//! The CLI is the promotion path that actually writes on a cleanly-migrated
//! schema (it runs on the maintenance connection; the HTTP route's unstamped
//! write is refused at the copy). Before this file it ran `copy_to_frame` and
//! never retired the source, so both binary frames held the same evidence and
//! `MassFunctionRepository::get_for_claim_binary_frames` (the reader the
//! `ds_auto` fold uses) returned it twice. An evidence-less row like the
//! `error_derived` BBA seeded here has no source key and was folded twice as
//! independent evidence.
//!
//! The real binary runs via `CARGO_BIN_EXE_hypothesis` against the
//! `#[sqlx::test]` database, with BOTH DSN variables set explicitly (see
//! `backfill_idempotence.rs` for why an inherited `MAINTENANCE_DATABASE_URL`
//! would point it elsewhere).

mod viewer_fixture;

use sqlx::PgPool;
use std::process::Command;
use uuid::Uuid;
use viewer_fixture as fixture;

const BIN: &str = env!("CARGO_BIN_EXE_hypothesis");

async fn binary_frame(pool: &PgPool, name: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO frames (name, hypotheses) VALUES ($1, ARRAY['true','false']::text[]) \
         ON CONFLICT (name) DO UPDATE SET name = EXCLUDED.name RETURNING id",
    )
    .bind(name)
    .fetch_one(pool)
    .await
    .unwrap_or_else(|e| panic!("seed {name} frame: {e}"))
}

/// The promotion gate's inputs: a complete experiment whose result an analysis
/// with an explicit scope `analyzes`, and that analysis `provides_evidence` to
/// the hypothesis (the shape `routes/experiment_loop.rs::analyze` writes).
async fn seed_completed_analysis(pool: &PgPool, agent: Uuid, hypothesis: Uuid) {
    let experiment: Uuid = sqlx::query_scalar(
        "INSERT INTO experiments (hypothesis_id, created_by, status) \
         VALUES ($1, $2, 'complete') RETURNING id",
    )
    .bind(hypothesis)
    .bind(agent)
    .fetch_one(pool)
    .await
    .expect("seed experiment");
    let result: Uuid = sqlx::query_scalar(
        "INSERT INTO experiment_results (experiment_id, data_source, raw_measurements, measurement_count) \
         VALUES ($1, 'instrument', '[]'::jsonb, 0) RETURNING id",
    )
    .bind(experiment)
    .fetch_one(pool)
    .await
    .expect("seed result");
    let analysis: Uuid = sqlx::query_scalar(
        "INSERT INTO analyses (analysis_type, method_description, inference_path, agent_id, properties) \
         VALUES ('automated', 'error-derived', 'novel', $1, $2) RETURNING id",
    )
    .bind(agent)
    .bind(serde_json::json!({"scope_limitations": [{"type": "small_sample_size"}]}))
    .fetch_one(pool)
    .await
    .expect("seed analysis");
    for (target, target_type, relationship) in [
        (result, "experiment_result", "analyzes"),
        (hypothesis, "claim", "provides_evidence"),
    ] {
        sqlx::query(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, properties) \
             VALUES ($1, 'analysis', $2, $3, $4, '{}')",
        )
        .bind(analysis)
        .bind(target)
        .bind(target_type)
        .bind(relationship)
        .execute(pool)
        .await
        .unwrap_or_else(|e| panic!("seed {relationship} edge: {e}"));
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn cli_promote_leaves_the_evidence_on_one_binary_frame(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "846b808e-cli").await;
    let claim =
        fixture::seed_owned_public_claim(&pool, agent, group, "846b808e cli promoted hypothesis")
            .await;
    let hyp_frame = binary_frame(&pool, "hypothesis_assessment").await;
    let rv_frame = binary_frame(&pool, "research_validity").await;
    seed_completed_analysis(&pool, agent, claim).await;
    // Untyped and evidence-less, like the `error_derived` BBA `analyze` writes;
    // Bel(supported) 0.8 clears the 0.6 promotion gate.
    let masses = serde_json::json!({"0": 0.8, "0,1": 0.2});
    let source = epigraph_db::MassFunctionRepository::store_with_perspective(
        &pool,
        claim,
        hyp_frame,
        Some(agent),
        None,
        &masses,
        None,
        Some("error_derived"),
        // Full weight: since 422 the gate reads the fold, which weights an
        // untyped row with no source_strength at 0.5 (0.8 would fold to 0.4).
        Some(1.0),
        None,
        "unknown",
        None,
    )
    .await
    .expect("seed the hypothesis_assessment BBA");

    let url = fixture::database_url_for(&pool).await;
    let out = Command::new(BIN)
        .args(["promote", &claim.to_string()])
        .env("EPIGRAPH_AGENT_ID", agent.to_string())
        .env("DATABASE_URL", &url)
        .env("MAINTENANCE_DATABASE_URL", &url)
        .env("RUST_LOG", "warn")
        .output()
        .expect("spawn hypothesis");
    assert!(
        out.status.success(),
        "hypothesis promote exited {:?}: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    let status: Option<String> =
        sqlx::query_scalar("SELECT properties->>'hypothesis_status' FROM claims WHERE id = $1")
            .bind(claim)
            .fetch_one(&pool)
            .await
            .expect("read status");
    assert_eq!(
        status.as_deref(),
        Some("promoted"),
        "CALIBRATION: the promotion ran"
    );

    let viewer = fixture::public_viewer(&pool).await;
    let folded: Vec<epigraph_db::MassFunctionRow> =
        epigraph_db::MassFunctionRepository::get_for_claim_binary_frames(&pool, &viewer, claim)
            .await
            .expect("binary-frame BBAs")
            .into_iter()
            .filter(|row| row.source_agent_id == Some(agent))
            .collect();
    assert_eq!(
        folded.len(),
        1,
        "the promoted evidence must be read ONCE across binary frames, got {:?}",
        folded
            .iter()
            .map(|r| (r.id, r.frame_id))
            .collect::<Vec<_>>()
    );
    assert_eq!(
        folded[0].frame_id, rv_frame,
        "it lives on research_validity"
    );
    assert_eq!(folded[0].masses, masses, "with the source's masses");
    // Since migration 422 the promotion MOVES the row in place (backlog
    // 4146768d): the same row, now on research_validity, not a copy.
    assert_eq!(folded[0].id, source, "the source row itself moved");
}

/// `hypothesis status` on a promoted hypothesis reads the frame its evidence
/// was moved to, `research_validity` (backlog 090221d9): reading
/// `hypothesis_assessment` printed zero belief, or, as here, the masses of a
/// BBA another agent filed there after the promotion.
#[sqlx::test(migrations = "../../migrations")]
async fn cli_status_of_a_promoted_hypothesis_reads_research_validity(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "090221d9-cli").await;
    let (later, _) = fixture::seed_agent_with_group(&pool, "090221d9-cli-later").await;
    let claim =
        fixture::seed_owned_public_claim(&pool, agent, group, "090221d9 cli promoted hypothesis")
            .await;
    let hyp_frame = binary_frame(&pool, "hypothesis_assessment").await;
    binary_frame(&pool, "research_validity").await;
    seed_completed_analysis(&pool, agent, claim).await;
    let store = |who: Uuid, masses: serde_json::Value| {
        let pool = pool.clone();
        async move {
            epigraph_db::MassFunctionRepository::store_with_perspective(
                &pool,
                claim,
                hyp_frame,
                Some(who),
                None,
                &masses,
                None,
                Some("error_derived"),
                // Full weight: since 422 the gate reads the fold, which weights an
                // untyped row with no source_strength at 0.5 (0.8 would fold to 0.4).
                Some(1.0),
                None,
                "unknown",
                None,
            )
            .await
            .expect("seed a hypothesis_assessment BBA")
        }
    };
    store(agent, serde_json::json!({"0": 0.8, "0,1": 0.2})).await;

    let url = fixture::database_url_for(&pool).await;
    let run = |args: [&str; 2]| {
        let out = Command::new(BIN)
            .args(args)
            .env("EPIGRAPH_AGENT_ID", agent.to_string())
            .env("DATABASE_URL", &url)
            .env("MAINTENANCE_DATABASE_URL", &url)
            .env("RUST_LOG", "warn")
            .output()
            .expect("spawn hypothesis");
        assert!(
            out.status.success(),
            "hypothesis {args:?} exited {:?}: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    let id = claim.to_string();
    run(["promote", &id]);
    store(later, serde_json::json!({"1": 0.9, "0,1": 0.1})).await;

    let printed = run(["status", &id]);
    assert!(
        printed.contains("Status: promoted"),
        "CALIBRATION: {printed}"
    );
    assert!(
        printed.contains("Supported:   0.8000") && printed.contains("Unsupported: 0.0000"),
        "a promoted hypothesis's status prints the evidence it was promoted on:\n{printed}"
    );
}

/// `experiment analyze` on a PROMOTED hypothesis files its error-derived BBA on
/// `research_validity`, the frame the promoted hypothesis's readers (`hypothesis
/// status`, the HTTP status) read (operator ruling R-8: writers follow the
/// readers). Filed on `hypothesis_assessment`, the new analysis is invisible to
/// every reader of the promoted hypothesis.
#[sqlx::test(migrations = "../../migrations")]
async fn cli_analyze_after_promotion_files_on_research_validity(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "r8-cli").await;
    let (later, _) = fixture::seed_agent_with_group(&pool, "r8-cli-later").await;
    fixture::seed_membership(&pool, later, group, "writer").await;
    let claim =
        fixture::seed_owned_public_claim(&pool, agent, group, "r8 cli hypothesis analyzed later")
            .await;
    let hyp_frame = binary_frame(&pool, "hypothesis_assessment").await;
    let rv_frame = binary_frame(&pool, "research_validity").await;
    seed_completed_analysis(&pool, agent, claim).await;
    epigraph_db::MassFunctionRepository::store_with_perspective(
        &pool,
        claim,
        hyp_frame,
        Some(agent),
        None,
        &serde_json::json!({"0": 0.8, "0,1": 0.2}),
        None,
        Some("error_derived"),
        // Full weight: since 422 the gate reads the fold, which weights an
        // untyped row with no source_strength at 0.5 (0.8 would fold to 0.4).
        Some(1.0),
        None,
        "unknown",
        None,
    )
    .await
    .expect("seed the hypothesis_assessment BBA");

    let url = fixture::database_url_for(&pool).await;
    let run = |bin: &str, args: &[&str]| {
        let out = Command::new(bin)
            .args(args)
            .env("EPIGRAPH_AGENT_ID", agent.to_string())
            .env("DATABASE_URL", &url)
            .env("MAINTENANCE_DATABASE_URL", &url)
            .env("RUST_LOG", "warn")
            .output()
            .expect("spawn the binary");
        assert!(
            out.status.success(),
            "{bin} {args:?} exited {:?}: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
    };
    let id = claim.to_string();
    run(BIN, &["promote", &id]);
    let on = |frame: Uuid| {
        let pool = pool.clone();
        async move {
            sqlx::query_as::<_, (Option<Uuid>, Option<String>, serde_json::Value)>(
                "SELECT source_agent_id, combination_method, masses FROM mass_functions \
                  WHERE claim_id = $1 AND frame_id = $2 ORDER BY created_at, id",
            )
            .bind(claim)
            .bind(frame)
            .fetch_all(&pool)
            .await
            .expect("read BBAs")
        }
    };
    assert!(
        on(hyp_frame).await.is_empty(),
        "CALIBRATION: the promotion left nothing on hypothesis_assessment"
    );

    // A later experiment's result, analyzed through the real binary.
    let experiment: Uuid = sqlx::query_scalar(
        "INSERT INTO experiments (hypothesis_id, created_by, status) \
         VALUES ($1, $2, 'running') RETURNING id",
    )
    .bind(claim)
    .bind(later)
    .fetch_one(&pool)
    .await
    .expect("seed experiment");
    let result: Uuid = sqlx::query_scalar(
        "INSERT INTO experiment_results (experiment_id, data_source, raw_measurements, measurement_count) \
         VALUES ($1, 'instrument', $2, 2) RETURNING id",
    )
    .bind(experiment)
    .bind(serde_json::json!([
        {"value": 1.2, "random_error": 0.05, "systematic_error": 0.02},
        {"value": 1.1, "random_error": 0.05, "systematic_error": 0.02}
    ]))
    .fetch_one(&pool)
    .await
    .expect("seed result");
    run(
        env!("CARGO_BIN_EXE_experiment"),
        &[
            "analyze",
            &result.to_string(),
            "--direction",
            "refutes",
            "--agent-id",
            &later.to_string(),
            "--scope",
            "small_sample_size",
        ],
    );

    assert!(
        on(hyp_frame).await.is_empty(),
        "evidence analyzed after the promotion must not land on hypothesis_assessment"
    );
    let rv = on(rv_frame).await;
    let filed: Vec<_> = rv.iter().filter(|(a, _, _)| *a == Some(later)).collect();
    assert_eq!(
        filed.len(),
        1,
        "the later analysis is on research_validity: {rv:?}"
    );
    assert_eq!(filed[0].1.as_deref(), Some("error_derived"));
    assert!(
        filed[0]
            .2
            .get("1")
            .and_then(serde_json::Value::as_f64)
            .unwrap_or(0.0)
            > 0.0,
        "with the refuting masses: {:?}",
        filed[0].2
    );
    assert!(
        rv.iter().any(|(a, _, _)| *a == Some(agent)),
        "beside the promoted evidence: {rv:?}"
    );
}

/// Every BBA on (claim, frame), oldest first, as `(id, masses)`.
async fn frame_rows(pool: &PgPool, claim: Uuid, frame: Uuid) -> Vec<(Uuid, serde_json::Value)> {
    sqlx::query_as(
        "SELECT id, masses FROM mass_functions WHERE claim_id = $1 AND frame_id = $2 \
         ORDER BY created_at ASC, id ASC",
    )
    .bind(claim)
    .bind(frame)
    .fetch_all(pool)
    .await
    .expect("read BBA rows")
}

/// A promotable hypothesis: a completed analysis with an explicit scope and a
/// `hypothesis_assessment` BBA whose Bel(supported) 0.8 clears the gate.
async fn promotable(pool: &PgPool, tag: &str) -> (Uuid, Uuid, Uuid, Uuid) {
    let (agent, group) = fixture::seed_agent_with_group(pool, tag).await;
    let claim =
        fixture::seed_owned_public_claim(pool, agent, group, &format!("{tag} hypothesis")).await;
    let hyp_frame = binary_frame(pool, "hypothesis_assessment").await;
    let rv_frame = binary_frame(pool, "research_validity").await;
    seed_completed_analysis(pool, agent, claim).await;
    store_assessment(
        pool,
        claim,
        hyp_frame,
        agent,
        serde_json::json!({"0": 0.8, "0,1": 0.2}),
    )
    .await;
    (agent, claim, hyp_frame, rv_frame)
}

async fn store_assessment(
    pool: &PgPool,
    claim: Uuid,
    hyp_frame: Uuid,
    agent: Uuid,
    masses: serde_json::Value,
) -> Uuid {
    epigraph_db::MassFunctionRepository::store_with_perspective(
        pool,
        claim,
        hyp_frame,
        Some(agent),
        None,
        &masses,
        None,
        Some("error_derived"),
        // Full weight: since 422 the gate reads the fold, which weights an
        // untyped row with no source_strength at 0.5 (0.8 would fold to 0.4).
        Some(1.0),
        None,
        "unknown",
        None,
    )
    .await
    .expect("seed a hypothesis_assessment BBA")
}

fn promote_cmd(url: &str, agent: Uuid, claim: Uuid) -> Command {
    let mut cmd = Command::new(BIN);
    cmd.args(["promote", &claim.to_string()])
        .env("EPIGRAPH_AGENT_ID", agent.to_string())
        .env("DATABASE_URL", url)
        .env("MAINTENANCE_DATABASE_URL", url)
        .env("RUST_LOG", "warn");
    cmd
}

/// Backlog 03b1508f (1): `hypothesis promote` refuses an already-promoted
/// hypothesis, as `POST /hypothesis/:id/promote` does (409) since #687. At
/// origin/main the CLI re-ran the gate on `hypothesis_assessment` only, so a
/// BBA filed there after the promotion (here a ready-making one) passed it,
/// and the CLI promoted again and moved that BBA onto `research_validity`.
#[sqlx::test(migrations = "../../migrations")]
async fn cli_refuses_to_promote_an_already_promoted_hypothesis(pool: PgPool) {
    let (agent, claim, hyp_frame, rv_frame) = promotable(&pool, "03b1508f-cli-twice").await;
    let url = fixture::database_url_for(&pool).await;
    let first = promote_cmd(&url, agent, claim)
        .output()
        .expect("spawn hypothesis");
    assert!(
        first.status.success(),
        "CALIBRATION: the first promotion runs: {}",
        String::from_utf8_lossy(&first.stderr)
    );
    let promoted = frame_rows(&pool, claim, rv_frame).await;
    assert_eq!(promoted.len(), 1, "CALIBRATION: one promoted row");

    let later = store_assessment(
        &pool,
        claim,
        hyp_frame,
        agent,
        serde_json::json!({"0": 0.95, "0,1": 0.05}),
    )
    .await;
    let again = promote_cmd(&url, agent, claim)
        .output()
        .expect("spawn hypothesis");
    let stderr = String::from_utf8_lossy(&again.stderr);
    assert!(
        !again.status.success(),
        "a second promotion must be refused, got exit {:?}: {}",
        again.status.code(),
        String::from_utf8_lossy(&again.stdout)
    );
    assert!(
        stderr.contains("already promoted; nothing was written"),
        "the pre-check refuses it, before the gate and the transaction: {stderr}"
    );
    assert!(
        !stderr.contains("concurrent"),
        "a sequential re-promotion is the pre-check's refusal, not the race's: {stderr}"
    );
    assert_eq!(
        frame_rows(&pool, claim, rv_frame).await,
        promoted,
        "the refused promotion leaves research_validity as the first one left it"
    );
    assert!(
        frame_rows(&pool, claim, hyp_frame)
            .await
            .iter()
            .any(|(id, _)| *id == later),
        "the refused promotion leaves the later hypothesis_assessment BBA in place"
    );
}

/// Backlog 03b1508f (2): the promote gate is atomic. A promotion whose gate
/// read the hypothesis as not yet promoted, while another promotion was
/// committing, must not promote it again once that one has committed. Here
/// the other promotion holds the claim row with its status write
/// uncommitted; the CLI is started, waits on that row, and the other commits.
/// At origin/main the CLI's status write simply ran after the other's commit
/// and the second promotion moved the evidence again (exit 0).
#[sqlx::test(migrations = "../../migrations")]
async fn cli_promotion_racing_a_committed_promotion_is_refused(pool: PgPool) {
    let (agent, claim, hyp_frame, rv_frame) = promotable(&pool, "03b1508f-cli-race").await;
    let source = frame_rows(&pool, claim, hyp_frame).await;
    assert_eq!(source.len(), 1, "CALIBRATION: one source BBA");
    let url = fixture::database_url_for(&pool).await;
    let db: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(&pool)
        .await
        .expect("database name");

    let mut other = pool
        .begin()
        .await
        .expect("the other promotion's transaction");
    sqlx::query(
        "UPDATE claims SET properties = properties || '{\"hypothesis_status\": \"promoted\"}' \
         WHERE id = $1",
    )
    .bind(claim)
    .execute(&mut *other)
    .await
    .expect("the other promotion's status write");

    let child = promote_cmd(&url, agent, claim)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn hypothesis");
    let mut blocked = false;
    for _ in 0..1200 {
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity \
              WHERE datname = $1 AND wait_event_type = 'Lock'",
        )
        .bind(&db)
        .fetch_one(&pool)
        .await
        .expect("read pg_stat_activity");
        if waiting > 0 {
            blocked = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(
        blocked,
        "CALIBRATION: the CLI promotion reached the claim row the other promotion holds"
    );
    other.commit().await.expect("the other promotion commits");

    let out = tokio::task::spawn_blocking(move || child.wait_with_output())
        .await
        .expect("join")
        .expect("wait for hypothesis");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success(),
        "the racing promotion must be refused once the other committed, got exit {:?}: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        stderr.contains("concurrent promotion"),
        "the conditional status write refuses it (its 0-row path): {stderr}"
    );
    assert!(
        frame_rows(&pool, claim, rv_frame).await.is_empty(),
        "the refused promotion writes no research_validity copy"
    );
    assert_eq!(
        frame_rows(&pool, claim, hyp_frame).await,
        source,
        "the refused promotion leaves the source BBA in place"
    );
}

/// Backlog 03b1508f (1), the other refusal the HTTP route makes (400): a
/// hypothesis that is not ready (no completed analysis here, though its
/// `hypothesis_assessment` BBA clears the belief threshold) is refused by the
/// CLI too, with nothing written and its status unchanged.
#[sqlx::test(migrations = "../../migrations")]
async fn cli_refuses_to_promote_a_hypothesis_that_is_not_ready(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "03b1508f-cli-not-ready").await;
    let claim =
        fixture::seed_owned_public_claim(&pool, agent, group, "03b1508f not ready hypothesis")
            .await;
    let hyp_frame = binary_frame(&pool, "hypothesis_assessment").await;
    let rv_frame = binary_frame(&pool, "research_validity").await;
    let source = store_assessment(
        &pool,
        claim,
        hyp_frame,
        agent,
        serde_json::json!({"0": 0.8, "0,1": 0.2}),
    )
    .await;
    let url = fixture::database_url_for(&pool).await;

    let out = promote_cmd(&url, agent, claim)
        .output()
        .expect("spawn hypothesis");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success(),
        "a hypothesis that is not ready must be refused, got exit {:?}: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(stderr.contains("not ready"), "{stderr}");
    assert!(
        !stderr.contains("InsufficientBelief"),
        "CALIBRATION: refused for the missing analysis, not for its belief: {stderr}"
    );
    assert!(
        frame_rows(&pool, claim, rv_frame).await.is_empty(),
        "the refused promotion writes no research_validity row"
    );
    assert!(
        frame_rows(&pool, claim, hyp_frame)
            .await
            .iter()
            .any(|(id, _)| *id == source),
        "the refused promotion leaves the hypothesis_assessment BBA in place"
    );
    let status: Option<String> =
        sqlx::query_scalar("SELECT properties->>'hypothesis_status' FROM claims WHERE id = $1")
            .bind(claim)
            .fetch_one(&pool)
            .await
            .expect("the hypothesis");
    assert_ne!(
        status.as_deref(),
        Some("promoted"),
        "the refused promotion does not flip the status"
    );
}

/// An `analysis -relationship-> target` edge, seeded as superuser.
async fn seed_analysis_edge(
    pool: &PgPool,
    analysis: Uuid,
    target: Uuid,
    target_type: &str,
    relationship: &str,
) {
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, properties) \
         VALUES ($1, 'analysis', $2, $3, $4, '{}')",
    )
    .bind(analysis)
    .bind(target)
    .bind(target_type)
    .bind(relationship)
    .execute(pool)
    .await
    .unwrap_or_else(|e| panic!("seed {relationship} edge: {e}"));
}

/// An analysis by `agent` carrying `scope` as its `scope_limitations`.
async fn seed_analysis(pool: &PgPool, agent: Uuid, scope: serde_json::Value) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO analyses (analysis_type, method_description, inference_path, agent_id, properties) \
         VALUES ('automated', 'error-derived', 'novel', $1, $2) RETURNING id",
    )
    .bind(agent)
    .bind(serde_json::json!({ "scope_limitations": scope }))
    .fetch_one(pool)
    .await
    .expect("seed analysis")
}

/// Review of backlog 6e68279f: the CLI's promotion gate (both `status` and
/// `promote`) counts an analysis's explicit scope only when that analysis
/// `analyzes` a result of one of the hypothesis's experiments. A `concludes`
/// edge alone (which `/api/v1/edges` admits from any analysis, filed by
/// anyone) does not meet the criterion.
///
/// The hypothesis has a completed experiment, analyzed by an analysis with NO
/// scope (so the completed-analysis criterion holds), plus an outsider's
/// scoped analysis that only `concludes` on it. CONTROL: once the scoped
/// analysis also `analyzes` the result, the same hypothesis promotes.
#[sqlx::test(migrations = "../../migrations")]
async fn cli_gate_ignores_a_scoped_analysis_that_analyzed_no_experiment(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "6e68279f-cli-gate").await;
    let (outsider, _) = fixture::seed_agent_with_group(&pool, "6e68279f-cli-outsider").await;
    let claim =
        fixture::seed_owned_public_claim(&pool, agent, group, "6e68279f cli gated hypothesis")
            .await;
    let hyp_frame = binary_frame(&pool, "hypothesis_assessment").await;
    binary_frame(&pool, "research_validity").await;
    store_assessment(
        &pool,
        claim,
        hyp_frame,
        agent,
        serde_json::json!({"0": 0.8, "0,1": 0.2}),
    )
    .await;
    let experiment: Uuid = sqlx::query_scalar(
        "INSERT INTO experiments (hypothesis_id, created_by, status) \
         VALUES ($1, $2, 'complete') RETURNING id",
    )
    .bind(claim)
    .bind(agent)
    .fetch_one(&pool)
    .await
    .expect("seed experiment");
    let result: Uuid = sqlx::query_scalar(
        "INSERT INTO experiment_results (experiment_id, data_source, raw_measurements, measurement_count) \
         VALUES ($1, 'instrument', '[]'::jsonb, 0) RETURNING id",
    )
    .bind(experiment)
    .fetch_one(&pool)
    .await
    .expect("seed result");
    let unscoped = seed_analysis(&pool, agent, serde_json::json!([])).await;
    seed_analysis_edge(&pool, unscoped, result, "experiment_result", "analyzes").await;
    seed_analysis_edge(&pool, unscoped, claim, "claim", "concludes").await;
    let forged = seed_analysis(
        &pool,
        outsider,
        serde_json::json!([{"type": "small_sample_size"}]),
    )
    .await;
    seed_analysis_edge(&pool, forged, claim, "claim", "concludes").await;

    let url = fixture::database_url_for(&pool).await;
    let status_out = Command::new(BIN)
        .args(["status", &claim.to_string()])
        .env("EPIGRAPH_AGENT_ID", agent.to_string())
        .env("DATABASE_URL", &url)
        .env("MAINTENANCE_DATABASE_URL", &url)
        .env("RUST_LOG", "warn")
        .output()
        .expect("spawn hypothesis status");
    let printed = String::from_utf8_lossy(&status_out.stdout);
    assert!(status_out.status.success(), "status: {printed}");
    assert!(
        printed.contains("NoExplicitScope"),
        "a scoped analysis that analyzed none of the hypothesis's experiments must not meet \
         the explicit-scope criterion:\n{printed}"
    );
    assert!(
        !printed.contains("NoRealEvidence") && !printed.contains("InsufficientBelief"),
        "CALIBRATION: the scope is the only failing criterion:\n{printed}"
    );
    let out = promote_cmd(&url, agent, claim)
        .output()
        .expect("spawn promote");
    assert!(
        !out.status.success(),
        "promote must refuse: {}",
        String::from_utf8_lossy(&out.stdout)
    );

    // CONTROL: the same scoped analysis, once it analyzes the result.
    seed_analysis_edge(&pool, forged, result, "experiment_result", "analyzes").await;
    let out = promote_cmd(&url, agent, claim)
        .output()
        .expect("spawn promote");
    assert!(
        out.status.success(),
        "CONTROL: with the analyzes edge the gate passes: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Backlog 4146768d: `experiment analyze` runs by ONE agent on two results of
/// one active hypothesis are two rows on `hypothesis_assessment`, each on its
/// result's own `analysis` slot, and both reach the hypothesis's cache. Under
/// the agent's unslotted key the second analysis replaced the first. A
/// re-analysis of the SECOND result replaces its row rather than adding a
/// third that the fold would count as independent evidence (review of
/// 4146768d: keyed on the fresh `analyses` row, it added one).
#[sqlx::test(migrations = "../../migrations")]
async fn cli_repeat_analyses_by_one_agent_are_one_row_per_result(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "4146768d-cli-repeat").await;
    let claim =
        fixture::seed_owned_public_claim(&pool, agent, group, "4146768d cli repeat analyses").await;
    let hyp_frame = binary_frame(&pool, "hypothesis_assessment").await;
    binary_frame(&pool, "research_validity").await;
    sqlx::query(
        "UPDATE claims SET properties = coalesce(properties, '{}'::jsonb) \
                || '{\"hypothesis_status\": \"active\"}'::jsonb WHERE id = $1",
    )
    .bind(claim)
    .execute(&pool)
    .await
    .expect("mark the hypothesis active");
    let url = fixture::database_url_for(&pool).await;
    let mut results = Vec::new();
    for _ in 0..2 {
        let experiment: Uuid = sqlx::query_scalar(
            "INSERT INTO experiments (hypothesis_id, created_by, status) \
             VALUES ($1, $2, 'running') RETURNING id",
        )
        .bind(claim)
        .bind(agent)
        .fetch_one(&pool)
        .await
        .expect("seed experiment");
        let result: Uuid = sqlx::query_scalar(
            "INSERT INTO experiment_results (experiment_id, data_source, raw_measurements, measurement_count) \
             VALUES ($1, 'instrument', $2, 2) RETURNING id",
        )
        .bind(experiment)
        .bind(serde_json::json!([
            {"value": 1.2, "random_error": 0.05, "systematic_error": 0.02},
            {"value": 1.1, "random_error": 0.05, "systematic_error": 0.02}
        ]))
        .fetch_one(&pool)
        .await
        .expect("seed result");
        results.push(result);
    }
    // Result 1 once, result 2 twice.
    for result in [results[0], results[1], results[1]] {
        let out = Command::new(env!("CARGO_BIN_EXE_experiment"))
            .args([
                "analyze",
                &result.to_string(),
                "--direction",
                "supports",
                "--agent-id",
                &agent.to_string(),
                "--scope",
                "small_sample_size",
            ])
            .env("DATABASE_URL", &url)
            .env("MAINTENANCE_DATABASE_URL", &url)
            .env("RUST_LOG", "warn")
            .output()
            .expect("spawn experiment");
        assert!(
            out.status.success(),
            "experiment analyze exited {:?}: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let rows: Vec<(Option<String>, Option<Uuid>)> = sqlx::query_as(
        "SELECT slot_kind, slot_id FROM mass_functions \
          WHERE claim_id = $1 AND frame_id = $2 AND source_agent_id = $3 ORDER BY created_at",
    )
    .bind(claim)
    .bind(hyp_frame)
    .bind(agent)
    .fetch_all(&pool)
    .await
    .expect("read the analyses' BBAs");
    assert_eq!(
        rows.len(),
        2,
        "one row per analysed result, the repeat replaced its row: {rows:?}"
    );
    assert_eq!(
        rows.iter()
            .map(|r| (r.0.as_deref(), r.1))
            .collect::<Vec<_>>(),
        results
            .iter()
            .map(|r| (Some("analysis"), Some(*r)))
            .collect::<Vec<_>>(),
        "each row is on its result's slot"
    );
    let cache_frame: Option<Uuid> =
        sqlx::query_scalar("SELECT belief_frame_id FROM claims WHERE id = $1")
            .bind(claim)
            .fetch_one(&pool)
            .await
            .expect("read the cache");
    assert_eq!(
        cache_frame,
        Some(hyp_frame),
        "the analyses' fold is the hypothesis's cache"
    );
}
