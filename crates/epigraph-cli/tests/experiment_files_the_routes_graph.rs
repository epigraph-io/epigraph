//! `experiment` writes the rows the HTTP routes write (backlog 2e64b8a2): both
//! run `epigraph_engine::hypothesis_loop`.
//!
//! The command had its own copy of the analysis, which filed no evidence row
//! and tied the analysis to the hypothesis with a `provides_evidence` edge, so
//! the same result analyzed by a route and by the command left two different
//! graphs.
//!
//! The real binary runs via `CARGO_BIN_EXE_experiment` against the
//! `#[sqlx::test]` database, with both DSN variables set explicitly (see
//! `hypothesis_promote_moves_bba.rs`).

mod viewer_fixture;

use sqlx::PgPool;
use std::process::Command;
use uuid::Uuid;
use viewer_fixture as fixture;

/// Run `experiment` and return the UUID its first line ends with.
fn run(url: &str, args: &[&str]) -> Uuid {
    let out = Command::new(env!("CARGO_BIN_EXE_experiment"))
        .args(args)
        .env("DATABASE_URL", url)
        .env("MAINTENANCE_DATABASE_URL", url)
        .env("RUST_LOG", "warn")
        .output()
        .expect("spawn experiment");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        out.status.success(),
        "`experiment {args:?}` failed: {stdout}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    stdout
        .lines()
        .next()
        .and_then(|l| l.rsplit(' ').next())
        .and_then(|id| id.parse().ok())
        .unwrap_or_else(|| panic!("no id on the first line of {stdout:?}"))
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_analyzed_result_is_evidence_the_analysis_interprets(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "2e64b8a2-graph").await;
    let claim =
        fixture::seed_owned_public_claim(&pool, agent, group, "2e64b8a2 hypothesis in the graph")
            .await;
    sqlx::query(
        "INSERT INTO frames (name, hypotheses) \
         VALUES ('hypothesis_assessment', ARRAY['true','false']::text[]) ON CONFLICT DO NOTHING",
    )
    .execute(&pool)
    .await
    .expect("seed frame");
    let url = fixture::database_url_for(&pool).await;
    let (claim_arg, agent_arg) = (claim.to_string(), agent.to_string());

    let experiment = run(&url, &["create", &claim_arg, "--agent-id", &agent_arg]);
    let file = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("2e64b8a2-results-{experiment}.json"));
    std::fs::write(
        &file,
        r#"{"data_source": "instrument", "measurements": [
            {"value": 1.2, "random_error": 0.05, "systematic_error": 0.02}]}"#,
    )
    .expect("write results");
    let experiment_arg = experiment.to_string();
    let result = run(
        &url,
        &[
            "submit",
            &experiment_arg,
            file.to_str().expect("utf-8"),
            "--agent-id",
            &agent_arg,
        ],
    );

    // Two analyses of one result, in opposite directions.
    let result_arg = result.to_string();
    let analyses = ["supports", "refutes"].map(|direction| {
        run(
            &url,
            &[
                "analyze",
                &result_arg,
                "--direction",
                direction,
                "--agent-id",
                &agent_arg,
            ],
        )
    });

    let evidence: Vec<(Uuid, String)> =
        sqlx::query_as("SELECT id, raw_content FROM evidence WHERE claim_id = $1")
            .bind(claim)
            .fetch_all(&pool)
            .await
            .expect("read evidence");
    assert_eq!(evidence.len(), 1, "one result is one evidence row");
    let observed: serde_json::Value =
        serde_json::from_str(&evidence[0].1).expect("the evidence holds the result");
    assert_eq!(observed["result_id"], serde_json::json!(result));

    for (analysis, direction) in analyses.iter().zip(["supports", "refutes"]) {
        let to_hypothesis: Vec<(String, Option<String>)> = sqlx::query_as(
            "SELECT relationship, properties->>'direction' FROM edges \
              WHERE source_id = $1 AND target_id = $2",
        )
        .bind(analysis)
        .bind(claim)
        .fetch_all(&pool)
        .await
        .expect("read the analysis's edges");
        assert_eq!(
            to_hypothesis,
            vec![("concludes".to_string(), Some(direction.to_string()))]
        );
        let interpreted: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM edges WHERE source_id = $1 AND source_type = 'evidence' \
                AND target_id = $2 AND relationship = 'interpreted_by'",
        )
        .bind(evidence[0].0)
        .bind(analysis)
        .fetch_one(&pool)
        .await
        .expect("count interpreted_by");
        assert_eq!(interpreted, 1, "the {direction} analysis's input");
    }
}
