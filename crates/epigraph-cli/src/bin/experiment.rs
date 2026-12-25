//! Experiment lifecycle CLI.
//!
//! experiment create <hypothesis_id> --agent-id UUID [--method-ids id1,id2]
//! experiment design <hypothesis_id> [--llm [--output PATH] [--overwrite]]
//! experiment search-methods <hypothesis_id> [--gap "description"]
//! experiment start <experiment_id>
//! experiment submit <experiment_id> <results.json>
//! experiment add <result_id> <measurements.json>
//! experiment analyze <result_id> --direction supports|refutes [--scope "limitation1,limitation2"]
//!
//! Every command that writes runs `epigraph_engine::hypothesis_loop`, as the
//! HTTP routes do (backlog 2e64b8a2), in one transaction on the operator's
//! maintenance connection. The edges are unsigned: an operator command holds no
//! edge key.

use clap::{Parser, Subcommand};
use epigraph_engine::{hypothesis_loop, EvidenceDirection};
use uuid::Uuid;

#[derive(Parser)]
#[command(name = "experiment", about = "Manage experimental lifecycle")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create a new experiment for a hypothesis
    Create {
        /// Hypothesis claim UUID
        hypothesis_id: Uuid,
        /// Agent UUID
        #[arg(long, env = "EPIGRAPH_AGENT_ID", hide_env_values = true)]
        agent_id: Uuid,
        /// Method UUIDs (comma-separated)
        #[arg(long, value_delimiter = ',')]
        method_ids: Vec<Uuid>,
        /// Protocol description
        #[arg(long)]
        protocol: Option<String>,
    },
    /// Show experiment design with methods and evidence scores
    Design {
        /// Hypothesis claim UUID
        hypothesis_id: Uuid,
        /// Use LLM for full protocol generation (delegates to protocol_gen)
        #[arg(long)]
        llm: bool,
        /// Output path for LLM-generated protocol
        #[arg(long, default_value = "docs/protocols/generated-protocol.md")]
        output: String,
        /// With --llm: replace the experiment's stored protocol and the
        /// output file. Without it the run is refused when either exists
        #[arg(long, requires = "llm")]
        overwrite: bool,
    },
    /// List the methods that lack evidence, with unverified leads (runs
    /// method_search, which stores nothing). Fails when gaps remain
    SearchMethods {
        /// Hypothesis claim UUID
        hypothesis_id: Uuid,
        /// Ask about this gap instead of the detected ones
        #[arg(long)]
        gap: Option<String>,
    },
    /// Start a designed experiment (set status to running). One that holds
    /// results or has ended is refused
    Start {
        /// Experiment UUID
        experiment_id: Uuid,
    },
    /// Submit results for an experiment
    Submit {
        /// Experiment UUID
        experiment_id: Uuid,
        /// Path to results JSON file
        results_file: String,
    },
    /// Add measurements to an existing result
    Add {
        /// Experiment result UUID
        result_id: Uuid,
        /// Path to measurements JSON file
        measurements_file: String,
    },
    /// Analyze results and build mass function
    Analyze {
        /// Experiment result UUID
        result_id: Uuid,
        /// Evidence direction: `supports` or `refutes`
        #[arg(long)]
        direction: EvidenceDirection,
        /// Agent UUID
        #[arg(long, env = "EPIGRAPH_AGENT_ID", hide_env_values = true)]
        agent_id: Uuid,
        /// Scope limitations (comma-separated)
        #[arg(long, value_delimiter = ',')]
        scope: Vec<String>,
        /// Expected value for effect size calculation
        #[arg(long, value_parser = epigraph_cli::float_args::finite)]
        expected_value: Option<f64>,
    },
}

#[tokio::main]
async fn main() {
    dotenvy::dotenv().ok();
    tracing_subscriber::fmt()
        .with_env_filter(std::env::var("RUST_LOG").unwrap_or_else(|_| "info".into()))
        .init();

    let cli = Cli::parse();

    // CLI maintenance bin: the operator is the authority and the work is
    // corpus-wide. See `epigraph_cli::MaintenancePool` for why that earns a
    // bypass and a request handler does not.
    //
    // Built AFTER clap has parsed: an argv error must be reported as an argv
    // error, not as a connection failure. And `_maint_conn` is held for the
    // whole run — the lease attests to THAT connection, and the pre-PR-15
    // template dropped it while the viewer lived on.
    let maint = epigraph_cli::MaintenancePool::connect("experiment")
        .await
        .expect("maintenance pool");
    let session = maint
        .viewer(epigraph_db::visibility::SystemReason::SchemaContractTest)
        .await
        .expect("maintenance viewer");
    let viewer = session.viewer();
    if let Err(e) = run(cli, maint.pool().clone(), viewer).await {
        eprintln!("Error: {e}");
        std::process::exit(1);
    }
}

async fn run(
    cli: Cli,
    pool: sqlx::PgPool,
    viewer: &epigraph_db::visibility::Viewer,
) -> Result<(), Box<dyn std::error::Error>> {
    match cli.command {
        Command::Create {
            hypothesis_id,
            agent_id,
            method_ids,
            protocol,
        } => {
            let method_ids_opt = if method_ids.is_empty() {
                None
            } else {
                Some(method_ids)
            };
            let mut tx = pool.begin().await?;
            let exp_id = hypothesis_loop::create_experiment(
                &mut tx,
                None,
                hypothesis_id,
                agent_id,
                method_ids_opt.as_deref(),
                protocol.as_deref(),
            )
            .await?;
            tx.commit().await?;

            println!("Experiment created: {exp_id}");
            Ok(())
        }
        Command::Design {
            hypothesis_id,
            llm,
            output,
            overwrite,
        } => {
            if llm {
                // Delegate to protocol_gen binary
                let mut cmd = tokio::process::Command::new("protocol_gen");
                cmd.arg(hypothesis_id.to_string())
                    .arg("--output")
                    .arg(&output);
                if overwrite {
                    cmd.arg("--overwrite");
                }
                let status = cmd
                    .status()
                    .await
                    .map_err(|e| format!("Failed to run protocol_gen: {e}"))?;
                if !status.success() {
                    return Err("protocol_gen failed".into());
                }
            } else {
                design_skeleton(&pool, viewer, hypothesis_id).await?;
            }
            Ok(())
        }
        Command::SearchMethods { hypothesis_id, gap } => {
            // Delegate to method_search binary
            let mut cmd = tokio::process::Command::new("method_search");
            cmd.arg(hypothesis_id.to_string());
            if let Some(g) = &gap {
                cmd.arg("--gap").arg(g);
            }
            let status = cmd
                .status()
                .await
                .map_err(|e| format!("Failed to run method_search: {e}"))?;
            match status.code() {
                Some(0) => Ok(()),
                // `method_search`'s EXIT_GAPS_REMAIN
                Some(3) => Err("method_search reported remaining gaps".into()),
                _ => Err(format!("method_search failed ({status})").into()),
            }
        }
        Command::Start { experiment_id } => {
            let mut tx = pool.begin().await?;
            hypothesis_loop::start_experiment(&mut tx, experiment_id).await?;
            tx.commit().await?;
            println!("Experiment {experiment_id} started");
            Ok(())
        }
        Command::Submit {
            experiment_id,
            results_file,
        } => submit_results(&pool, experiment_id, &results_file).await,
        Command::Add {
            result_id,
            measurements_file,
        } => add_measurements(&pool, result_id, &measurements_file).await,
        Command::Analyze {
            result_id,
            direction,
            agent_id,
            scope,
            expected_value,
        } => {
            analyze(
                &pool,
                viewer,
                result_id,
                direction,
                agent_id,
                &scope,
                expected_value,
            )
            .await
        }
    }
}

/// `experiment design` without `--llm`: the hypothesis, its experiments, and
/// each method with its evidence score. A failed read fails the command.
async fn design_skeleton(
    pool: &sqlx::PgPool,
    viewer: &epigraph_db::visibility::Viewer,
    hypothesis_id: Uuid,
) -> Result<(), Box<dyn std::error::Error>> {
    let (statement,): (String,) = sqlx::query_as("SELECT content FROM claims WHERE id = $1")
        .bind(hypothesis_id)
        .fetch_one(pool)
        .await?;

    let experiments =
        epigraph_db::ExperimentRepository::get_for_hypothesis(pool, hypothesis_id).await?;

    println!("Hypothesis: {statement}");
    println!("Experiments: {}\n", experiments.len());

    for exp in &experiments {
        println!("Experiment: {} (status: {})", exp.id, exp.status);
        if let Some(method_ids) = &exp.method_ids {
            for mid in method_ids {
                if let Some(method) = epigraph_db::MethodRepository::get(pool, *mid).await? {
                    let evidence = epigraph_db::MethodRepository::get_evidence_strength(
                        pool, viewer, method.id,
                    )
                    .await
                    // Reported, not scored: a 0 here would read as a gap in
                    // the literature.
                    .map_err(|e| {
                        format!("cannot read the evidence for method {}: {e}", method.name)
                    })?;
                    let score = evidence.avg_belief;
                    let gap = if score < 0.3 { " [GAP]" } else { "" };
                    println!(
                        "  Method: {} ({}){}",
                        method.name, method.technique_type, gap
                    );
                    println!(
                        "    Evidence: {score:.3} ({} source claims)",
                        method.source_claim_ids.len()
                    );
                    if let Some(conditions) = &method.typical_conditions {
                        println!("    Conditions: {conditions}");
                    }
                }
            }
        }
        println!();
    }

    if experiments.is_empty() {
        println!("No experiments designed yet. Use the API to design an experiment first.");
    }

    Ok(())
}

async fn submit_results(
    pool: &sqlx::PgPool,
    experiment_id: Uuid,
    results_file: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let file_content = std::fs::read_to_string(results_file)
        .map_err(|e| format!("Cannot read {results_file}: {e}"))?;
    let results: serde_json::Value = serde_json::from_str(&file_content)
        .map_err(|e| format!("Invalid JSON in {results_file}: {e}"))?;

    let data_source = results
        .get("data_source")
        .and_then(|v| v.as_str())
        .unwrap_or("manual");

    let measurements = results
        .get("measurements")
        .and_then(|v| v.as_array())
        .ok_or("results.json must contain 'measurements' array")?;

    let mut tx = pool.begin().await?;
    let result_id =
        hypothesis_loop::submit_results(&mut tx, None, experiment_id, data_source, measurements)
            .await?;
    tx.commit().await?;

    println!("Result submitted: {result_id}");
    println!("Measurements: {}", measurements.len());
    Ok(())
}

async fn add_measurements(
    pool: &sqlx::PgPool,
    result_id: Uuid,
    measurements_file: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let file_content = std::fs::read_to_string(measurements_file)
        .map_err(|e| format!("Cannot read {measurements_file}: {e}"))?;
    let new_measurements: Vec<serde_json::Value> = serde_json::from_str(&file_content)
        .map_err(|e| format!("Invalid JSON array in {measurements_file}: {e}"))?;

    let mut tx = pool.begin().await?;
    hypothesis_loop::add_measurements(&mut tx, result_id, &new_measurements).await?;
    tx.commit().await?;

    println!(
        "Added {} measurements to result {result_id}",
        new_measurements.len()
    );
    Ok(())
}

async fn analyze(
    pool: &sqlx::PgPool,
    viewer: &epigraph_db::visibility::Viewer,
    result_id: Uuid,
    direction: EvidenceDirection,
    agent_id: Uuid,
    scope_strs: &[String],
    expected_value: Option<f64>,
) -> Result<(), Box<dyn std::error::Error>> {
    // One transaction: an analyze that fails part-way leaves nothing.
    let mut tx = pool.begin().await?;
    let result = epigraph_db::ExperimentResultRepository::get(&mut *tx, result_id)
        .await?
        .ok_or(format!("Result {result_id} not found"))?;
    let experiment = epigraph_db::ExperimentRepository::get(&mut *tx, result.experiment_id)
        .await?
        .ok_or(format!("Experiment {} not found", result.experiment_id))?;
    let hypothesis_id = experiment.hypothesis_id.ok_or(format!(
        "Experiment {} has no hypothesis, so an analysis of its result has nothing to conclude on",
        experiment.id
    ))?;
    let scope_limitations: Vec<serde_json::Value> = scope_strs
        .iter()
        .map(|s| serde_json::json!({ "type": s }))
        .collect();
    let (analysis_id, mass) = hypothesis_loop::analyze(
        &mut tx,
        viewer,
        None,
        &hypothesis_loop::AnalysisRequest {
            hypothesis_id,
            experiment_id: experiment.id,
            result_id,
            author: agent_id,
            direction,
            scope_limitations: &scope_limitations,
            expected_value,
        },
    )
    .await?;
    tx.commit().await?;

    println!("Analysis created: {analysis_id}");
    println!("Hypothesis: {hypothesis_id}");
    println!("Direction: {}", direction.as_str());
    println!("Evidence strength: {:.4}", mass.evidence_strength);
    println!("Precision ratio: {:.4}", mass.precision_ratio);

    Ok(())
}

#[cfg(test)]
#[path = "../../../epigraph-db/tests/viewer_fixture.rs"]
mod viewer_fixture;

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::PgPool;

    /// `experiment design` reports an evidence read that fails. It scores a
    /// method only from a read that answered: the first run, over the same
    /// rows, succeeds.
    #[sqlx::test(migrations = "../../migrations")]
    async fn design_reports_a_failed_evidence_read(pool: PgPool) {
        let (agent, group) = viewer_fixture::seed_agent_with_group(&pool, "design-read").await;
        let hypothesis: Uuid = sqlx::query_scalar(
            "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                                 visibility, owner_group_id) \
             VALUES (gen_random_uuid(), 'a designed hypothesis', sha256('design-read'), 0.5, $1, \
                     true, 'public', $2) RETURNING id",
        )
        .bind(agent)
        .bind(group)
        .fetch_one(&pool)
        .await
        .expect("seed the hypothesis");
        let method: Uuid = sqlx::query_scalar(
            "INSERT INTO methods (id, name, canonical_name, technique_type, source_claim_ids) \
             VALUES (gen_random_uuid(), 'tip scan', 'tip scan', 'measurement', $1) RETURNING id",
        )
        .bind(vec![hypothesis])
        .fetch_one(&pool)
        .await
        .expect("seed the method");
        epigraph_db::ExperimentRepository::create(
            &pool,
            hypothesis,
            agent,
            Some(&[method]),
            None,
            None,
        )
        .await
        .expect("seed the experiment");
        let (_scoped, viewer) = viewer_fixture::bypass(&pool).await;

        design_skeleton(&pool, &viewer, hypothesis)
            .await
            .expect("the design of a readable plan");

        // Only the evidence read names this column.
        sqlx::query("ALTER TABLE claims RENAME COLUMN pignistic_prob TO pignistic_prob_gone")
            .execute(&pool)
            .await
            .expect("break the evidence read");
        let refused = design_skeleton(&pool, &viewer, hypothesis)
            .await
            .expect_err("a failed evidence read is not a score")
            .to_string();
        assert!(
            refused.contains("cannot read the evidence for method tip scan")
                && refused.contains("pignistic_prob"),
            "the report names the method and the failure: {refused}"
        );
    }
}
