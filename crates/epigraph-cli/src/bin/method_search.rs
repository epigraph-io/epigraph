//! Finds the methods of a hypothesis's experiments that lack evidence, and asks
//! the model for leads on each.
//!
//! Usage: method_search --agent-id UUID <hypothesis_id> [--gaps-only]
//!                       [--gap "PEG-silane SAM on HfO2"]
//!
//! It runs as the agent it names, on a connection stamped with that agent's
//! viewer ([`epigraph_cli::agent_session`]): a hypothesis the agent cannot read
//! is not found, and a method is scored on the claims the agent may read.
//!
//! **It stores nothing.** The model is given no search tool and no reference is
//! looked up, so what it returns is recalled, not found: a paper, a DOI or a
//! number may not exist. The leads are printed as unverified suggestions. A
//! claim, a truth value or a `supports` edge needs a source somebody has read:
//! check a lead, then ingest the paper itself (`ingest-document`).
//!
//! Exit status: 0 when no method lacks evidence, 3 when some do (leads
//! printed), 1 on an error, 2 on a usage error.

use clap::Parser;
use epigraph_cli::agent_session::{Access, AgentSession};
use epigraph_cli::enrichment::llm_client::{create_llm_client, LlmError, LlmProvider};
use std::io::Write;
use std::sync::Arc;
use uuid::Uuid;

/// Exit status when methods without evidence remain. `experiment
/// search-methods` tells it from a failure.
const EXIT_GAPS_REMAIN: i32 = 3;

#[derive(Parser)]
#[command(
    name = "method_search",
    about = "Find methods that lack evidence and print unverified leads (stores nothing)"
)]
struct Args {
    /// Hypothesis claim UUID
    hypothesis_id: Uuid,

    /// The agent the command runs as (required). It reads what this agent may
    /// read.
    #[arg(
        long,
        env = "EPIGRAPH_AGENT_ID",
        hide_env_values = true,
        value_name = "UUID"
    )]
    agent_id: Uuid,

    /// Only process methods with evidence_score < 0.3
    #[arg(long)]
    gaps_only: bool,

    /// Ask about a specific gap description instead of auto-detecting
    #[arg(long)]
    gap: Option<String>,
}

/// What a run found.
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    NoGaps,
    GapsRemain,
}

#[tokio::main]
async fn main() {
    dotenvy::dotenv().ok();
    tracing_subscriber::fmt()
        .with_env_filter(std::env::var("RUST_LOG").unwrap_or_else(|_| "info".into()))
        .init();

    let args = Args::parse();

    let exit_code = match connect_and_run(&args).await {
        Ok(Outcome::NoGaps) => 0,
        Ok(Outcome::GapsRemain) => EXIT_GAPS_REMAIN,
        Err(e) => {
            eprintln!("Error: {e}");
            1
        }
    };
    std::process::exit(exit_code);
}

async fn connect_and_run(args: &Args) -> Result<Outcome, Box<dyn std::error::Error>> {
    let session = AgentSession::from_env(args.agent_id).await?;
    let connect = || create_llm_client("epigraph");
    run(args, &session, connect, &mut std::io::stdout()).await
}

/// Print each gap and the model's leads for it to `out`. Reads the graph and
/// writes nothing to it. `connect` is called only when there is a gap.
///
/// # Errors
/// When a read fails, when no model is available, or when the model gave no
/// usable answer for one of the gaps (after the others were printed).
async fn run(
    args: &Args,
    session: &AgentSession,
    connect: impl FnOnce() -> Result<Arc<dyn LlmProvider>, LlmError>,
    out: &mut impl Write,
) -> Result<Outcome, Box<dyn std::error::Error>> {
    let mut read = session.read().await?;
    session
        .require_hypothesis(&mut read, args.hypothesis_id, Access::Read)
        .await?;

    // 1. Load hypothesis
    let (statement,): (String,) = sqlx::query_as("SELECT content FROM claims WHERE id = $1")
        .bind(args.hypothesis_id)
        .fetch_one(&mut *read)
        .await
        .map_err(|e| format!("Hypothesis {}: {e}", args.hypothesis_id))?;

    // 2. Load methods for hypothesis's experiments
    let experiments =
        epigraph_db::ExperimentRepository::get_for_hypothesis(&mut *read, args.hypothesis_id)
            .await?;

    let mut gaps: Vec<(String, f64)> = Vec::new(); // (method name, evidence_score)

    for exp in &experiments {
        if let Some(method_ids) = &exp.method_ids {
            for mid in method_ids {
                if let Some(method) = epigraph_db::MethodRepository::get(&mut *read, *mid).await? {
                    let evidence = epigraph_db::MethodRepository::get_evidence_strength(
                        &mut *read,
                        session.viewer(),
                        method.id,
                    )
                    .await?;
                    let score = evidence.avg_belief;

                    let is_gap = method.source_claim_ids.is_empty() || score < 0.3;
                    if is_gap || (!args.gaps_only && args.gap.is_some()) {
                        gaps.push((method.name.clone(), score));
                    }
                }
            }
        }
    }

    // No connection is held while the model answers.
    drop(read);

    if gaps.is_empty() {
        writeln!(
            out,
            "No evidence gaps found for hypothesis {}",
            args.hypothesis_id
        )?;
        return Ok(Outcome::NoGaps);
    }

    writeln!(out, "Found {} gap(s):", gaps.len())?;
    for (name, score) in &gaps {
        writeln!(out, "  - {name} (evidence: {score:.3})")?;
    }

    // 3. Ask for leads on each gap
    let client = connect().map_err(|e| e.to_string())?;
    let mut unanswered = Vec::new();

    for (method_name, _score) in &gaps {
        let gap_desc = args
            .gap
            .clone()
            .unwrap_or_else(|| format!("{method_name} for {statement}"));

        let prompt = format!(
            r#"Suggest leads for finding published evidence about: {gap_desc}
Context: This method is part of an experimental protocol for: {statement}

You have no search tool: answer from memory. A person will check every lead
before it is used, so give null for any field you do not remember, and never
make one up.

Return a JSON array of leads. Each lead object:
{{
  "content": "One sentence: what a paper is remembered to report",
  "doi": "10.xxxx/yyyy or null",
  "journal": "Journal name or null",
  "year": 2024,
  "is_preprint": false,
  "protocol_parameters": {{
    "concentration": "2 mM",
    "temperature": "25°C"
  }}
}}

Focus on: specific concentrations, temperatures, thicknesses, performance metrics, and protocol parameters.
Return at most 8 leads."#,
        );

        tracing::info!("Asking for leads for hypothesis {}", args.hypothesis_id);
        let response = match client.complete_json(&prompt).await {
            Ok(v) => v,
            Err(e) => {
                eprintln!("No leads for {method_name}: {e}");
                unanswered.push(method_name.as_str());
                continue;
            }
        };

        // The response might be the array directly or wrapped.
        let Some(leads) = response
            .as_array()
            .or_else(|| response.get("claims").and_then(|v| v.as_array()))
        else {
            eprintln!("Unexpected response format for {method_name}: not a JSON array");
            unanswered.push(method_name.as_str());
            continue;
        };

        writeln!(
            out,
            "\nUNVERIFIED suggestions for {method_name}, recalled by the model \
             (no search was run, no DOI was looked up):"
        )?;
        for lead in leads.iter().filter_map(render_lead) {
            writeln!(out, "  - {lead}")?;
        }
    }

    writeln!(
        out,
        "\nNothing was stored: every gap above remains. Check a suggestion against its source, \
         then ingest that source."
    )?;
    if unanswered.is_empty() {
        Ok(Outcome::GapsRemain)
    } else {
        Err(format!("the model gave no leads for: {}", unanswered.join(", ")).into())
    }
}

/// One lead on one line, or `None` when it says nothing.
fn render_lead(lead: &serde_json::Value) -> Option<String> {
    let mut line = lead.get("content")?.as_str()?.to_string();
    for (name, field) in [
        ("DOI", "doi"),
        ("journal", "journal"),
        ("year", "year"),
        ("preprint", "is_preprint"),
        ("parameters", "protocol_parameters"),
    ] {
        match lead.get(field) {
            None | Some(serde_json::Value::Null | serde_json::Value::Bool(false)) => {}
            Some(serde_json::Value::String(text)) => line += &format!("; {name} {text}"),
            Some(value) => line += &format!("; {name} {value}"),
        }
    }
    Some(line)
}

// The one canonical viewer fixture, declared at the crate root because a
// `#[path]` inside an inline module resolves under a directory named after that
// module, which does not exist.
#[cfg(test)]
#[path = "../../../epigraph-db/tests/viewer_fixture.rs"]
mod viewer_fixture;

#[cfg(test)]
mod tests {
    use super::{run, AgentSession, Args, Outcome};
    use crate::viewer_fixture as fixture;
    use epigraph_cli::enrichment::llm_client::{LlmError, LlmProvider, MockLlmClient};
    use epigraph_db::SessionGucMode;
    use sqlx::PgPool;
    use std::sync::Arc;
    use uuid::Uuid;

    /// A hypothesis whose one experiment uses one method without evidence.
    async fn seed_gap(pool: &PgPool) -> (Uuid, Uuid) {
        let (agent, _) = fixture::seed_agent_with_group(pool, "method-search").await;
        let hypothesis = fixture::seed_public_claim(pool, agent, "a hypothesis with a gap").await;
        let method: Uuid = sqlx::query_scalar(
            "INSERT INTO methods (name, canonical_name, technique_type) \
             VALUES ('spin coating', 'spin-coating', 'synthesis') RETURNING id",
        )
        .fetch_one(pool)
        .await
        .expect("seed method");
        epigraph_db::ExperimentRepository::create(
            pool,
            hypothesis,
            agent,
            Some(&[method]),
            None,
            None,
        )
        .await
        .expect("seed experiment");
        (agent, hypothesis)
    }

    /// Every row a stored lead could become: claims, edges, evidence, BBAs and
    /// the methods' source claims.
    async fn graph(pool: &PgPool) -> (i64, i64, i64, i64, i64) {
        sqlx::query_as(
            "SELECT (SELECT count(*) FROM claims), (SELECT count(*) FROM edges), \
                    (SELECT count(*) FROM evidence), (SELECT count(*) FROM mass_functions), \
                    (SELECT COALESCE(sum(cardinality(source_claim_ids)), 0) FROM methods)",
        )
        .fetch_one(pool)
        .await
        .expect("count the graph")
    }

    /// `agent`'s session, as the command opens it: on the test database, with
    /// every connection in the application role.
    async fn session(pool: &PgPool, agent: Uuid) -> AgentSession {
        let url = fixture::database_url_for(pool).await;
        let joint = if url.contains('?') { '&' } else { '?' };
        let url = format!("{url}{joint}options[role]=epigraph_app");
        AgentSession::connect(&url, SessionGucMode::Session, agent)
            .await
            .expect("the agent's session")
    }

    async fn search(
        pool: &PgPool,
        agent: Uuid,
        hypothesis_id: Uuid,
        connect: impl FnOnce() -> Result<Arc<dyn LlmProvider>, LlmError>,
    ) -> (Result<Outcome, String>, String) {
        let args = Args {
            hypothesis_id,
            agent_id: agent,
            gaps_only: false,
            gap: None,
        };
        let mut printed = Vec::new();
        let outcome = run(&args, &session(pool, agent).await, connect, &mut printed)
            .await
            .map_err(|e| e.to_string());
        (outcome, String::from_utf8(printed).expect("utf-8"))
    }

    /// What the model returns is printed as an unverified suggestion and the
    /// graph is as it was, whether or not the text is already a claim. The gap
    /// stays a gap. The text has a two-byte character across byte 60.
    #[sqlx::test(migrations = "../../migrations")]
    async fn leads_are_printed_as_unverified_and_never_stored(pool: PgPool) {
        let (agent, hypothesis) = seed_gap(&pool).await;
        let known = format!("{}\u{b0}C anneal gives 3 nm films", "a".repeat(59));
        fixture::seed_public_claim(&pool, agent, &known).await;
        let answer = serde_json::json!([
            {"content": known, "doi": "10.1000/unchecked", "year": 2020, "truth_value": 0.95},
            {"content": "a second lead", "doi": null, "protocol_parameters": {"speed": "2000 rpm"}},
            {"doi": "10.1000/no-content"},
        ]);
        let before = graph(&pool).await;
        let (outcome, printed) = search(&pool, agent, hypothesis, || {
            Ok(Arc::new(MockLlmClient::with_responses(vec![answer])))
        })
        .await;
        assert_eq!(outcome, Ok(Outcome::GapsRemain));
        assert_eq!(graph(&pool).await, before, "the graph is unchanged");
        for part in [
            "UNVERIFIED suggestions for spin coating",
            "Nothing was stored",
            &format!("  - {known}; DOI 10.1000/unchecked; year 2020\n"),
            "  - a second lead; parameters {\"speed\":\"2000 rpm\"}\n",
        ] {
            assert!(printed.contains(part), "missing {part:?} in {printed}");
        }
        assert!(!printed.contains("0.95") && !printed.contains("FILLED"));
    }

    /// A model that did not answer is an error, not a gap report.
    #[sqlx::test(migrations = "../../migrations")]
    async fn a_model_that_gives_no_answer_is_an_error(pool: PgPool) {
        let (agent, hypothesis) = seed_gap(&pool).await;
        let (outcome, _) = search(&pool, agent, hypothesis, || {
            let client = MockLlmClient::new();
            client.set_malformed(true);
            Ok(Arc::new(client))
        })
        .await;
        assert!(outcome.is_err_and(|e| e.contains("spin coating")));
    }

    /// A method is scored on the claims the agent may read: evidence private to
    /// a group fills the gap for a member and not for anyone else. To an agent
    /// that cannot read the hypothesis, it does not exist.
    #[sqlx::test(migrations = "../../migrations")]
    async fn a_run_sees_what_its_agent_may_read(pool: PgPool) {
        let (member, hypothesis) = seed_gap(&pool).await;
        let (other, group) = fixture::seed_agent_with_group(&pool, "method-evidence").await;
        let evidence = fixture::seed_group_claim(&pool, other, group, "private evidence").await;
        sqlx::query("UPDATE claims SET truth_value = 0.9, pignistic_prob = NULL WHERE id = $1")
            .bind(evidence)
            .execute(&pool)
            .await
            .expect("set the truth value");
        sqlx::query("UPDATE methods SET source_claim_ids = ARRAY[$1]")
            .bind(evidence)
            .execute(&pool)
            .await
            .expect("cite the evidence");
        let empty = || -> Result<Arc<dyn LlmProvider>, LlmError> {
            Ok(Arc::new(MockLlmClient::with_responses(vec![
                serde_json::json!([]),
            ])))
        };
        let (outcome, _) = search(&pool, other, hypothesis, empty).await;
        assert_eq!(outcome, Ok(Outcome::NoGaps));
        let (outcome, _) = search(&pool, member, hypothesis, empty).await;
        assert_eq!(outcome, Ok(Outcome::GapsRemain));

        let private = fixture::seed_group_claim(&pool, other, group, "private hypothesis").await;
        let (outcome, printed) = search(&pool, member, private, empty).await;
        assert!(outcome.is_err_and(|e| e.contains(&format!("hypothesis {private} not found"))));
        assert_eq!(printed, "");
    }
}
