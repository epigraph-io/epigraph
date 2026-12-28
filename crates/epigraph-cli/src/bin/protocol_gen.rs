//! LLM-based experimental protocol generation.
//!
//! Loads a hypothesis claim, its linked experiments and methods, and semantically
//! similar grounded neighbor claims, then calls Claude CLI to generate a structured
//! experimental protocol in markdown format.
//!
//! Usage: protocol_gen --agent-id UUID <hypothesis_id>
//!                      [--output docs/protocols/YYYY-MM-DD-name.md] [--overwrite]
//!
//! It runs as the agent it names, on connections stamped with that agent's
//! viewer ([`epigraph_cli::agent_session`]): a hypothesis the agent cannot read
//! is not found, and one it cannot write is refused before the model is asked.
//!
//! The protocol is stored on the experiment, which everyone who reads the
//! hypothesis reads. So the claims given to the model are the ones all of them
//! may read (the audience rule of `ClaimRepository::grounded_neighborhood`),
//! whatever else the agent could read.

use clap::Parser;
use epigraph_cli::agent_session::{Access, AgentSession};
use epigraph_cli::enrichment::llm_client::{create_llm_client, LlmProvider};
use std::io::Write;
use uuid::Uuid;

#[derive(Parser)]
#[command(
    name = "protocol_gen",
    about = "Generate experimental protocol from hypothesis"
)]
struct Args {
    /// Hypothesis claim UUID
    hypothesis_id: Uuid,

    /// The agent the command runs as (required). It reads what this agent may
    /// read, and stores the protocol
    /// only where it may write.
    #[arg(
        long,
        env = "EPIGRAPH_AGENT_ID",
        hide_env_values = true,
        value_name = "UUID"
    )]
    agent_id: Uuid,

    /// Output file path for the protocol markdown
    #[arg(long, default_value = "docs/protocols/generated-protocol.md")]
    output: String,

    /// Replace the experiment's stored protocol and the output file. Without
    /// it the run is refused when either exists.
    #[arg(long)]
    overwrite: bool,
}

/// How many grounded neighbours are read, and how many of the current ones the
/// prompt holds.
const NEIGHBOR_LIMIT: i64 = 50;
const PROMPT_NEIGHBORS: usize = 10;

#[tokio::main]
async fn main() {
    dotenvy::dotenv().ok();
    tracing_subscriber::fmt()
        .with_env_filter(std::env::var("RUST_LOG").unwrap_or_else(|_| "info".into()))
        .init();

    let args = Args::parse();

    // The LLM comes from the shared `epigraph` provider auto-detect.
    let result = match create_llm_client("epigraph") {
        Ok(client) => connect_and_run(&args, client.as_ref()).await,
        Err(e) => Err(e.to_string().into()),
    };
    if let Err(e) = result {
        eprintln!("Error: {e}");
        std::process::exit(1);
    }
}

async fn connect_and_run(
    args: &Args,
    client: &dyn LlmProvider,
) -> Result<(), Box<dyn std::error::Error>> {
    let session = AgentSession::from_env(args.agent_id).await?;
    run(args, &session, client).await
}

async fn run(
    args: &Args,
    session: &AgentSession,
    client: &dyn LlmProvider,
) -> Result<(), Box<dyn std::error::Error>> {
    let viewer = session.viewer();
    let mut read = session.read().await?;
    session
        .require_hypothesis(&mut read, args.hypothesis_id, Access::Write)
        .await?;

    // 1. Load hypothesis claim
    let hypothesis: (String, serde_json::Value, Option<Uuid>, Option<String>) = sqlx::query_as(
        "SELECT content, properties, \
                CASE WHEN visibility = 'group' THEN owner_group_id END, embedding::text \
           FROM claims WHERE id = $1",
    )
    .bind(args.hypothesis_id)
    .fetch_one(&mut *read)
    .await
    .map_err(|e| format!("Hypothesis {}: {e}", args.hypothesis_id))?;

    // `audience`: the group a private hypothesis is private to, `None` for a
    // public one.
    let (statement, properties, audience, vector) = hypothesis;
    tracing::info!("Hypothesis: {}", args.hypothesis_id);

    // 2. Load experiments and methods with evidence scores
    let experiments =
        epigraph_db::ExperimentRepository::get_for_hypothesis(&mut *read, args.hypothesis_id)
            .await?;
    tracing::info!("Found {} experiments", experiments.len());

    // Before the model call: what this run would replace.
    let output_path = std::path::Path::new(&args.output);
    if !args.overwrite {
        if let Some(exp) = experiments.first().filter(|e| e.protocol.is_some()) {
            return Err(format!(
                "experiment {} already has a protocol; pass --overwrite to replace it",
                exp.id
            )
            .into());
        }
        if output_path.exists() {
            return Err(format!(
                "{} already exists; pass --overwrite to replace it, or another --output",
                args.output
            )
            .into());
        }
    }

    let mut method_context = Vec::new();
    for exp in &experiments {
        if let Some(method_ids) = &exp.method_ids {
            for mid in method_ids {
                if let Some(method) = epigraph_db::MethodRepository::get(&mut *read, *mid).await? {
                    let evidence = epigraph_db::MethodRepository::evidence_strength_for_audience(
                        &mut *read, viewer, method.id, audience,
                    )
                    .await?;
                    method_context.push(serde_json::json!({
                        "name": method.name,
                        "technique_type": method.technique_type,
                        "typical_conditions": method.typical_conditions,
                        "measures": method.measures,
                        "limitations": method.limitations,
                        "evidence_score": evidence.avg_belief,
                        "source_claim_count": evidence.claim_count,
                    }));
                }
            }
        }
    }

    // 3. Load neighborhood claims (semantically similar, grounded, within search radius)
    let search_radius: f64 = properties
        .get("search_radius")
        .and_then(|v| v.as_f64())
        .unwrap_or(0.3);

    // A hypothesis without a vector has no neighbourhood.
    let mut neighbor_claims: Vec<(String, f64)> = Vec::new();
    if let Some(vector) = &vector {
        let near = epigraph_db::ClaimRepository::grounded_neighborhood(
            &mut *read,
            viewer,
            vector,
            args.hypothesis_id,
            search_radius,
            NEIGHBOR_LIMIT,
            audience,
        )
        .await?;
        let ids: Vec<Uuid> = near.iter().map(|n| n.id).collect();
        // The scope is asked again: a claim may have become private since the
        // read above.
        neighbor_claims = sqlx::query_as(
            "SELECT content, truth_value FROM claims \
              WHERE id = ANY($1) AND is_current AND candidate_state = 'committed' \
                AND (visibility = 'public' OR owner_group_id = $2) \
              ORDER BY array_position($1, id)",
        )
        .bind(&ids)
        .bind(audience)
        .fetch_all(&mut *read)
        .await?;
    }
    // No connection is held while the model answers.
    drop(read);

    tracing::info!(
        "Found {} neighbor claims (threshold={search_radius})",
        neighbor_claims.len()
    );

    // 4. Build prompt for Claude
    let prompt = format!(
        r##"You are an experimental protocol designer for a scientific knowledge graph system.

Generate a detailed experimental protocol for testing this hypothesis:
"{statement}"

Research question: {research_question}

Available methods and their evidence:
{methods_json}

Related claims from the knowledge graph (grounded in literature):
{neighbors_json}

Return a JSON object with this exact structure:
{{
  "protocol_markdown": "# Experimental Protocol\n\n## Overview\n...",
  "critical_gaps": ["list of methods with evidence_score < 0.5"],
  "methods_used": [{{"name": "method name", "evidence_score": 0.88}}],
  "estimated_duration_days": 16
}}

The protocol_markdown should include:
1. Overview with hypothesis statement
2. Materials and equipment list with specific concentrations, catalog numbers
3. Phase-by-phase procedure (6 phases recommended) with timing
4. Measurement parameters with expected ranges and error budgets
5. Controls (positive and negative)
6. Evidence traceability table (method → evidence score → source papers)
7. Critical gaps section for any method with evidence_score < 0.5
8. Expected outcomes with quantitative predictions
9. Failure modes and contingencies

IMPORTANT: Return ONLY the JSON object. No markdown wrapping, no explanation."##,
        statement = statement,
        research_question = properties
            .get("research_question")
            .and_then(|v| v.as_str())
            .unwrap_or("Not specified"),
        methods_json = serde_json::to_string_pretty(&method_context)?,
        neighbors_json = serde_json::to_string_pretty(
            &neighbor_claims
                .iter()
                .take(PROMPT_NEIGHBORS)
                .map(|(c, t)| serde_json::json!({"content": c, "truth_value": t}))
                .collect::<Vec<_>>()
        )?,
    );

    // 5. Call the LLM
    tracing::info!(
        "Calling LLM ({}) for protocol generation...",
        client.model_name()
    );

    let response = client
        .complete_json(&prompt)
        .await
        .map_err(|e| format!("LLM error: {e}"))?;

    // 6. Extract protocol_markdown and other fields
    let protocol_md = response
        .get("protocol_markdown")
        .and_then(|v| v.as_str())
        .ok_or("Response missing 'protocol_markdown' field")?;

    let critical_gaps = response
        .get("critical_gaps")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    // 7. Store it on the most recent experiment and write the output file. The
    // row commits last, so a refused write leaves no file and a failed file
    // write leaves the row as it was.
    let mut tx = session.begin().await?;
    // Asked again: the hypothesis may have changed hands during the model call.
    session
        .require_hypothesis(&mut tx, args.hypothesis_id, Access::Write)
        .await?;
    if let Some(exp) = experiments.first() {
        let stored = sqlx::query(
            "UPDATE experiments SET protocol = $1 WHERE id = $2 AND ($3 OR protocol IS NULL)",
        )
        .bind(protocol_md)
        .bind(exp.id)
        .bind(args.overwrite)
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("could not store the protocol on experiment {}: {e}", exp.id))?;
        if stored.rows_affected() != 1 {
            return Err(format!(
                "experiment {} was deleted or given a protocol while this one was generated; \
                 nothing was stored",
                exp.id
            )
            .into());
        }
    }
    if let Some(parent) = output_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut options = std::fs::OpenOptions::new();
    if args.overwrite {
        options.write(true).create(true).truncate(true);
    } else {
        options.write(true).create_new(true);
    }
    let mut file = options
        .open(output_path)
        .map_err(|e| format!("could not write {}: {e}", args.output))?;
    file.write_all(protocol_md.as_bytes())?;
    tx.commit().await?;
    tracing::info!("Protocol written to {}", args.output);
    if let Some(exp) = experiments.first() {
        tracing::info!("Updated experiment {} protocol column", exp.id);
    }

    // 8. Report summary
    println!("Protocol generated: {}", args.output);
    println!("Methods used: {}", method_context.len());
    if !critical_gaps.is_empty() {
        println!("\nCritical gaps (evidence_score < 0.5):");
        for gap in &critical_gaps {
            println!("  - {gap}");
        }
        println!("\nRun method_search for leads on them before starting the experiment.");
    }

    Ok(())
}

// The one canonical viewer fixture, declared at the crate root because a
// `#[path]` inside an inline module resolves under a directory named after that
// module, which does not exist.
#[cfg(test)]
#[path = "../../../epigraph-db/tests/viewer_fixture.rs"]
mod viewer_fixture;

#[cfg(test)]
mod tests {
    use super::{run, AgentSession, Args};
    use crate::viewer_fixture as fixture;
    use epigraph_cli::enrichment::llm_client::{LlmError, LlmProvider};
    use epigraph_db::SessionGucMode;
    use sqlx::PgPool;
    use std::path::PathBuf;
    use std::sync::Mutex;
    use uuid::Uuid;

    /// Answers every prompt with one protocol and keeps the prompts.
    #[derive(Default)]
    struct Recorder {
        prompts: Mutex<Vec<String>>,
    }

    impl Recorder {
        fn prompts(&self) -> Vec<String> {
            self.prompts.lock().expect("prompts").clone()
        }
    }

    #[async_trait::async_trait]
    impl LlmProvider for Recorder {
        fn name(&self) -> &str {
            "recorder"
        }
        fn model_name(&self) -> &str {
            "recorder"
        }
        fn is_active(&self) -> bool {
            true
        }
        async fn complete_json(&self, prompt: &str) -> Result<serde_json::Value, LlmError> {
            self.prompts.lock().expect("prompts").push(prompt.into());
            Ok(serde_json::json!({ "protocol_markdown": "# the generated protocol" }))
        }
    }

    /// A path no other test writes.
    fn output() -> PathBuf {
        std::env::temp_dir().join(format!("protocol-gen-{}.md", Uuid::new_v4()))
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

    async fn generate(
        pool: &PgPool,
        agent: Uuid,
        client: &dyn LlmProvider,
        hypothesis_id: Uuid,
        output: &std::path::Path,
        overwrite: bool,
    ) -> Result<(), String> {
        let args = Args {
            hypothesis_id,
            agent_id: agent,
            output: output.to_str().expect("utf-8").to_string(),
            overwrite,
        };
        run(&args, &session(pool, agent).await, client)
            .await
            .map_err(|e| e.to_string())
    }

    const VECTOR_DIM: usize = 1536;

    async fn embed(pool: &PgPool, claim: Uuid) {
        let vector = format!("[{}]", vec!["0.1"; VECTOR_DIM].join(","));
        fixture::set_claim_embedding(pool, claim, &vector).await;
    }

    /// Make `claim` a grounded neighbour of every embedded claim: the shared
    /// vector and a public `asserts` edge from a paper, so that only the
    /// claim's own scope can keep it out.
    async fn ground(pool: &PgPool, claim: Uuid) {
        embed(pool, claim).await;
        let edge: Uuid = sqlx::query_scalar(
            "WITH p AS (INSERT INTO papers (id, doi, title) \
                        VALUES (gen_random_uuid(), '10.pg/' || gen_random_uuid()::text, 'pg') \
                        RETURNING id) \
             INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
             SELECT p.id, 'paper', $1, 'claim', 'asserts' FROM p RETURNING id",
        )
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("ground the neighbour");
        sqlx::query(
            "UPDATE edges SET visibility = 'public', \
                    owner_group_id = '00000000-0000-0000-0000-000000000000' WHERE id = $1",
        )
        .bind(edge)
        .execute(pool)
        .await
        .expect("force the grounding edge public");
    }

    async fn experiment(
        pool: &PgPool,
        hypothesis: Uuid,
        agent: Uuid,
        methods: &[Uuid],
        protocol: Option<&str>,
    ) -> Uuid {
        epigraph_db::ExperimentRepository::create(
            pool,
            hypothesis,
            agent,
            Some(methods),
            protocol,
            None,
        )
        .await
        .expect("seed experiment")
    }

    async fn stored(pool: &PgPool, experiment: Uuid) -> Option<String> {
        epigraph_db::ExperimentRepository::get(pool, experiment)
            .await
            .expect("read the experiment")
            .expect("the experiment exists")
            .protocol
    }

    /// The prompt and the stored protocol are read by whoever reads the
    /// hypothesis, so only claims all of them may read go in: public ones, and
    /// for a hypothesis private to a group that group's own. A method
    /// is scored on the same claims. The agent itself reads more: it is in the
    /// other group too.
    #[sqlx::test(migrations = "../../migrations")]
    async fn the_prompt_holds_only_claims_the_hypothesis_readers_may_read(pool: PgPool) {
        let (agent, own) = fixture::seed_agent_with_group(&pool, "pg-own").await;
        let (other_agent, other) = fixture::seed_agent_with_group(&pool, "pg-other").await;
        fixture::seed_membership(&pool, agent, other, "reader").await;
        let public = fixture::seed_public_claim(&pool, agent, "neighbour: public").await;
        let mine = fixture::seed_group_claim(&pool, agent, own, "neighbour: own group").await;
        let theirs =
            fixture::seed_group_claim(&pool, other_agent, other, "neighbour: other group").await;
        for claim in [public, mine, theirs] {
            ground(&pool, claim).await;
        }
        for (claim, truth) in [(public, 0.2), (mine, 0.4), (theirs, 0.9)] {
            sqlx::query("UPDATE claims SET truth_value = $2, pignistic_prob = NULL WHERE id = $1")
                .bind(claim)
                .bind(truth)
                .execute(&pool)
                .await
                .expect("set the truth value");
        }
        let method: Uuid = sqlx::query_scalar(
            "INSERT INTO methods (name, canonical_name, technique_type, source_claim_ids) \
             VALUES ('pg method', 'pg-method', 'synthesis', $1) RETURNING id",
        )
        .bind(vec![public, mine, theirs])
        .fetch_one(&pool)
        .await
        .expect("seed method");

        let open = fixture::seed_owned_public_claim(&pool, agent, own, "hypothesis: public").await;
        let closed = fixture::seed_group_claim(&pool, agent, own, "hypothesis: group").await;
        for (hypothesis, own_group, score, sources) in
            [(open, false, 0.2, 1), (closed, true, 0.3, 2)]
        {
            embed(&pool, hypothesis).await;
            experiment(&pool, hypothesis, agent, &[method], None).await;
            let client = Recorder::default();
            let file = output();
            generate(&pool, agent, &client, hypothesis, &file, false)
                .await
                .expect("generate");
            std::fs::remove_file(&file).expect("the protocol file was written");
            let prompt = client.prompts().pop().expect("one prompt");
            assert!(prompt.contains("neighbour: public"), "{prompt}");
            assert_eq!(prompt.contains("neighbour: own group"), own_group);
            assert!(!prompt.contains("neighbour: other group"), "{prompt}");
            let read = |field: &str| -> f64 {
                prompt
                    .lines()
                    .find_map(|l| l.trim().strip_prefix(&format!("\"{field}\": ")))
                    .and_then(|v| v.trim_end_matches(',').parse().ok())
                    .unwrap_or_else(|| panic!("no {field} in {prompt}"))
            };
            assert!((read("evidence_score") - score).abs() < 1e-9, "{prompt}");
            assert_eq!(read("source_claim_count") as i64, sources, "{prompt}");
        }
    }

    /// A stored protocol, or a file already at the output path, is replaced
    /// only with `--overwrite`; without it the run stops before the model call.
    #[sqlx::test(migrations = "../../migrations")]
    async fn an_existing_protocol_is_kept_unless_overwrite_is_given(pool: PgPool) {
        let (agent, own) = fixture::seed_agent_with_group(&pool, "pg-keep").await;
        let hypothesis =
            fixture::seed_owned_public_claim(&pool, agent, own, "hypothesis: written").await;
        let run_id = experiment(&pool, hypothesis, agent, &[], Some("written by hand")).await;
        let client = Recorder::default();

        let file = output();
        let refused = generate(&pool, agent, &client, hypothesis, &file, false).await;
        assert!(refused.is_err_and(|e| e.contains("--overwrite")));
        assert_eq!(
            stored(&pool, run_id).await.as_deref(),
            Some("written by hand")
        );
        assert!(!file.exists(), "a refused run writes no file");

        sqlx::query("UPDATE experiments SET protocol = NULL WHERE id = $1")
            .bind(run_id)
            .execute(&pool)
            .await
            .expect("clear the stored protocol");
        std::fs::write(&file, "a file by hand").expect("write the file");
        let refused = generate(&pool, agent, &client, hypothesis, &file, false).await;
        assert!(refused.is_err_and(|e| e.contains("--overwrite")));
        assert_eq!(
            std::fs::read_to_string(&file).expect("read"),
            "a file by hand"
        );
        assert_eq!(stored(&pool, run_id).await, None);
        assert!(client.prompts().is_empty(), "no model call was made");

        generate(&pool, agent, &client, hypothesis, &file, true)
            .await
            .expect("overwrite");
        assert_eq!(
            stored(&pool, run_id).await.as_deref(),
            Some("# the generated protocol")
        );
        assert_eq!(
            std::fs::read_to_string(&file).expect("read"),
            "# the generated protocol"
        );
        std::fs::remove_file(&file).expect("clean up");
    }

    /// A refused protocol write is the run's failure, and no file claims
    /// otherwise.
    #[sqlx::test(migrations = "../../migrations")]
    async fn a_refused_protocol_write_fails_the_run(pool: PgPool) {
        let (agent, own) = fixture::seed_agent_with_group(&pool, "pg-refused").await;
        let hypothesis =
            fixture::seed_owned_public_claim(&pool, agent, own, "hypothesis: refused").await;
        experiment(&pool, hypothesis, agent, &[], None).await;
        sqlx::raw_sql(
            "CREATE FUNCTION zz_refuse() RETURNS trigger LANGUAGE plpgsql AS \
             $$ BEGIN RAISE EXCEPTION 'protocol refused'; END $$; \
             CREATE TRIGGER zz_refuse BEFORE UPDATE ON experiments \
             FOR EACH ROW EXECUTE FUNCTION zz_refuse()",
        )
        .execute(&pool)
        .await
        .expect("install the refusing trigger");
        let file = output();
        let refused = generate(&pool, agent, &Recorder::default(), hypothesis, &file, false).await;
        assert!(refused.is_err_and(|e| e.contains("protocol refused")));
        assert!(!file.exists(), "no file is left behind");
    }

    /// A failed neighbourhood read is the run's failure, not "no neighbours".
    #[sqlx::test(migrations = "../../migrations")]
    async fn a_failed_neighbourhood_read_fails_the_run(pool: PgPool) {
        let (agent, own) = fixture::seed_agent_with_group(&pool, "pg-read").await;
        let hypothesis =
            fixture::seed_owned_public_claim(&pool, agent, own, "hypothesis: unread").await;
        embed(&pool, hypothesis).await;
        sqlx::query("ALTER TABLE edges RENAME TO edges_gone")
            .execute(&pool)
            .await
            .expect("make the read fail");
        let client = Recorder::default();
        let file = output();
        let failed = generate(&pool, agent, &client, hypothesis, &file, false).await;
        assert!(failed.is_err_and(|e| e.contains("edges")));
        assert!(client.prompts().is_empty(), "no model call was made");
    }

    /// The model is asked, and a protocol stored, only for an agent that may
    /// write the hypothesis: to an agent outside its group it does not exist,
    /// and a reader of the group is refused.
    #[sqlx::test(migrations = "../../migrations")]
    async fn only_a_writer_of_the_hypothesis_gets_a_protocol(pool: PgPool) {
        let (author, group) = fixture::seed_agent_with_group(&pool, "pg-writer").await;
        let (reader, _) = fixture::seed_agent_with_group(&pool, "pg-reader").await;
        fixture::seed_membership(&pool, reader, group, "reader").await;
        let (stranger, _) = fixture::seed_agent_with_group(&pool, "pg-stranger").await;
        let hypothesis = fixture::seed_group_claim(&pool, author, group, "hypothesis: ours").await;
        let run_id = experiment(&pool, hypothesis, author, &[], None).await;
        let file = output();
        for (agent, said) in [
            (stranger, format!("hypothesis {hypothesis} not found")),
            (reader, "holds no admin or writer membership".to_string()),
        ] {
            let client = Recorder::default();
            let refused = generate(&pool, agent, &client, hypothesis, &file, true).await;
            assert!(
                refused.as_ref().is_err_and(|e| e.contains(&said)),
                "{refused:?}"
            );
            assert!(client.prompts().is_empty(), "no model call was made");
            assert_eq!(stored(&pool, run_id).await, None);
            assert!(!file.exists(), "a refused run writes no file");
        }
        generate(&pool, author, &Recorder::default(), hypothesis, &file, true)
            .await
            .expect("a writer");
        std::fs::remove_file(&file).expect("the protocol file was written");
        assert_eq!(
            stored(&pool, run_id).await.as_deref(),
            Some("# the generated protocol")
        );
    }

    /// Gives `hypothesis` to the group `to` while the model answers.
    struct ChangesHands {
        pool: PgPool,
        hypothesis: Uuid,
        to: Uuid,
    }

    #[async_trait::async_trait]
    impl LlmProvider for ChangesHands {
        fn name(&self) -> &str {
            "changes-hands"
        }
        fn model_name(&self) -> &str {
            "changes-hands"
        }
        fn is_active(&self) -> bool {
            true
        }
        async fn complete_json(&self, _prompt: &str) -> Result<serde_json::Value, LlmError> {
            sqlx::query("UPDATE claims SET owner_group_id = $2 WHERE id = $1")
                .bind(self.hypothesis)
                .bind(self.to)
                .execute(&self.pool)
                .await
                .expect("the hypothesis changes hands");
            Ok(serde_json::json!({ "protocol_markdown": "# the generated protocol" }))
        }
    }

    /// The gate is asked again after the model call: a hypothesis that changed
    /// hands meanwhile gets no protocol. It has no experiment, so no row's own
    /// policy can refuse in the gate's place.
    #[sqlx::test(migrations = "../../migrations")]
    async fn a_hypothesis_that_changes_hands_during_the_call_gets_no_protocol(pool: PgPool) {
        let (agent, own) = fixture::seed_agent_with_group(&pool, "pg-before").await;
        let (_, to) = fixture::seed_agent_with_group(&pool, "pg-after").await;
        let hypothesis =
            fixture::seed_owned_public_claim(&pool, agent, own, "hypothesis: moving").await;
        let client = ChangesHands {
            pool: pool.clone(),
            hypothesis,
            to,
        };
        let file = output();
        let refused = generate(&pool, agent, &client, hypothesis, &file, false).await;
        assert!(!file.exists(), "a refused run writes no file");
        assert!(
            refused
                .as_ref()
                .is_err_and(|e| e.contains("holds no admin or writer membership")),
            "{refused:?}"
        );
    }
}
