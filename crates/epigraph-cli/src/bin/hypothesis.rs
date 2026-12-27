//! Hypothesis lifecycle CLI.
//!
//! hypothesis create "statement" (--public | --group UUID) [--search-radius 0.3] [--agent-id UUID]
//! hypothesis status <id>
//! hypothesis promote <id>
//!
//! Each command runs `epigraph_engine::hypothesis_loop`, as the HTTP routes do
//! (backlog 2e64b8a2), on the operator's maintenance connection.

use clap::{Parser, Subcommand};
use epigraph_engine::hypothesis_loop;
use uuid::Uuid;

#[derive(Parser)]
#[command(name = "hypothesis", about = "Manage epistemic hypotheses")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

/// The operator's tenancy choice, after clap has proved exactly one flag was
/// given. A two-variant enum rather than the raw `(bool, Option<Uuid>)` so the
/// "neither" and "both" states are unrepresentable past the parse.
#[derive(Debug, Clone, Copy)]
enum TenancyChoice {
    /// `--public`: readable by every authenticated agent.
    Public,
    /// `--group <uuid>`: readable only by live members of that group.
    Group(Uuid),
}

#[derive(Subcommand)]
enum Command {
    /// Create a new hypothesis claim with VOI assessment
    ///
    /// Exactly one of `--public` / `--group <uuid>` is REQUIRED. There is no
    /// default, deliberately: migration 074 (PR-16) removes the database's
    /// `DEFAULT 'public'`, and replacing it with a clap `default_value` would
    /// move the "public by omission" defect D1 names from `pg_attrdef` into
    /// argv rather than removing it. An operator who has not decided must be
    /// told, not guessed at.
    #[command(group(clap::ArgGroup::new("tenancy").required(true).multiple(false)))]
    Create {
        /// Hypothesis statement
        statement: String,
        /// Readable by every authenticated agent; owned by the author's
        /// personal group.
        #[arg(long, group = "tenancy")]
        public: bool,
        /// Readable only by live members of this group.
        #[arg(long, group = "tenancy", value_name = "UUID")]
        group: Option<Uuid>,
        /// Semantic search radius for neighborhood
        #[arg(long, default_value = "0.3", value_parser = epigraph_cli::float_args::non_negative)]
        search_radius: f64,
        /// Agent UUID
        #[arg(long, env = "EPIGRAPH_AGENT_ID", hide_env_values = true)]
        agent_id: Uuid,
        /// Optional research question
        #[arg(long)]
        research_question: Option<String>,
    },
    /// Show hypothesis status and promotion readiness
    Status {
        /// Hypothesis claim UUID
        id: Uuid,
    },
    /// Promote hypothesis to research_validity frame
    Promote {
        /// Hypothesis claim UUID
        id: Uuid,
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
    let maint = epigraph_cli::MaintenancePool::connect("hypothesis")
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
            statement,
            public,
            group,
            search_radius,
            agent_id,
            research_question,
        } => {
            // clap's ArgGroup guarantees exactly one of the two is present, so
            // the `None` arm below is unreachable through argv. It is still
            // written as a hard error rather than a `_ => Public` fallback: an
            // unreachable arm that DEFAULTS is how a later edit to the ArgGroup
            // silently reintroduces public-by-omission.
            let tenancy = match (public, group) {
                (_, Some(g)) => TenancyChoice::Group(g),
                (true, None) => TenancyChoice::Public,
                (false, None) => {
                    return Err("exactly one of --public / --group <uuid> is required".into())
                }
            };
            let embedder = epigraph_cli::embedding_service()
                .ok_or("OPENAI_API_KEY not set — embeddings required for hypothesis creation")?;
            create(
                &pool,
                viewer,
                embedder.as_ref(),
                &statement,
                tenancy,
                search_radius,
                agent_id,
                research_question.as_deref(),
            )
            .await
        }
        Command::Status { id } => status(&pool, viewer, id).await,
        Command::Promote { id } => promote(&pool, viewer, id).await,
    }
}

// Eight parameters, one over clippy's default: the eighth is the maintenance
// viewer the embedding write is spent under (backlog 832e89a8). Each is a
// distinct CLI input or handle; a parameter struct would only rename them.
#[allow(clippy::too_many_arguments)]
async fn create(
    pool: &sqlx::PgPool,
    viewer: &epigraph_db::visibility::Viewer,
    embedder: &dyn epigraph_embeddings::EmbeddingService,
    statement: &str,
    tenancy: TenancyChoice,
    search_radius: f64,
    agent_id: Uuid,
    research_question: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    // 1. Embed the hypothesis
    let embedding = embedder
        .generate(statement)
        .await
        .map_err(|e| format!("Embedding failed: {e}"))?;

    // Everything from here on is ONE transaction (backlog 2e64b8a2): the
    // claim, its frame row, the cached VOI score and the vacuous prior commit
    // together or not at all. Each used to run on the pool by itself, so a
    // failure part-way (no `hypothesis_assessment` frame, a refused write)
    // left a hypothesis claim with no frame, no prior or no score, and a
    // retry duplicated the claim. The embedding above is the one network
    // call, made before the transaction opens.
    let mut tx = pool.begin().await?;

    // Tenancy declaration (PR-16). `--public` owns the row with the AUTHOR's
    // personal group, not the world group: §8.2 A4 asserts no claim is
    // world-owned, and `public` is about who may read, not about who owns.
    let decl = match tenancy {
        TenancyChoice::Group(g) => epigraph_core::TenancyDecl::group(g),
        TenancyChoice::Public => {
            epigraph_db::ClaimRepository::default_decl_for_author(&mut tx, agent_id).await?
        }
    };

    let created = hypothesis_loop::create_hypothesis(
        &mut tx,
        viewer,
        &hypothesis_loop::NewHypothesis {
            statement,
            research_question,
            search_radius,
            agent_id,
            decl,
            vector: &epigraph_db::pgvector_literal(&embedding),
            // `epigraph_cli::embedding_service` is the provider that owns
            // `claims.embedding`.
            store_vector: true,
            key: None,
        },
    )
    .await?;

    tx.commit().await?;

    println!("Hypothesis created: {}", created.id);
    println!("VOI score: {:.3}", created.voi.score);
    println!("Grounded neighbors: {}", created.voi.neighbor_count);

    Ok(())
}

async fn status(
    pool: &sqlx::PgPool,
    viewer: &epigraph_db::visibility::Viewer,
    id: Uuid,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut conn = pool.acquire().await?;
    let status = hypothesis_loop::hypothesis_status(&mut conn, viewer, id).await?;

    println!("Hypothesis: {id}");
    println!("Status: {}", status.status.as_deref().unwrap_or("unknown"));
    println!("Statement: {}", status.content);
    println!("\nBelief:");
    println!("  Supported:   {:.4}", status.bel_supported);
    println!("  Unsupported: {:.4}", status.bel_unsupported);
    println!(
        "\nExperiments: {} total, {} with analysis",
        status.experiments, status.completed_with_analysis
    );
    println!(
        "\nPromotion: {}",
        if status.promotion.ready {
            "READY"
        } else {
            "NOT READY"
        }
    );
    if !status.promotion.failures.is_empty() {
        println!("Failures:");
        for f in &status.promotion.failures {
            println!("  - {f:?}");
        }
    }

    Ok(())
}

async fn promote(
    pool: &sqlx::PgPool,
    viewer: &epigraph_db::visibility::Viewer,
    id: Uuid,
) -> Result<(), Box<dyn std::error::Error>> {
    let status = {
        let mut conn = pool.acquire().await?;
        hypothesis_loop::hypothesis_status(&mut conn, viewer, id).await?
    };
    let mut tx = pool.begin().await?;
    let frame_id = hypothesis_loop::promote(&mut tx, viewer, &status).await?;
    tx.commit().await?;

    println!("Hypothesis {id} promoted to research_validity");
    println!("Research validity frame: {frame_id}");

    Ok(())
}

// The one canonical viewer fixture, for the tests below: a bypass viewer, as
// the binary's maintenance session hands its claim writer. Declared at the
// crate root because a `#[path]` inside an inline module resolves under a
// directory named after that module, which does not exist.
#[cfg(test)]
#[path = "../../../epigraph-db/tests/viewer_fixture.rs"]
mod viewer_fixture;

#[cfg(test)]
mod tests {
    //! `hypothesis create` is one transaction (backlog 2e64b8a2): the claim,
    //! its `claim_frames` row, the cached VOI score and the vacuous prior
    //! commit together or not at all. Each statement used to run on the pool
    //! by itself, so a failure part-way left a hypothesis claim with no
    //! frame, no prior or no score, and the VOI cache write's error was
    //! discarded (`.ok()`), so the command reported success without it.

    use super::*;
    use crate::viewer_fixture;
    use epigraph_embeddings::{EmbeddingConfig, EmbeddingService, MockProvider};
    use sqlx::PgPool;

    fn embedder() -> MockProvider {
        MockProvider::new(EmbeddingConfig::openai(1536))
    }

    async fn author(pool: &PgPool) -> Uuid {
        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO agents (id, public_key, created_at, updated_at) \
             VALUES ($1, sha256($1::text::bytea), NOW(), NOW())",
        )
        .bind(id)
        .execute(pool)
        .await
        .expect("insert the author");
        id
    }

    async fn hypothesis_frame(pool: &PgPool) -> Uuid {
        sqlx::query_scalar(
            "INSERT INTO frames (name, hypotheses) \
             VALUES ('hypothesis_assessment', ARRAY['true','false']::text[]) RETURNING id",
        )
        .fetch_one(pool)
        .await
        .expect("seed the hypothesis_assessment frame")
    }

    /// `(claims, claim_frames rows, BBAs)` of the hypotheses whose content is
    /// `statement`.
    async fn written(pool: &PgPool, statement: &str) -> (i64, i64, i64) {
        sqlx::query_as(
            "SELECT (SELECT count(*) FROM claims WHERE content = $1), \
                    (SELECT count(*) FROM claim_frames cf JOIN claims c ON c.id = cf.claim_id \
                      WHERE c.content = $1), \
                    (SELECT count(*) FROM mass_functions m JOIN claims c ON c.id = m.claim_id \
                      WHERE c.content = $1)",
        )
        .bind(statement)
        .fetch_one(pool)
        .await
        .expect("count what create wrote")
    }

    async fn run_create(pool: &PgPool, agent: Uuid, statement: &str) -> Result<(), String> {
        run_create_as(pool, agent, statement, TenancyChoice::Public).await
    }

    async fn run_create_as(
        pool: &PgPool,
        agent: Uuid,
        statement: &str,
        tenancy: TenancyChoice,
    ) -> Result<(), String> {
        run_create_within(pool, agent, statement, tenancy, 0.3).await
    }

    async fn run_create_within(
        pool: &PgPool,
        agent: Uuid,
        statement: &str,
        tenancy: TenancyChoice,
        search_radius: f64,
    ) -> Result<(), String> {
        let (_scoped, viewer) = viewer_fixture::bypass(pool).await;
        create(
            pool,
            &viewer,
            &embedder(),
            statement,
            tenancy,
            search_radius,
            agent,
            None,
        )
        .await
        .map_err(|e| e.to_string())
    }

    /// Backlog 832e89a8: the hypothesis claim is created through
    /// `ClaimRepository`, not the binary's own claim INSERT, and keeps
    /// everything that INSERT wrote: the declared tenancy, the `hypothesis`
    /// label, the lifecycle properties and the statement's embedding, all in
    /// the create's one transaction. The repository writer also records the
    /// `claim.created` event every repository create emits, which the raw
    /// INSERT never did; that event is what tells the two paths apart here.
    #[sqlx::test(migrations = "../../migrations")]
    async fn create_writes_the_claim_through_the_repository_with_its_tenancy_and_embedding(
        pool: PgPool,
    ) {
        let (agent, group) = viewer_fixture::seed_agent_with_group(&pool, "832e89a8").await;
        hypothesis_frame(&pool).await;
        let statement = "832e89a8 hypothesis written through the repository";
        run_create_as(&pool, agent, statement, TenancyChoice::Group(group))
            .await
            .expect("create succeeds");

        let (id, visibility, owner, labels, status, has_embedding): (
            Uuid,
            String,
            Option<Uuid>,
            Vec<String>,
            Option<String>,
            bool,
        ) = sqlx::query_as(
            "SELECT id, visibility::text, owner_group_id, labels, \
                    properties->>'hypothesis_status', embedding IS NOT NULL \
               FROM claims WHERE content = $1",
        )
        .bind(statement)
        .fetch_one(&pool)
        .await
        .expect("exactly one hypothesis claim");
        assert_eq!(
            (visibility.as_str(), owner),
            ("group", Some(group)),
            "--group declares a group-visible claim owned by that group"
        );
        assert_eq!(labels, vec!["hypothesis".to_string()]);
        assert_eq!(status.as_deref(), Some("active"));
        assert!(has_embedding, "the claim commits with its embedding");

        let expected = epigraph_db::pgvector_literal(
            &embedder()
                .generate(statement)
                .await
                .expect("embed the statement"),
        );
        let stored_matches: bool =
            sqlx::query_scalar("SELECT $2::vector = c.embedding FROM claims c WHERE c.id = $1")
                .bind(id)
                .bind(&expected)
                .fetch_one(&pool)
                .await
                .expect("compare the stored vector");
        assert!(
            stored_matches,
            "the stored vector is the statement's embedding"
        );

        let created_events: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM events \
              WHERE event_type = 'claim.created' AND payload->>'claim_id' = $1::text",
        )
        .bind(id)
        .fetch_one(&pool)
        .await
        .expect("count claim.created events");
        assert_eq!(
            created_events, 1,
            "the claim was created by a ClaimRepository writer (one claim.created event)"
        );
    }

    /// Calibration: with the frame present every part is written, the VOI
    /// score included.
    #[sqlx::test(migrations = "../../migrations")]
    async fn create_writes_the_claim_its_frame_row_its_prior_and_its_voi(pool: PgPool) {
        let agent = author(&pool).await;
        hypothesis_frame(&pool).await;
        let statement = "2e64b8a2 calibration hypothesis";
        run_create(&pool, agent, statement)
            .await
            .expect("create succeeds");
        assert_eq!(written(&pool, statement).await, (1, 1, 1));
        let voi: Option<f64> = sqlx::query_scalar(
            "SELECT (properties->>'voi_score')::float8 FROM claims WHERE content = $1",
        )
        .bind(statement)
        .fetch_one(&pool)
        .await
        .expect("read the cached score");
        assert!(voi.is_some(), "the VOI score is cached on the claim");
    }

    /// No `hypothesis_assessment` frame: create fails after the claim INSERT,
    /// and that INSERT must not survive it.
    #[sqlx::test(migrations = "../../migrations")]
    async fn a_create_that_fails_after_the_claim_insert_leaves_no_claim(pool: PgPool) {
        let agent = author(&pool).await;
        let statement = "2e64b8a2 hypothesis with no frame";
        let err = run_create(&pool, agent, statement)
            .await
            .expect_err("no hypothesis_assessment frame");
        assert!(err.contains("hypothesis_assessment"), "{err}");
        assert_eq!(
            written(&pool, statement).await,
            (0, 0, 0),
            "a failed create writes nothing"
        );
    }

    /// The VOI cache write is refused (a trigger stands in for any refusal,
    /// e.g. row security): create reports the failure and writes nothing,
    /// instead of answering success with no score stored.
    #[sqlx::test(migrations = "../../migrations")]
    async fn a_refused_voi_cache_write_fails_the_create_and_writes_nothing(pool: PgPool) {
        let agent = author(&pool).await;
        hypothesis_frame(&pool).await;
        sqlx::query(
            "CREATE FUNCTION zz_refuse_voi() RETURNS trigger LANGUAGE plpgsql AS $$ \
             BEGIN \
               IF NEW.properties ? 'voi_score' THEN RAISE EXCEPTION 'voi cache refused'; END IF; \
               RETURN NEW; \
             END $$",
        )
        .execute(&pool)
        .await
        .expect("create the refusing function");
        sqlx::query(
            "CREATE TRIGGER zz_refuse_voi BEFORE UPDATE ON claims \
             FOR EACH ROW EXECUTE FUNCTION zz_refuse_voi()",
        )
        .execute(&pool)
        .await
        .expect("create the refusing trigger");
        let statement = "2e64b8a2 hypothesis whose score is refused";
        let err = run_create(&pool, agent, statement)
            .await
            .expect_err("the VOI cache write is refused");
        assert!(err.contains("voi cache refused"), "{err}");
        assert_eq!(
            written(&pool, statement).await,
            (0, 0, 0),
            "a failed create writes nothing"
        );
    }

    /// A grounded neighbour (public `asserts` edge from a paper) carrying
    /// `statement`'s own vector, with the interval `[belief, plausibility]`,
    /// so it adds `plausibility - belief` to the mean. The edge is public so
    /// that only the claim's own scope can keep it out.
    async fn seed_neighbour(
        pool: &PgPool,
        statement: &str,
        agent: Uuid,
        group: Option<Uuid>,
        (belief, plausibility): (f64, f64),
    ) {
        let content = format!("{statement} neighbour {}", Uuid::new_v4());
        let claim = match group {
            Some(g) => viewer_fixture::seed_group_claim(pool, agent, g, &content).await,
            None => viewer_fixture::seed_public_claim(pool, agent, &content).await,
        };
        let vector = embedder().generate(statement).await.expect("embed");
        viewer_fixture::set_claim_embedding(pool, claim, &epigraph_db::pgvector_literal(&vector))
            .await;
        sqlx::query("UPDATE claims SET belief = $2, plausibility = $3 WHERE id = $1")
            .bind(claim)
            .bind(belief)
            .bind(plausibility)
            .execute(pool)
            .await
            .expect("set the neighbour's interval");
        let edge: Uuid = sqlx::query_scalar(
            "WITH p AS (INSERT INTO papers (id, doi, title) \
                        VALUES (gen_random_uuid(), '10.voi/' || gen_random_uuid()::text, 'voi') \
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

    async fn cached_voi(pool: &PgPool, statement: &str) -> f64 {
        sqlx::query_scalar(
            "SELECT (properties->>'voi_score')::float8 FROM claims WHERE content = $1",
        )
        .bind(statement)
        .fetch_one(pool)
        .await
        .expect("read the cached score")
    }

    /// The cached score is read by everyone who reads the hypothesis, so it is
    /// computed from neighbours they may all read (backlog 2e64b8a2): a public
    /// hypothesis counts public neighbours only, a `--group` one also its own
    /// group's, and never another group's. Each neighbour adds a different gap,
    /// so the mean says which were counted.
    ///
    /// Verified to fail: with the unscoped inline read, or with `audience`
    /// dropped from `grounded_neighborhood`, both scores are the mean of all
    /// three gaps.
    #[sqlx::test(migrations = "../../migrations")]
    async fn the_cached_voi_counts_only_neighbours_the_hypothesis_readers_may_read(pool: PgPool) {
        let (agent, own) = viewer_fixture::seed_agent_with_group(&pool, "voi-own").await;
        let (other_agent, other) = viewer_fixture::seed_agent_with_group(&pool, "voi-other").await;
        hypothesis_frame(&pool).await;

        for (statement, tenancy, expected) in [
            (
                "2e64b8a2 public hypothesis",
                TenancyChoice::Public,
                0.2, // the public neighbour alone
            ),
            (
                "2e64b8a2 group hypothesis",
                TenancyChoice::Group(own),
                0.3, // mean of the public (0.2) and its own group's (0.4)
            ),
        ] {
            seed_neighbour(&pool, statement, agent, None, (0.5, 0.7)).await;
            seed_neighbour(&pool, statement, agent, Some(own), (0.5, 0.9)).await;
            seed_neighbour(&pool, statement, other_agent, Some(other), (0.0, 1.0)).await;
            // A radius only this statement's own neighbours are inside.
            run_create_within(&pool, agent, statement, tenancy, 0.99)
                .await
                .expect("create succeeds");
            let score = cached_voi(&pool, statement).await;
            assert!(
                (score - expected).abs() < 1e-6,
                "{statement}: cached VOI {score}, expected {expected}"
            );
        }
    }
}
