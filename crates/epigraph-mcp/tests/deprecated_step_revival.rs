//! A step a hierarchical workflow's deprecation retired is REVIVED when a later
//! generation or `add_step` reuses its exact text (backlog 1767f2ae).
//!
//! A step claim's id is `compound_claim_id(hash(text), canonical_name)`, with
//! no generation in the seed. `deprecate_workflow` retires the level 0-2
//! claims no live workflow still executes (`is_current = false`, truth 0.05,
//! both vectors nulled). The executor's dedup-by-id then skipped the existing
//! row and `add_step` inserted with `ON CONFLICT (id) DO NOTHING`, so a new
//! live generation executed a claim that was not current and had no vector:
//! invisible to semantic workflow search, and read as retired.
//!
//! The deprecation now marks what it retires, and the executor and `add_step`
//! revive a marked claim they reuse: current again, its truth value back, and
//! embedded by the caller. An `evolve_step` supersede (also `is_current =
//! false`, on purpose) carries no marker and has a successor, and stays
//! retired.
//!
//! Every assertion reads PERSISTED state. The embedder is a deterministic
//! generator (`McpEmbedder::with_generator`) behind the production store path
//! (`with_scoped_pool`), so "embedded" means a vector was stored on the row.

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;

use common::{first_text, seed_caller};
use epigraph_core::ClaimId;
use epigraph_crypto::AgentSigner;
use epigraph_db::{ClaimRepository, DbError};
use epigraph_ingest::common::schema::ThesisDerivation;
use epigraph_ingest::workflow::schema::{Phase, Step, WorkflowSource};
use epigraph_ingest::workflow::WorkflowExtraction;
use epigraph_mcp::embed::McpEmbedder;
use epigraph_mcp::tools;
use epigraph_mcp::tools::evolve_step::EvolveStepParams;
use epigraph_mcp::tools::step_ops::AddStepParams;
use epigraph_mcp::types::{
    DeprecateWorkflowParams, ImproveWorkflowHierarchyParams, IngestWorkflowParams,
};
use epigraph_mcp::EpiGraphMcpFull;
use sqlx::PgPool;
use uuid::Uuid;

const KEEP: &str = "revival: gather the inputs";
const DROP: &str = "revival: publish the report";

async fn server(pool: &PgPool) -> EpiGraphMcpFull {
    let scoped = fixture::scoped_pool(pool).await;
    let embedder = McpEmbedder::new(pool.clone(), None)
        .with_scoped_pool(scoped.clone())
        .with_generator(std::sync::Arc::new(|text: &str| {
            let mut v = vec![0.0_f32; 1536];
            v[text.len() % 1536] = 1.0;
            Ok(v)
        }));
    EpiGraphMcpFull::new(
        pool.clone(),
        AgentSigner::from_bytes(&[0x3Du8; 32]).expect("signer"),
        embedder,
        false,
    )
    .with_scoped_pool(scoped)
}

fn extraction(canonical: &str, steps: &[&str]) -> WorkflowExtraction {
    WorkflowExtraction {
        source: WorkflowSource {
            canonical_name: canonical.to_string(),
            goal: format!("revival workflow {canonical}"),
            generation: 0,
            parent_canonical_name: None,
            authors: vec![],
            expected_outcome: None,
            tags: vec![],
            metadata: serde_json::json!({}),
        },
        thesis: None,
        thesis_derivation: ThesisDerivation::TopDown,
        phases: vec![Phase {
            title: "Body".to_string(),
            summary: format!("revival phase for {canonical}"),
            steps: steps
                .iter()
                .map(|s| Step {
                    compound: (*s).to_string(),
                    rationale: "because".to_string(),
                    operations: vec![],
                    generality: vec![1],
                    confidence: 0.7,
                    evidence_type: None,
                })
                .collect(),
        }],
        relationships: vec![],
    }
}

struct World {
    pool: PgPool,
    server: EpiGraphMcpFull,
    token: epigraph_auth::AuthContext,
    viewer: epigraph_db::visibility::Viewer,
    canonical: String,
}

impl World {
    async fn new(pool: PgPool, label: &str) -> Self {
        let server = server(&pool).await;
        let (_agent, token, viewer) = seed_caller(&pool, &["claims:write"]).await;
        Self {
            pool,
            server,
            token,
            viewer,
            canonical: format!("{label}-{}", Uuid::new_v4()),
        }
    }

    async fn ingest(&self, steps: &[&str]) -> Uuid {
        tools::workflow_ingest::ingest_workflow(
            &self.server,
            &self.viewer,
            IngestWorkflowParams {
                extraction: extraction(&self.canonical, steps),
                tenancy: Some(common::public_tenancy_for(&self.viewer)),
                embed: None,
                force_new: None,
            },
            Some(&self.token),
        )
        .await
        .expect("ingest");
        self.row(0).await
    }

    async fn improve(&self, steps: &[&str], generation: i32) -> Uuid {
        let mut refined = extraction(&self.canonical, steps);
        refined.phases[0].summary = format!("revival phase {generation}");
        tools::workflow_ingest::improve_workflow_hierarchy(
            &self.server,
            &self.viewer,
            ImproveWorkflowHierarchyParams {
                parent_canonical_name: self.canonical.clone(),
                extraction: refined,
            },
            Some(&self.token),
        )
        .await
        .expect("improve");
        self.row(generation).await
    }

    async fn deprecate(&self, wf: Uuid) -> serde_json::Value {
        first_text(
            &tools::workflows::deprecate_workflow(
                &self.server,
                &self.viewer,
                DeprecateWorkflowParams {
                    workflow_id: wf.to_string(),
                    reason: "obsolete".into(),
                    cascade: Some(false),
                },
                Some(&self.token),
            )
            .await
            .expect("deprecate"),
        )
    }

    async fn row(&self, generation: i32) -> Uuid {
        sqlx::query_scalar("SELECT id FROM workflows WHERE canonical_name = $1 AND generation = $2")
            .bind(&self.canonical)
            .bind(generation)
            .fetch_one(&self.pool)
            .await
            .expect("workflows row")
    }

    /// The claim `wf` executes whose content is `text`.
    async fn step(&self, wf: Uuid, text: &str) -> Uuid {
        sqlx::query_scalar(
            "SELECT c.id FROM edges e JOIN claims c ON c.id = e.target_id \
             WHERE e.source_id = $1 AND e.relationship = 'executes' AND c.content = $2",
        )
        .bind(wf)
        .bind(text)
        .fetch_one(&self.pool)
        .await
        .unwrap_or_else(|e| panic!("step {text:?} of {wf}: {e}"))
    }

    /// Deprecate generation 0 while generation 1 (which no longer runs DROP)
    /// stays live: DROP is retired and marked, generation 1 is the head
    /// `add_step` writes into. Returns `(gen1, DROP's claim id)`.
    async fn retire_drop_under_a_live_head(&self) -> (Uuid, Uuid) {
        let gen0 = self.ingest(&[KEEP, DROP]).await;
        let dropped = self.step(gen0, DROP).await;
        let gen1 = self.improve(&[KEEP], 1).await;
        self.deprecate(gen0).await;
        assert_eq!(
            self.state(dropped).await,
            (false, 0.05, false, true),
            "PRECONDITION: retired, unembedded and marked"
        );
        (gen1, dropped)
    }

    /// `add_step` of `text` onto the live head; its JSON answer.
    async fn add_step(&self, text: &str) -> serde_json::Value {
        first_text(
            &tools::step_ops::add_step(
                &self.server,
                &self.viewer,
                AddStepParams {
                    canonical_name: self.canonical.clone(),
                    step_text: text.to_string(),
                    position: None,
                },
                Some(&self.token),
            )
            .await
            .expect("add_step"),
        )
    }

    /// A current public claim outside every workflow, by its own agent.
    async fn unrelated_current_claim(&self) -> Uuid {
        let agent: Uuid = sqlx::query_scalar(
            "INSERT INTO agents (public_key, display_name, agent_type, labels) \
             VALUES (sha256(gen_random_uuid()::text::bytea), 'revival-canonical', 'system', \
                     ARRAY['test']) RETURNING id",
        )
        .fetch_one(&self.pool)
        .await
        .expect("agent");
        sqlx::query_scalar(
            "INSERT INTO claims (content, content_hash, truth_value, agent_id) \
             VALUES ($1, sha256($1::bytea), 0.6, $2) RETURNING id",
        )
        .bind(format!("revival canonical {}", Uuid::new_v4()))
        .bind(agent)
        .fetch_one(&self.pool)
        .await
        .expect("canonical claim")
    }

    async fn supersedes_of(&self, claim: Uuid) -> Option<Uuid> {
        sqlx::query_scalar("SELECT supersedes FROM claims WHERE id = $1")
            .bind(claim)
            .fetch_one(&self.pool)
            .await
            .expect("supersedes")
    }

    /// Forgets the embedding jobs the setup queued.
    async fn clear_jobs(&self) {
        sqlx::query("DELETE FROM jobs")
            .execute(&self.pool)
            .await
            .expect("clear jobs");
    }

    async fn embedding_jobs(&self, claim: Uuid) -> i64 {
        sqlx::query_scalar(
            "SELECT count(*) FROM jobs WHERE state = 'pending' \
                AND payload #>> '{EmbeddingGeneration,claim_id}' = $1::text",
        )
        .bind(claim)
        .fetch_one(&self.pool)
        .await
        .expect("count embedding jobs")
    }

    /// `(is_current, truth_value, embedding IS NOT NULL, marked)`.
    async fn state(&self, claim: Uuid) -> (bool, f64, bool, bool) {
        sqlx::query_as(
            "SELECT is_current, truth_value, embedding IS NOT NULL, \
                    COALESCE(properties ? 'workflow_deprecation_retired', false) \
             FROM claims WHERE id = $1",
        )
        .bind(claim)
        .fetch_one(&self.pool)
        .await
        .expect("claim state")
    }
}

/// `improve_workflow_hierarchy` after a deprecation: the new generation reuses
/// the retired step rows and revives them.
#[sqlx::test(migrations = "../../migrations")]
async fn a_new_generation_revives_the_steps_a_deprecation_retired(pool: PgPool) {
    let w = World::new(pool, "revive-generation").await;
    let gen0 = w.ingest(&[KEEP, DROP]).await;
    let keep = w.step(gen0, KEEP).await;
    let before = w.state(keep).await;
    assert!(
        before.0 && before.2,
        "PRECONDITION: the ingested step is current and embedded: {before:?}"
    );

    let out = w.deprecate(gen0).await;
    assert!(
        out["retired_claim_ids"]
            .as_array()
            .expect("retired ids")
            .iter()
            .any(|id| id.as_str() == Some(&keep.to_string())),
        "PRECONDITION: the deprecation retired the step: {out}"
    );
    assert_eq!(
        w.state(keep).await,
        (false, 0.05, false, true),
        "PRECONDITION: retired, unembedded and marked"
    );

    w.clear_jobs().await;
    let gen1 = w.improve(&[KEEP, DROP], 1).await;
    assert_eq!(
        w.step(gen1, KEEP).await,
        keep,
        "PRECONDITION: the new generation reuses the retired row"
    );
    assert_eq!(
        w.state(keep).await,
        (true, before.1, true, false),
        "the reused step is current, has its truth value back, is embedded and unmarked"
    );
    // Queued by the revival's own transaction, before the inline embed.
    assert_eq!(w.embedding_jobs(keep).await, 1);
}

/// `add_step` of a retired step's text onto the live head revives it.
#[sqlx::test(migrations = "../../migrations")]
async fn add_step_revives_a_step_a_deprecation_retired(pool: PgPool) {
    let w = World::new(pool, "revive-add-step").await;
    let gen0 = w.ingest(&[KEEP, DROP]).await;
    let dropped = w.step(gen0, DROP).await;
    let before = w.state(dropped).await;
    let gen1 = w.improve(&[KEEP], 1).await;

    // Generation 1 does not execute DROP, so deprecating generation 0 retires
    // it (and keeps KEEP, which generation 1 still runs).
    w.deprecate(gen0).await;
    assert_eq!(
        w.state(dropped).await,
        (false, 0.05, false, true),
        "PRECONDITION: retired, unembedded and marked"
    );

    w.clear_jobs().await;
    let added = first_text(
        &tools::step_ops::add_step(
            &w.server,
            &w.viewer,
            AddStepParams {
                canonical_name: w.canonical.clone(),
                step_text: DROP.to_string(),
                position: None,
            },
            Some(&w.token),
        )
        .await
        .expect("add_step"),
    );
    assert_eq!(added["workflow_id"], serde_json::json!(gen1), "{added}");
    assert_eq!(
        added["step_claim_id"],
        serde_json::json!(dropped),
        "PRECONDITION: add_step reuses the retired row"
    );
    let lineage: Option<Uuid> =
        sqlx::query_scalar("SELECT step_lineage_id FROM claims WHERE id = $1")
            .bind(dropped)
            .fetch_one(&w.pool)
            .await
            .expect("lineage");
    assert_eq!(
        added["step_lineage_id"],
        serde_json::json!(lineage.expect("a step has a lineage")),
        "add_step reports the reused step's own lineage, not a fresh one"
    );
    assert_eq!(
        w.state(dropped).await,
        (true, before.1, true, false),
        "the reused step is current, has its truth value back, is embedded and unmarked"
    );
    // Queued by the revival's own transaction, before the inline embed.
    assert_eq!(w.embedding_jobs(dropped).await, 1);
}

/// An `evolve_step` supersede is not a deprecation's retirement: a new
/// generation that goes back to the superseded text reuses that row and must
/// leave it retired (its lineage head is the successor).
#[sqlx::test(migrations = "../../migrations")]
async fn a_superseded_step_is_not_revived(pool: PgPool) {
    let w = World::new(pool, "no-revive-supersede").await;
    let gen0 = w.ingest(&[KEEP, DROP]).await;
    let keep = w.step(gen0, KEEP).await;
    tools::evolve_step::evolve_step(
        &w.server,
        &w.viewer,
        EvolveStepParams {
            parent_id: keep.to_string(),
            canonical_name: None,
            step_index: None,
            step_lineage_id: String::new(),
            content: "revival: gather the inputs, deduplicated".to_string(),
            edge_type: "supersedes".to_string(),
            rationale: Some("refined".to_string()),
            level: Some(2),
        },
        Some(&w.token),
    )
    .await
    .expect("evolve_step");
    let superseded = w.state(keep).await;
    assert!(
        !superseded.0 && !superseded.3,
        "PRECONDITION: superseded, not current and unmarked: {superseded:?}"
    );

    let gen1 = w.improve(&[KEEP, DROP], 1).await;
    assert_eq!(
        w.step(gen1, KEEP).await,
        keep,
        "PRECONDITION: the new generation reuses the superseded row"
    );
    assert_eq!(
        w.state(keep).await,
        superseded,
        "a superseded step stays exactly as the supersede left it"
    );
}

/// A marked step that a later `mark_duplicate` folded into another claim is
/// not revived. The dedup act now refuses a step a deprecation already retired
/// (backlog 5f0c974a), but it used to accept one, write the canonical into the
/// RETIRED row's own `supersedes` and leave the marker in place, so stored rows
/// can hold that state. It is planted directly; reviving it would put a
/// deduplicated claim back into search with `supersedes` still naming its
/// canonical.
#[sqlx::test(migrations = "../../migrations")]
async fn a_marked_step_folded_into_a_duplicate_is_not_revived(pool: PgPool) {
    let w = World::new(pool, "no-revive-dedup").await;
    let (_gen1, dropped) = w.retire_drop_under_a_live_head().await;
    let canonical = w.unrelated_current_claim().await;
    let refused = ClaimRepository::mark_duplicate(
        &w.pool,
        ClaimId::from_uuid(dropped),
        ClaimId::from_uuid(canonical),
    )
    .await
    .expect_err("a retired step is no longer marked");
    assert!(
        refused.to_string().contains("already retired"),
        "{refused:?}"
    );
    sqlx::query("UPDATE claims SET supersedes = $2 WHERE id = $1")
        .bind(dropped)
        .bind(canonical)
        .execute(&w.pool)
        .await
        .expect("plant the folded row an earlier act left");
    assert_eq!(
        (w.state(dropped).await, w.supersedes_of(dropped).await),
        ((false, 0.05, false, true), Some(canonical)),
        "PRECONDITION: still marked, and folded into the canonical"
    );

    let added = w.add_step(DROP).await;
    assert_eq!(
        added["step_claim_id"],
        serde_json::json!(dropped),
        "PRECONDITION: add_step reuses the folded row: {added}"
    );
    assert_eq!(
        (w.state(dropped).await, w.supersedes_of(dropped).await),
        ((false, 0.05, false, true), Some(canonical)),
        "a step folded into a duplicate stays retired, unembedded and folded"
    );
}

/// A marked step that another claim supersedes is not revived: its lineage
/// head is the successor. No path writes this state today (a supersede
/// requires a current predecessor, and a deprecation marks only a current
/// claim), so the successor is planted directly; the test pins the guard so a
/// later path that can reach the state does not revive past it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_marked_step_with_a_successor_is_not_revived(pool: PgPool) {
    let w = World::new(pool, "no-revive-successor").await;
    let (_gen1, dropped) = w.retire_drop_under_a_live_head().await;
    let agent: Uuid = sqlx::query_scalar("SELECT agent_id FROM claims WHERE id = $1")
        .bind(dropped)
        .fetch_one(&w.pool)
        .await
        .expect("agent");
    sqlx::query(
        "INSERT INTO claims (content, content_hash, truth_value, agent_id, supersedes) \
         VALUES ($1, sha256($1::bytea), 0.6, $2, $3)",
    )
    .bind(format!("revival successor {}", Uuid::new_v4()))
    .bind(agent)
    .bind(dropped)
    .execute(&w.pool)
    .await
    .expect("planted successor");

    let added = w.add_step(DROP).await;
    assert_eq!(
        added["step_claim_id"],
        serde_json::json!(dropped),
        "PRECONDITION: add_step reuses the superseded row: {added}"
    );
    assert_eq!(
        w.state(dropped).await,
        (false, 0.05, false, true),
        "a marked step with a successor stays retired, unembedded and marked"
    );
}

/// The revival runs in a SAVEPOINT on the caller's transaction. On a session
/// whose row security refuses the UPDATE (a public claim of a group the session
/// does not write: `claims_tenancy`'s USING admits it, its WITH CHECK refuses
/// it, 42501), the refusal must roll back only the revival: the caller's
/// transaction stays usable and commits, and the claim is left as it was.
///
/// Run on the non-bypassing `epigraph_app` role, UNSTAMPED (no writable
/// group), so the policies actually apply; `#[sqlx::test]`'s own pool is a
/// superuser and bypasses them.
#[sqlx::test(migrations = "../../migrations")]
async fn a_revival_row_security_refuses_leaves_the_callers_transaction_usable(pool: PgPool) {
    let w = World::new(pool, "revive-refused").await;
    let gen0 = w.ingest(&[KEEP, DROP]).await;
    let keep = w.step(gen0, KEEP).await;
    w.deprecate(gen0).await;
    let retired = w.state(keep).await;
    assert_eq!(
        retired,
        (false, 0.05, false, true),
        "PRECONDITION: retired, unembedded and marked"
    );
    let visibility: String = sqlx::query_scalar("SELECT visibility FROM claims WHERE id = $1")
        .bind(keep)
        .fetch_one(&w.pool)
        .await
        .expect("visibility");
    assert_eq!(visibility, "public", "PRECONDITION: USING admits the row");

    let app = fixture::downgraded_pool(&w.pool, "epigraph_app").await;

    // PRECONDITION: on this session the bare UPDATE is REFUSED (an error), not
    // silently filtered to zero rows; otherwise the savepoint is never used.
    let mut probe = app.begin().await.expect("probe tx");
    match ClaimRepository::revive_workflow_deprecation_retired(&mut *probe, keep).await {
        Err(DbError::QueryFailed {
            source: sqlx::Error::Database(db),
        }) => assert_eq!(
            db.code().as_deref(),
            Some("42501"),
            "PRECONDITION: a row-security refusal, got {db:?}"
        ),
        other => panic!("PRECONDITION: the bare revival must be refused here, got {other:?}"),
    }
    probe.rollback().await.expect("probe rollback");

    let mut tx = app.begin().await.expect("caller tx");
    let revived = epigraph_ingest_executor::workflow::revive_deprecation_retired(&mut tx, keep)
        .await
        .expect("a refused revival is not an error to the caller");
    assert!(!revived, "nothing was revived");
    let after: i32 = sqlx::query_scalar("SELECT 1")
        .fetch_one(&mut *tx)
        .await
        .expect("the caller's transaction is still usable after the refused revival");
    assert_eq!(after, 1);
    tx.commit().await.expect("the caller's transaction commits");

    assert_eq!(
        w.state(keep).await,
        retired,
        "the refused revival changed nothing"
    );
}
