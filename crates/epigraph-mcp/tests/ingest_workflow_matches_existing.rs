//! MCP `ingest_workflow` matches a reworded goal to the existing hierarchical
//! workflow instead of minting a new lineage (backlog 1e56802f), as
//! `store_workflow` does since backlog 5e54282f
//! (`store_workflow_matches_existing.rs`). Both ask
//! `epigraph_ingest_executor::matching_workflow_conn`.
//!
//! A recurring job that ingests its plan under a slightly reworded
//! canonical_name and goal used to fork a fresh generation-0 lineage on every
//! rewording, because only the store path matched.
//!
//! # How the paraphrase is made similar in a test process
//!
//! `McpEmbedder::with_generator` replaces the provider. The generator here
//! ([`goal_vector`]) derives the vector from the goal's lower-cased words with
//! a few stop words removed and the rest sorted, so two wordings of one goal
//! embed to the SAME vector (cosine 1.0, the geometry a real embedder gives a
//! close paraphrase), and an unrelated goal to a pseudo-random one (cosine
//! near 0). The similarity itself is computed by pgvector over the stored
//! `workflows.goal_embedding`, through the real `ingest_workflow`. The
//! generator counts its calls, so the tests can assert when NO goal text was
//! sent to the embedder.
//!
//! # Verified to fail
//!
//! On the code before this change the reworded ingest minted a second
//! lineage (two rows, `matched_existing` absent from the response).

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;
use common::*;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use epigraph_crypto::AgentSigner;
use epigraph_ingest::common::schema::ThesisDerivation;
use epigraph_ingest::workflow::schema::{Phase, Step, WorkflowSource};
use epigraph_ingest::workflow::WorkflowExtraction;
use epigraph_mcp::embed::McpEmbedder;
use epigraph_mcp::types::IngestWorkflowParams;
use epigraph_mcp::EpiGraphMcpFull;
use sqlx::PgPool;
use uuid::Uuid;

const DIM: usize = 1536;
const STOP_WORDS: [&str; 6] = ["the", "a", "an", "to", "on", "of"];

/// A deterministic vector for `text` that depends only on its set of
/// non-stop words (see the module docs). FNV-1a over the sorted words seeds an
/// xorshift64 stream; each component is the stream's top 16 bits, centred.
fn goal_vector(text: &str) -> Vec<f32> {
    let lower = text.to_lowercase();
    let mut words: Vec<&str> = lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty() && !STOP_WORDS.contains(w))
        // A real embedding hardly moves with a number, so none is counted.
        .filter(|w| !w.bytes().all(|b| b.is_ascii_digit()))
        .collect();
    words.sort_unstable();
    words.dedup();
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in words.join(" ").bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    let mut out = Vec::with_capacity(DIM);
    for _ in 0..DIM {
        h ^= h << 13;
        h ^= h >> 7;
        h ^= h << 17;
        let top = u16::try_from(h >> 48).expect("the top 16 bits fit a u16");
        out.push(f32::from(top) - 32_768.0);
    }
    out
}

/// Every goal text the generator was asked to embed.
#[derive(Clone, Default)]
struct GoalCalls {
    goals: Arc<std::sync::Mutex<Vec<String>>>,
    all: Arc<AtomicUsize>,
}

impl GoalCalls {
    /// How many times `goal` was sent to the embedder.
    fn of(&self, goal: &str) -> usize {
        self.goals
            .lock()
            .expect("goal calls")
            .iter()
            .filter(|g| g.as_str() == goal)
            .count()
    }
}

async fn server_with_goal_embedder(
    pool: &PgPool,
) -> (EpiGraphMcpFull, epigraph_db::visibility::Viewer, GoalCalls) {
    let calls = GoalCalls::default();
    let seen = calls.clone();
    let scoped = fixture::scoped_pool(pool).await;
    let embedder = McpEmbedder::new(pool.clone(), None)
        .with_scoped_pool(scoped.clone())
        .with_generator(Arc::new(move |text: &str| {
            seen.all.fetch_add(1, Ordering::SeqCst);
            seen.goals
                .lock()
                .expect("goal calls")
                .push(text.to_string());
            Ok(goal_vector(text))
        }));
    let server = EpiGraphMcpFull::new(
        pool.clone(),
        AgentSigner::from_bytes(&[0x1Eu8; 32]).expect("signer"),
        embedder,
        false,
    )
    .with_scoped_pool(scoped);
    let agent = server.server_agent_id().await.expect("server agent");
    let viewer = epigraph_db::visibility::Viewer::resolve(pool, agent)
        .await
        .expect("viewer");
    (server, viewer, calls)
}

fn extraction(canonical: &str, goal: &str) -> WorkflowExtraction {
    WorkflowExtraction {
        source: WorkflowSource {
            canonical_name: canonical.to_string(),
            goal: goal.to_string(),
            generation: 0,
            parent_canonical_name: None,
            authors: vec![],
            expected_outcome: None,
            tags: vec![],
            metadata: serde_json::json!({}),
        },
        // Not the goal's text, so the goal's embedder calls are countable
        // apart from the thesis claim's.
        thesis: Some(format!("The plan: {goal}")),
        thesis_derivation: ThesisDerivation::TopDown,
        phases: vec![Phase {
            title: "Body".to_string(),
            summary: format!("body of {canonical}"),
            steps: vec![Step {
                compound: format!("check the queue depth for {canonical}"),
                rationale: "the job reports it".to_string(),
                operations: vec![],
                generality: vec![1],
                confidence: 0.8,
                evidence_type: None,
            }],
        }],
        relationships: vec![],
    }
}

async fn ingest_raw(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    extraction: WorkflowExtraction,
    embed: Option<bool>,
    force_new: Option<bool>,
) -> Result<rmcp::model::CallToolResult, epigraph_mcp::errors::McpError> {
    ingest_in(server, viewer, extraction, None, embed, force_new).await
}

/// `ingest_workflow` declaring `group` (private to it) when given.
async fn ingest_in(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    extraction: WorkflowExtraction,
    group: Option<Uuid>,
    embed: Option<bool>,
    force_new: Option<bool>,
) -> Result<rmcp::model::CallToolResult, epigraph_mcp::errors::McpError> {
    let tenancy = group.map(|g| {
        serde_json::from_value(serde_json::json!({
            "visibility": "group",
            "owner_group_id": g,
        }))
        .expect("tenancy")
    });
    epigraph_mcp::tools::workflow_ingest::ingest_workflow(
        server,
        viewer,
        IngestWorkflowParams {
            extraction,
            tenancy,
            embed,
            force_new,
        },
        None,
    )
    .await
}

async fn ingest(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    extraction: WorkflowExtraction,
    embed: Option<bool>,
    force_new: Option<bool>,
) -> serde_json::Value {
    let r = ingest_raw(server, viewer, extraction, embed, force_new)
        .await
        .expect("ingest_workflow");
    assert_ne!(r.is_error, Some(true), "{r:?}");
    first_text(&r)
}

async fn row_count(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM workflows")
        .fetch_one(pool)
        .await
        .expect("count workflows")
}

async fn rows_named(pool: &PgPool, canonical: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM workflows WHERE canonical_name = $1")
        .bind(canonical)
        .fetch_one(pool)
        .await
        .expect("count rows")
}

/// A reworded goal under a new canonical_name lands on the existing lineage
/// and stores nothing; `force_new` mints anyway; an unrelated goal mints; the
/// identical ingest stays the ingest's own idempotent no-op.
#[sqlx::test(migrations = "../../migrations")]
async fn a_reworded_ingest_matches_the_existing_lineage_unless_forced(pool: PgPool) {
    let (server, viewer, _calls) = server_with_goal_embedder(&pool).await;
    let tag = Uuid::new_v4().simple().to_string();
    let name = format!("sync-health-{tag}");
    let goal = format!("Check the health of the inbox sync {tag}");
    let reworded_name = format!("inbox-sync-health-check-{tag}");
    let reworded_goal = format!("Check inbox sync health {tag}");
    let base = row_count(&pool).await;

    let original = ingest(&server, &viewer, extraction(&name, &goal), None, None).await;
    assert_eq!(original["matched_existing"], false, "{original}");
    assert!(original["step_claim_ids"].is_array(), "{original}");
    assert_eq!(row_count(&pool).await, base + 1);
    let claims_before: i64 = sqlx::query_scalar("SELECT count(*) FROM claims")
        .fetch_one(&pool)
        .await
        .expect("count claims");

    // The rewording stores nothing and names the existing lineage's head.
    let reworded = ingest(
        &server,
        &viewer,
        extraction(&reworded_name, &reworded_goal),
        None,
        None,
    )
    .await;
    assert_eq!(reworded["matched_existing"], true, "{reworded}");
    assert_eq!(
        reworded["workflow_id"], original["workflow_id"],
        "{reworded}"
    );
    assert_eq!(reworded["canonical_name"], name.as_str(), "{reworded}");
    assert_eq!(reworded["goal"], goal.as_str(), "{reworded}");
    assert_eq!(reworded["claims_ingested"], 0, "{reworded}");
    assert!(
        reworded.get("step_claim_ids").is_none(),
        "nothing was stored, so there is no plan to list: {reworded}"
    );
    assert_eq!(reworded["already_ingested"], false, "{reworded}");
    assert!(
        reworded["similarity"].as_f64().unwrap_or(0.0) >= 0.9,
        "{reworded}"
    );
    let hint = reworded["hint"].as_str().unwrap_or_default();
    assert!(
        hint.contains("improve_workflow_hierarchy")
            && hint.contains(&name)
            && hint.contains("ingest_workflow"),
        "{hint}"
    );
    assert_eq!(row_count(&pool).await, base + 1, "no lineage was minted");
    assert_eq!(rows_named(&pool, &reworded_name).await, 0);
    let claims_after: i64 = sqlx::query_scalar("SELECT count(*) FROM claims")
        .fetch_one(&pool)
        .await
        .expect("count claims");
    assert_eq!(claims_after, claims_before, "no claim was written");

    // The identical ingest is the ingest's own no-op, not a match.
    let again = ingest(&server, &viewer, extraction(&name, &goal), None, None).await;
    assert_eq!(again["matched_existing"], false, "{again}");
    assert_eq!(again["already_ingested"], true, "{again}");
    assert_eq!(again["workflow_id"], original["workflow_id"], "{again}");
    assert_eq!(row_count(&pool).await, base + 1);

    // force_new mints the rewording as its own lineage.
    let forced = ingest(
        &server,
        &viewer,
        extraction(&reworded_name, &reworded_goal),
        None,
        Some(true),
    )
    .await;
    assert_eq!(forced["matched_existing"], false, "{forced}");
    assert_ne!(forced["workflow_id"], original["workflow_id"], "{forced}");
    assert_eq!(rows_named(&pool, &reworded_name).await, 1);
    assert_eq!(row_count(&pool).await, base + 2);

    // An unrelated goal is a new lineage without force_new.
    let unrelated = ingest(
        &server,
        &viewer,
        extraction(
            &format!("cert-rotation-{tag}"),
            &format!("Rotate the TLS certificates on the proxy {tag}"),
        ),
        None,
        None,
    )
    .await;
    assert_eq!(unrelated["matched_existing"], false, "{unrelated}");
    assert_eq!(row_count(&pool).await, base + 3);
}

/// No goal text reaches the embedder for an ingest that cannot match: one of
/// an existing canonical_name (a re-ingest), or one with `embed: false`.
/// `embed: false` therefore also mints, never matches. An explicit
/// `parent_canonical_name` names its lineage and is never redirected.
#[sqlx::test(migrations = "../../migrations")]
async fn an_ingest_that_cannot_match_sends_no_goal_to_the_embedder(pool: PgPool) {
    let (server, viewer, calls) = server_with_goal_embedder(&pool).await;
    let tag = Uuid::new_v4().simple().to_string();
    let name = format!("nightly-digest-{tag}");
    let goal = format!("Summarize the nightly digest of open items {tag}");
    let original = ingest(&server, &viewer, extraction(&name, &goal), None, None).await;
    assert_eq!(original["matched_existing"], false, "{original}");
    // Exactly once: the vector the match computed is the one stored as the
    // new row's goal embedding, not a second embedding of the same goal.
    let after_first = calls.of(&goal);
    assert_eq!(
        after_first, 1,
        "a minting ingest embeds its goal exactly once (match and store share it)"
    );

    // A re-ingest of the existing name: no goal embedding for a match.
    let again = ingest(&server, &viewer, extraction(&name, &goal), None, None).await;
    assert_eq!(again["already_ingested"], true, "{again}");
    assert_eq!(
        calls.of(&goal),
        after_first,
        "a re-ingest of an existing name sent its goal to the embedder"
    );

    // embed:false under a new name with a reworded goal: no embedder call at
    // all, and so no match; a new lineage.
    let quiet_name = format!("nightly-digest-quiet-{tag}");
    let quiet_goal = format!("Summarize nightly digest of open items {tag}");
    let total_before = calls.all.load(Ordering::SeqCst);
    let quiet = ingest(
        &server,
        &viewer,
        extraction(&quiet_name, &quiet_goal),
        Some(false),
        None,
    )
    .await;
    assert_eq!(quiet["matched_existing"], false, "{quiet}");
    assert_eq!(rows_named(&pool, &quiet_name).await, 1);
    assert_eq!(
        calls.all.load(Ordering::SeqCst),
        total_before,
        "embed:false sent text to the embedder"
    );

    // A fork that names its parent lineage is never redirected.
    let fork_name = format!("nightly-digest-fork-{tag}");
    let mut fork = extraction(
        &fork_name,
        &format!("Summarize the nightly digest of open items {tag}"),
    );
    fork.source.generation = 1;
    fork.source.parent_canonical_name = Some(name.clone());
    let forked = ingest(&server, &viewer, fork, None, None).await;
    assert_eq!(forked["matched_existing"], false, "{forked}");
    assert_eq!(rows_named(&pool, &fork_name).await, 1);
}

/// A request the ingest itself refuses is refused, never answered with a
/// match: an author `agent_id` (workflow authors are name-derived only), blank
/// claim content (`InvalidContent`) and a plan with no claims
/// (`EmptyGeneration`). Each reworded payload is refused with the same error
/// as with `force_new: true`, where the walk itself refuses it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_refused_request_is_not_answered_with_a_match(pool: PgPool) {
    let (server, viewer, _calls) = server_with_goal_embedder(&pool).await;
    let tag = Uuid::new_v4().simple().to_string();
    let name = format!("backup-check-{tag}");
    let goal = format!("Verify the nightly backup restored cleanly {tag}");
    ingest(&server, &viewer, extraction(&name, &goal), None, None).await;

    let mut bad = extraction(
        &format!("backup-check-reworded-{tag}"),
        &format!("Verify nightly backup restored cleanly {tag}"),
    );
    bad.source.authors = serde_json::from_value(serde_json::json!([
        {"name": "A Designer", "agent_id": Uuid::new_v4().to_string()}
    ]))
    .expect("authors");
    let refused = ingest_raw(&server, &viewer, bad, None, None).await;
    assert!(
        refused.is_err(),
        "an agent_id author must be refused, not matched: {refused:?}"
    );

    // Blank step content and an empty plan, each under a new name with a goal
    // reworded from the existing lineage's: refused as the walk refuses them.
    let mut blank = extraction(
        &format!("backup-check-blank-{tag}"),
        &format!("Verify nightly backup restored cleanly {tag}"),
    );
    blank.phases[0].steps[0].compound = "   ".to_string();
    let mut empty = extraction(
        &format!("backup-check-empty-{tag}"),
        &format!("Verify nightly backup restored cleanly {tag}"),
    );
    empty.thesis = None;
    empty.phases = vec![];
    for (what, payload, needle) in [
        ("blank step content", blank, "blank claim content"),
        ("an empty plan", empty, "empty workflow generation"),
    ] {
        let refused = ingest_raw(&server, &viewer, payload.clone(), None, None).await;
        let forced = ingest_raw(&server, &viewer, payload, None, Some(true)).await;
        let (Err(refused), Err(forced)) = (refused, forced) else {
            panic!("{what} must be refused, not matched or ingested");
        };
        assert_eq!(
            refused.message, forced.message,
            "{what}: the match path refuses as the walk does"
        );
        assert!(
            refused.message.contains(needle),
            "{what}: {}",
            refused.message
        );
    }
    assert_eq!(
        rows_named(&pool, &format!("backup-check-blank-{tag}")).await,
        0
    );
    assert_eq!(
        rows_named(&pool, &format!("backup-check-empty-{tag}")).await,
        0
    );
}

/// `payload` with a second step and one relationship of `relationship`, from
/// the second step to the first.
fn with_relationship(mut payload: WorkflowExtraction, relationship: &str) -> WorkflowExtraction {
    let mut second = payload.phases[0].steps[0].clone();
    second.compound = format!("{} again", second.compound);
    payload.phases[0].steps.push(second);
    payload.relationships = serde_json::from_value(serde_json::json!([{
        "source_path": "phases/0/steps/1",
        "target_path": "phases/0/steps/0",
        "relationship": relationship
    }]))
    .expect("relationships");
    payload
}

/// A relationship the walk refuses before any write is refused on the match
/// path too, never answered with a match: `CORROBORATED` in any spelling
/// (ownership spec P4, COR01: the re-assertion acts' alone) and `supersedes`
/// (supersede SPEC K12a). Each payload rewords the existing lineage's goal
/// under a new name, so without `workflow_ingest::ingest_goal_match`'s own relationship
/// refusals it would be answered `matched_existing: true` (the CONTROL below
/// shows the same payload with `corroborates` is). The refusals are static
/// checks on the payload, made before any database read, so the role the
/// server runs on cannot change them; `ingest_refuses_supersedes.rs` proves the
/// walk's refusals on the application role and the superuser harness.
#[sqlx::test(migrations = "../../migrations")]
async fn an_act_only_relationship_is_refused_not_answered_with_a_match(pool: PgPool) {
    let (server, viewer, _calls) = server_with_goal_embedder(&pool).await;
    let tag = Uuid::new_v4().simple().to_string();
    let goal = format!("Verify the nightly backup restored cleanly {tag}");
    let reworded = format!("Verify nightly backup restored cleanly {tag}");
    ingest(
        &server,
        &viewer,
        extraction(&format!("relation-check-{tag}"), &goal),
        None,
        None,
    )
    .await;

    for (i, (relationship, needle)) in [
        ("CORROBORATED", "COR01: "),
        ("corroborated", "COR01: "),
        ("cOrRoBoRaTeD", "COR01: "),
        ("supersedes", "written only by the supersession act"),
        ("SUPERSEDES", "written only by the supersession act"),
    ]
    .into_iter()
    .enumerate()
    {
        let name = format!("relation-check-{i}-{tag}");
        let payload = with_relationship(extraction(&name, &reworded), relationship);
        let refused = ingest_raw(&server, &viewer, payload.clone(), None, None).await;
        let forced = ingest_raw(&server, &viewer, payload, None, Some(true)).await;
        let (Err(refused), Err(forced)) = (refused, forced) else {
            panic!("{relationship} must be refused, not matched or ingested");
        };
        assert_eq!(
            refused.message, forced.message,
            "{relationship}: the match path refuses as the walk does"
        );
        assert!(
            refused.message.contains(needle) && refused.message.contains(relationship),
            "{relationship}: {}",
            refused.message
        );
        assert_eq!(rows_named(&pool, &name).await, 0, "{relationship}: no row");
    }

    // CONTROL: the same reworded payload with the belief verb `corroborates`
    // is answered with the existing lineage, so each refusal above came from
    // the match path's own check, not from a payload that could not match.
    let control_name = format!("relation-check-control-{tag}");
    let control = ingest(
        &server,
        &viewer,
        with_relationship(extraction(&control_name, &reworded), "corroborates"),
        None,
        None,
    )
    .await;
    assert_eq!(control["matched_existing"], true, "CONTROL: {control}");
    assert_eq!(rows_named(&pool, &control_name).await, 0, "CONTROL: no row");
}

/// A keyed TEAM group (kind 'team' carries a 32-byte key) with `member` as a
/// writer, seeded on the harness superuser, as in
/// `store_workflow_matches_existing.rs`.
async fn seed_team(pool: &PgPool, member: Uuid, label: &str) -> Uuid {
    let team = Uuid::new_v4();
    let key: Vec<u8> = team.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO groups (id, display_name, did_key, public_key, kind) \
         VALUES ($1, $2, 'did:epigraph:test-team:' || $1::text, $3, 'team')",
    )
    .bind(team)
    .bind(format!("{label} {team}"))
    .bind(&key)
    .execute(pool)
    .await
    .expect("seed a team group");
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'writer')",
    )
    .bind(team)
    .bind(member)
    .execute(pool)
    .await
    .expect("seed a writer membership");
    team
}

async fn tenancy_of(pool: &PgPool, workflow_id: &serde_json::Value) -> (String, Uuid) {
    sqlx::query_as("SELECT visibility::text, owner_group_id FROM workflows WHERE id = $1::uuid")
        .bind(workflow_id.as_str().expect("workflow_id"))
        .fetch_one(pool)
        .await
        .expect("read the stored row's tenancy")
}

/// The ingest matches only in the tenancy it DECLARES: a caller in two groups
/// that ingests a rewording into group B is not matched to group A's plan, nor
/// to its own undeclared plan, though it reads both; the rewording declared
/// into A is (the positive control).
#[sqlx::test(migrations = "../../migrations")]
async fn a_declared_ingest_matches_only_in_its_declared_group(pool: PgPool) {
    let (server, _, _calls) = server_with_goal_embedder(&pool).await;
    let agent = server.server_agent_id().await.expect("server agent");
    let team_a = seed_team(&pool, agent, "iwm team a").await;
    let team_b = seed_team(&pool, agent, "iwm team b").await;
    let viewer = epigraph_db::visibility::Viewer::resolve(&pool, agent)
        .await
        .expect("viewer in both teams");
    let tag = Uuid::new_v4().simple().to_string();
    let ok = |r: Result<rmcp::model::CallToolResult, epigraph_mcp::errors::McpError>| {
        let r = r.expect("ingest_workflow");
        assert_ne!(r.is_error, Some(true), "{r:?}");
        first_text(&r)
    };

    // The caller's own undeclared plan, and a plan of group A.
    let own_goal = format!("Prune the stale preview deployments {tag}");
    let own = ok(ingest_in(
        &server,
        &viewer,
        extraction(&format!("preview-prune-{tag}"), &own_goal),
        None,
        None,
        None,
    )
    .await);
    assert_eq!(own["matched_existing"], false, "{own}");
    let a_goal = format!("Reindex the vector store after the model upgrade {tag}");
    let plan_a = ok(ingest_in(
        &server,
        &viewer,
        extraction(&format!("reindex-{tag}"), &a_goal),
        Some(team_a),
        None,
        None,
    )
    .await);
    assert_eq!(plan_a["matched_existing"], false, "{plan_a}");
    assert_eq!(
        tenancy_of(&pool, &plan_a["workflow_id"]).await,
        ("group".to_string(), team_a)
    );

    // Rewordings of both, declared into B: each mints in B.
    for (name, goal, other) in [
        (
            format!("preview-prune-b-{tag}"),
            format!("Prune stale preview deployments {tag}"),
            &own,
        ),
        (
            format!("reindex-b-{tag}"),
            format!("Reindex vector store after model upgrade {tag}"),
            &plan_a,
        ),
    ] {
        let into_b = ok(ingest_in(
            &server,
            &viewer,
            extraction(&name, &goal),
            Some(team_b),
            None,
            None,
        )
        .await);
        assert_eq!(
            into_b["matched_existing"], false,
            "an ingest declared into B was redirected onto another tenancy's plan: {into_b}"
        );
        assert_ne!(into_b["workflow_id"], other["workflow_id"], "{into_b}");
        assert_eq!(
            tenancy_of(&pool, &into_b["workflow_id"]).await,
            ("group".to_string(), team_b)
        );
    }

    // The rewording declared into A lands on A's plan.
    let into_a = ok(ingest_in(
        &server,
        &viewer,
        extraction(
            &format!("reindex-a-{tag}"),
            &format!("Reindex the vector store after model upgrade {tag}"),
        ),
        Some(team_a),
        None,
        None,
    )
    .await);
    assert_eq!(into_a["matched_existing"], true, "{into_a}");
    assert_eq!(into_a["workflow_id"], plan_a["workflow_id"], "{into_a}");
    assert_eq!(rows_named(&pool, &format!("reindex-a-{tag}")).await, 0);
}

/// Two goals that differ only in their date are two plans, though they embed
/// to the same vector here; the same date worded another way is one plan
/// (backlog b8dfc935).
#[sqlx::test(migrations = "../../migrations")]
async fn ingests_that_differ_in_a_date_are_different_lineages(pool: PgPool) {
    let (server, viewer, _calls) = server_with_goal_embedder(&pool).await;
    let mut answers = Vec::new();
    for (name, goal) in [
        ("shed-a", "Tidy the garden shed on 2026-10-22"),
        ("shed-b", "Tidy the garden shed on 2026-10-29"),
        ("shed-c", "On 2026/10/29, tidy garden shed"),
    ] {
        answers.push(ingest(&server, &viewer, extraction(name, goal), None, None).await);
    }
    assert_eq!(answers[1]["matched_existing"], false, "{}", answers[1]);
    assert_ne!(answers[1]["workflow_id"], answers[0]["workflow_id"]);
    assert_eq!(answers[2]["matched_existing"], true, "{}", answers[2]);
    assert_eq!(answers[2]["workflow_id"], answers[1]["workflow_id"]);
}
