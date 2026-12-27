//! `report_workflow_outcome`'s `index_outcome` (backlog c276b834, ruling
//! c31db63d option b) writes a reporter-owned companion claim in the report's
//! own transaction, and `recall` finds it by its outcome details (backlog
//! 4781bf41). Every arm runs on the APPLICATION ROLE (`epigraph_app`, no
//! BYPASSRLS), through the tool function with a real token, so row security on
//! the companion's insert, its vector and every read is real.
//!
//! * A reporter whose default is a team on a PRIVATE plan of another team gets
//!   a companion owned by its own team that quotes none of the plan (goal,
//!   name, step text, nor the `planned` / `goal_text` it sent) and carries no
//!   `workflow:<id>` label; it is embedded and authored by the reporter. (The
//!   resolver never defaults to public, so this is the widest reachable
//!   default.)
//! * A non-member of that team cannot read the companion; a reader member can.
//! * A PUBLIC plan's companion carries `workflow:<id>` and cites the plan's
//!   claim; a reporter with no team gets a companion private to itself.
//! * One idempotency key gives one companion, and its replay answers its id;
//!   two identical reports without a key give two.
//! * `index_outcome: false` writes no claim and answers, and stores, exactly
//!   the fields a report had before the flag existed.
//! * The legacy flat path writes the companion too, citing the flat claim.
//! * A default team written only through the reporter's operator is refused
//!   with nothing written; a replayed key still answers its stored companion.
//!
//! # Verified to fail
//!
//! With `write_outcome_companion`'s call removed from
//! `do_report_hierarchical_outcome_as`, every hierarchical arm that asks for a
//! companion fails on its `outcome_claim_id`. With `companion_labels`
//! ignoring `plan_public` (always labelling), the private-plan arm fails;
//! with the insert through `create_or_get_signed`, the identical-reports arm
//! fails; with `outcome_claim_id` not stored in the report's result, the
//! replay arm fails; with its `skip_serializing_if` removed, the
//! `index_outcome: false` arm fails. With the default resolved and the
//! operator-grant refused before the transaction (the replay check), the
//! replayed-key arm fails.

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;
use common::*;

use epigraph_auth::{AuthContext, ClientType};
use epigraph_core::ClaimId;
use epigraph_db::visibility::Viewer;
use epigraph_db::{ClaimRepository, ScopedPool, SessionGucMode};
use epigraph_mcp::server::EpiGraphMcpFull;
use epigraph_mcp::types::{ReportWorkflowOutcomeParams, StepExecution};
use sqlx::PgPool;
use uuid::Uuid;

/// A deterministic bag-of-words embedder: texts that share words are near,
/// so `recall`'s dense leg ranks a companion by what it says.
fn bag_of_words(text: &str) -> Vec<f32> {
    let mut v = vec![0.0_f32; 1536];
    for word in text
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
    {
        let h = word
            .to_lowercase()
            .bytes()
            .fold(7_u64, |h, b| h.wrapping_mul(31).wrapping_add(u64::from(b)));
        v[(h % 1536) as usize] += 1.0;
    }
    let norm = v.iter().map(|x| x * x).sum::<f32>().sqrt().max(1e-6);
    v.iter().map(|x| x / norm).collect()
}

async fn app_role(pool: &PgPool) -> (EpiGraphMcpFull, ScopedPool) {
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(pool)
            .await
            .expect("read epigraph_app");
    assert!(
        !bypassrls,
        "epigraph_app holds BYPASSRLS: every arm is vacuous"
    );
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let plain = fixture::downgraded_pool(pool, "epigraph_app").await;
    let signer = epigraph_crypto::AgentSigner::from_bytes(&[0xA7u8; 32]).expect("signer");
    let embedder = epigraph_mcp::embed::McpEmbedder::new(plain.clone(), None)
        .with_scoped_pool(scoped.clone())
        .with_generator(std::sync::Arc::new(|text: &str| Ok(bag_of_words(text))));
    let server = EpiGraphMcpFull::new(plain, signer, embedder, /* read_only */ false)
        .with_scoped_pool(scoped.clone());
    server.server_agent_id().await.expect("server agent");
    (server, scoped)
}

fn token(agent: Uuid) -> AuthContext {
    AuthContext {
        client_id: Uuid::new_v4(),
        agent_id: Some(agent),
        owner_id: Some(Uuid::new_v4()),
        client_type: ClientType::Agent,
        scopes: vec!["claims:read".to_string(), "claims:write".to_string()],
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    }
}

async fn viewer(pool: &PgPool, agent: Uuid) -> Viewer {
    Viewer::resolve(pool, agent).await.expect("resolve")
}

/// A keyed TEAM group with no members.
async fn team(pool: &PgPool, label: &str) -> Uuid {
    let id = Uuid::new_v4();
    let key: Vec<u8> = id.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO groups (id, display_name, did_key, public_key, kind) \
         VALUES ($1, $2, 'did:epigraph:test-team:' || $1::text, $3, 'team')",
    )
    .bind(id)
    .bind(label)
    .bind(&key)
    .execute(pool)
    .await
    .expect("seed team");
    id
}

async fn add_member(pool: &PgPool, group: Uuid, agent: Uuid, role: &str) {
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, $3)",
    )
    .bind(group)
    .bind(agent)
    .bind(role)
    .execute(pool)
    .await
    .expect("seed membership");
}

async fn set_default_team(pool: &PgPool, agent: Uuid, group: Uuid) {
    sqlx::query("UPDATE agents SET default_group_id = $1 WHERE id = $2")
        .bind(group)
        .bind(agent)
        .execute(pool)
        .await
        .expect("default team");
}

const PLAN_GOAL: &str = "quillfeather plan goal";
const PLAN_STEP: &str = "marrowgate plan step";

/// A hierarchical plan with one step, `visibility` over `group`. A public
/// plan's id is also a public claim's id (the shape a `cites` edge can name);
/// a private plan has no such claim.
async fn plan(pool: &PgPool, submitter: Uuid, group: Uuid, public: bool) -> Uuid {
    let id = Uuid::new_v4();
    let vis = if public { "public" } else { "group" };
    if public {
        sqlx::query(
            "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                                 visibility, owner_group_id) \
             VALUES ($1, $2, $3, 0.5, $4, true, 'public', $5)",
        )
        .bind(id)
        .bind(format!("companion plan {id}"))
        .bind(id.as_bytes().repeat(2))
        .bind(submitter)
        .bind(group)
        .execute(pool)
        .await
        .expect("plan claim");
    }
    sqlx::query(&format!(
        "INSERT INTO workflows (id, canonical_name, goal, visibility, owner_group_id, metadata) \
         VALUES ($1, $2, $3, '{vis}', $4, \
                 jsonb_build_object('epigraph_submitted_by', $5::text))"
    ))
    .bind(id)
    .bind(format!("silvercrest-plan-{id}"))
    .bind(PLAN_GOAL)
    .bind(group)
    .bind(submitter)
    .execute(pool)
    .await
    .expect("workflow row");
    let step = Uuid::new_v4();
    sqlx::query(&format!(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id, properties) \
         VALUES ($1, $2, $3, 0.8, $4, true, '{vis}', $5, '{{\"level\": 2}}'::jsonb)"
    ))
    .bind(step)
    .bind(PLAN_STEP)
    .bind(step.as_bytes().repeat(2))
    .bind(submitter)
    .bind(group)
    .execute(pool)
    .await
    .expect("step claim");
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'workflow', $2, 'claim', 'executes')",
    )
    .bind(id)
    .bind(step)
    .execute(pool)
    .await
    .expect("executes edge");
    id
}

fn params(
    workflow_id: Uuid,
    details: &str,
    key: Option<&str>,
    index_outcome: bool,
) -> ReportWorkflowOutcomeParams {
    ReportWorkflowOutcomeParams {
        workflow_id: workflow_id.to_string(),
        success: true,
        execution_log: vec![StepExecution {
            step_index: 0,
            planned: PLAN_STEP.to_string(),
            actual: "ran the frobnicator twice".to_string(),
            deviated: true,
            deviation_reason: Some("first pass timed out".to_string()),
        }],
        outcome_details: details.to_string(),
        idempotency_key: key.map(str::to_string),
        metrics: None,
        quality: Some(1.0),
        goal_text: Some(PLAN_GOAL.to_string()),
        index_outcome,
    }
}

async fn report(
    pool: &PgPool,
    server: &EpiGraphMcpFull,
    agent: Uuid,
    p: ReportWorkflowOutcomeParams,
) -> Result<serde_json::Value, epigraph_mcp::errors::McpError> {
    epigraph_mcp::tools::workflows::report_workflow_outcome(
        server,
        &viewer(pool, agent).await,
        p,
        Some(&token(agent)),
    )
    .await
    .map(|r| first_text(&r))
}

fn companion_of(body: &serde_json::Value) -> Uuid {
    body["outcome_claim_id"]
        .as_str()
        .and_then(|s| Uuid::parse_str(s).ok())
        .unwrap_or_else(|| panic!("an outcome_claim_id: {body}"))
}

struct Row {
    content: String,
    labels: Vec<String>,
    visibility: String,
    owner: Uuid,
    author: Uuid,
    truth: f64,
    embedded: bool,
}

/// The companion as stored, read on the harness superuser.
async fn row(pool: &PgPool, id: Uuid) -> Row {
    let (content, labels, visibility, owner, author, truth, embedded): (
        String,
        Vec<String>,
        String,
        Uuid,
        Uuid,
        f64,
        bool,
    ) = sqlx::query_as(
        "SELECT content, labels, visibility::text, owner_group_id, agent_id, truth_value, \
                embedding IS NOT NULL FROM claims WHERE id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .expect("the companion row");
    Row {
        content,
        labels,
        visibility,
        owner,
        author,
        truth,
        embedded,
    }
}

async fn edge_count(pool: &PgPool, source: Uuid, target: Uuid, rel: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM edges WHERE source_id = $1 AND target_id = $2 AND relationship = $3",
    )
    .bind(source)
    .bind(target)
    .bind(rel)
    .fetch_one(pool)
    .await
    .expect("edge count")
}

async fn companions(pool: &PgPool, author: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM claims WHERE agent_id = $1 AND 'workflow-outcome' = ANY(labels)",
    )
    .bind(author)
    .fetch_one(pool)
    .await
    .expect("companion count")
}

async fn reads(pool: &PgPool, scoped: &ScopedPool, agent: Uuid, claim: Uuid) -> bool {
    let v = viewer(pool, agent).await;
    let mut conn = scoped.acquire_as(&v).await.expect("stamped connection");
    ClaimRepository::get_by_id(&mut *conn, &v, ClaimId::from_uuid(claim))
        .await
        .expect("read")
        .is_some()
}

/// A private plan of team `p`, and its writer `alice` whose default team is
/// `t`; `carol` reads `t`, `bob` is in neither.
struct PrivatePlan {
    wf: Uuid,
    t: Uuid,
    alice: Uuid,
    bob: Uuid,
    carol: Uuid,
}

async fn private_plan(pool: &PgPool) -> PrivatePlan {
    let p = team(pool, "plan team").await;
    let t = team(pool, "reporter team").await;
    let (alice, _) = fixture::seed_agent_with_group(pool, "oc-alice").await;
    let (bob, _) = fixture::seed_agent_with_group(pool, "oc-bob").await;
    let (carol, _) = fixture::seed_agent_with_group(pool, "oc-carol").await;
    add_member(pool, p, alice, "writer").await;
    add_member(pool, t, alice, "writer").await;
    add_member(pool, t, carol, "reader").await;
    set_default_team(pool, alice, t).await;
    let wf = plan(pool, alice, p, false).await;
    PrivatePlan {
        wf,
        t,
        alice,
        bob,
        carol,
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_team_default_reporter_on_a_private_plan_gets_a_companion_without_plan_text(
    pool: PgPool,
) {
    let (server, _scoped) = app_role(&pool).await;
    let w = private_plan(&pool).await;
    let body = report(
        &pool,
        &server,
        w.alice,
        params(w.wf, "gravelwhisk outcome", None, true),
    )
    .await
    .expect("the report is recorded");
    let c = companion_of(&body);
    let r = row(&pool, c).await;
    assert!(
        r.content.starts_with("Workflow outcome (success, ")
            && r.content.contains("): gravelwhisk outcome")
            && r.content
                .contains("Step 0: ran the frobnicator twice (deviated: first pass timed out)"),
        "{}",
        r.content
    );
    for plan_text in [PLAN_GOAL, PLAN_STEP, "silvercrest-plan", &w.wf.to_string()] {
        assert!(
            !r.content.contains(plan_text),
            "the companion quotes the plan ({plan_text}): {}",
            r.content
        );
    }
    assert_eq!(
        r.labels,
        vec!["status".to_string(), "workflow-outcome".to_string()],
        "no workflow:<id> label on a private plan's companion"
    );
    assert_eq!((r.visibility.as_str(), r.owner), ("group", w.t));
    assert_eq!(r.author, w.alice, "the reporter authors it");
    assert!((r.truth - 0.5).abs() < 1e-9, "belief-neutral: {}", r.truth);
    assert!(r.embedded, "embedded in the report's transaction");
    assert_eq!(edge_count(&pool, w.alice, c, "AUTHORED").await, 1);
    let evidence: i64 = sqlx::query_scalar("SELECT count(*) FROM evidence WHERE claim_id = $1")
        .bind(c)
        .fetch_one(&pool)
        .await
        .expect("evidence count");
    assert_eq!(evidence, 0, "no evidence: the companion moves no belief");
    let stored: serde_json::Value =
        sqlx::query_scalar("SELECT result FROM workflow_outcome_reports WHERE workflow_id = $1")
            .bind(w.wf)
            .fetch_one(&pool)
            .await
            .expect("the report row");
    assert_eq!(stored["outcome_claim_id"], c.to_string(), "{stored}");
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_outsider_cannot_read_a_team_default_companion(pool: PgPool) {
    let (server, scoped) = app_role(&pool).await;
    let w = private_plan(&pool).await;
    let body = report(
        &pool,
        &server,
        w.alice,
        params(w.wf, "team-only outcome", None, true),
    )
    .await
    .expect("recorded");
    let c = companion_of(&body);
    assert!(
        reads(&pool, &scoped, w.alice, c).await,
        "the reporter reads it"
    );
    assert!(
        reads(&pool, &scoped, w.carol, c).await,
        "a reader of its team reads it"
    );
    assert!(
        !reads(&pool, &scoped, w.bob, c).await,
        "a non-member does not"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_public_plans_companion_is_labelled_and_cites_the_plan(pool: PgPool) {
    let (server, scoped) = app_role(&pool).await;
    let (owner, group) = fixture::seed_agent_with_group(&pool, "oc-owner").await;
    let (dave, dave_home) = fixture::seed_agent_with_group(&pool, "oc-dave").await;
    let (erin, _) = fixture::seed_agent_with_group(&pool, "oc-erin").await;
    let wf = plan(&pool, owner, group, true).await;
    let body = report(
        &pool,
        &server,
        dave,
        params(wf, "public plan outcome", None, true),
    )
    .await
    .expect("recorded");
    let c = companion_of(&body);
    let r = row(&pool, c).await;
    let mut labels = r.labels.clone();
    labels.sort();
    assert_eq!(
        labels,
        vec![
            "status".to_string(),
            "workflow-outcome".to_string(),
            format!("workflow:{wf}"),
        ]
    );
    assert_eq!(
        edge_count(&pool, c, wf, "cites").await,
        1,
        "cites the plan's claim"
    );
    assert_eq!(
        (r.visibility.as_str(), r.owner),
        ("group", dave_home),
        "a reporter with no team: private to itself"
    );
    assert!(!reads(&pool, &scoped, erin, c).await);
}

#[sqlx::test(migrations = "../../migrations")]
async fn one_idempotency_key_gives_one_companion(pool: PgPool) {
    let (server, _scoped) = app_role(&pool).await;
    let w = private_plan(&pool).await;
    let first = report(
        &pool,
        &server,
        w.alice,
        params(w.wf, "keyed run", Some("k-1"), true),
    )
    .await
    .expect("recorded");
    let again = report(
        &pool,
        &server,
        w.alice,
        params(w.wf, "keyed run", Some("k-1"), true),
    )
    .await
    .expect("replayed");
    assert_eq!(again["idempotent_replay"], true, "{again}");
    assert_eq!(
        again["outcome_claim_id"], first["outcome_claim_id"],
        "{again}"
    );
    assert_eq!(companions(&pool, w.alice).await, 1);
}

#[sqlx::test(migrations = "../../migrations")]
async fn identical_successive_reports_each_insert_a_companion(pool: PgPool) {
    let (server, _scoped) = app_role(&pool).await;
    let w = private_plan(&pool).await;
    let a = report(
        &pool,
        &server,
        w.alice,
        params(w.wf, "same run", None, true),
    )
    .await
    .expect("first");
    let b = report(
        &pool,
        &server,
        w.alice,
        params(w.wf, "same run", None, true),
    )
    .await
    .expect("second");
    assert_ne!(companion_of(&a), companion_of(&b));
    assert_eq!(
        row(&pool, companion_of(&a)).await.content,
        row(&pool, companion_of(&b)).await.content
    );
    assert_eq!(companions(&pool, w.alice).await, 2);
}

fn keys(v: &serde_json::Value) -> Vec<String> {
    let mut k: Vec<String> = v.as_object().expect("object").keys().cloned().collect();
    k.sort();
    k
}

#[sqlx::test(migrations = "../../migrations")]
async fn index_outcome_false_writes_and_answers_what_it_did_before(pool: PgPool) {
    let (server, _scoped) = app_role(&pool).await;
    let w = private_plan(&pool).await;
    let claims_before: i64 = sqlx::query_scalar("SELECT count(*) FROM claims")
        .fetch_one(&pool)
        .await
        .expect("count");
    let body = report(
        &pool,
        &server,
        w.alice,
        params(w.wf, "unindexed", None, false),
    )
    .await
    .expect("recorded");
    let claims_after: i64 = sqlx::query_scalar("SELECT count(*) FROM claims")
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(claims_after, claims_before, "no claim is written");
    // `warning` is present exactly when a step row is unresolved, as before
    // the flag; this arm is about the companion's field, so it is set aside.
    let mut answered = keys(&body);
    answered.retain(|k| k != "warning");
    assert_eq!(
        answered,
        [
            "avg_variance",
            "failure_count",
            "idempotent_replay",
            "report_id",
            "step_executions_written",
            "success_count",
            "unresolved_step_indices",
            "use_count",
            "variance",
            "workflow_id",
        ]
        .map(String::from)
        .to_vec(),
        "{body}"
    );
    let stored: serde_json::Value =
        sqlx::query_scalar("SELECT result FROM workflow_outcome_reports WHERE workflow_id = $1")
            .bind(w.wf)
            .fetch_one(&pool)
            .await
            .expect("the report row");
    assert_eq!(
        keys(&stored),
        [
            "avg_variance",
            "failure_count",
            "step_executions_written",
            "success_count",
            "unresolved_step_indices",
            "use_count",
            "variance",
        ]
        .map(String::from)
        .to_vec(),
        "{stored}"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_flat_report_writes_its_companion_and_cites_the_flat_claim(pool: PgPool) {
    let (server, _scoped) = app_role(&pool).await;
    let (dave, _) = fixture::seed_agent_with_group(&pool, "oc-flat").await;
    let wf = seed_workflow_claim(&pool, "a flat goal", &["a flat step"]).await;
    let mut p = params(wf, "flat outcome", None, true);
    p.goal_text = None;
    let body = report(&pool, &server, dave, p).await.expect("recorded");
    let c = companion_of(&body);
    let r = row(&pool, c).await;
    assert!(r.content.contains("flat outcome"), "{}", r.content);
    assert!(!r.content.contains("a flat goal") && !r.content.contains("a flat step"));
    assert!(
        r.labels.contains(&format!("workflow:{wf}")),
        "{:?}",
        r.labels
    );
    assert_eq!(edge_count(&pool, c, wf, "cites").await, 1);
    assert_eq!(r.author, dave);
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_default_team_reached_through_the_operator_is_refused_with_nothing_written(pool: PgPool) {
    let (server, _scoped) = app_role(&pool).await;
    let t = team(&pool, "human's team").await;
    let (human, _) = fixture::seed_human_operator(&pool, "oc-human").await;
    let (crew, _) = fixture::seed_agent_with_group(&pool, "oc-crew").await;
    add_member(&pool, t, human, "writer").await;
    {
        let mut conn = pool.acquire().await.expect("acquire");
        epigraph_db::AgentRepository::link_operator(&mut conn, crew, human)
            .await
            .expect("live link");
    }
    let (owner, group) = fixture::seed_agent_with_group(&pool, "oc-owner2").await;
    let wf = plan(&pool, owner, group, true).await;
    let err = report(&pool, &server, crew, params(wf, "via operator", None, true))
        .await
        .expect_err("refused");
    assert!(
        err.message.contains("through your operator"),
        "{}",
        err.message
    );
    let use_count: Option<i64> =
        sqlx::query_scalar("SELECT (metadata->>'use_count')::bigint FROM workflows WHERE id = $1")
            .bind(wf)
            .fetch_one(&pool)
            .await
            .expect("use_count");
    assert_eq!(use_count, None, "nothing was written");
    assert_eq!(companions(&pool, crew).await, 0);
}

/// A replayed idempotency key answers the stored result, the first report's
/// `outcome_claim_id` included, even when the reporter's default has since
/// become a team it writes only through its operator: the companion's
/// resolution and refusal run after the replay, as the report's other
/// standing checks do.
#[sqlx::test(migrations = "../../migrations")]
async fn a_replayed_key_answers_its_companion_after_the_default_turns_operator_only(pool: PgPool) {
    let (server, _scoped) = app_role(&pool).await;
    let (owner, group) = fixture::seed_agent_with_group(&pool, "oc-owner3").await;
    let wf = plan(&pool, owner, group, true).await;
    let (crew, _) = fixture::seed_agent_with_group(&pool, "oc-crew3").await;
    let first = report(
        &pool,
        &server,
        crew,
        params(wf, "keyed run", Some("k-op"), true),
    )
    .await
    .expect("recorded");
    let c = companion_of(&first);

    let t = team(&pool, "human's team 3").await;
    let (human, _) = fixture::seed_human_operator(&pool, "oc-human3").await;
    add_member(&pool, t, human, "writer").await;
    {
        let mut conn = pool.acquire().await.expect("acquire");
        epigraph_db::AgentRepository::link_operator(&mut conn, crew, human)
            .await
            .expect("live link");
    }
    let err = report(
        &pool,
        &server,
        crew,
        params(wf, "fresh run", Some("k-new"), true),
    )
    .await
    .expect_err("a fresh report is refused now");
    assert!(
        err.message.contains("through your operator"),
        "{}",
        err.message
    );

    let again = report(
        &pool,
        &server,
        crew,
        params(wf, "keyed run", Some("k-op"), true),
    )
    .await
    .expect("the replay answers the stored result");
    assert_eq!(again["idempotent_replay"], true, "{again}");
    assert_eq!(companion_of(&again), c, "{again}");
    assert_eq!(companions(&pool, crew).await, 1);
}

/// Backlog 4781bf41: `recall` finds a companion by its outcome details.
#[sqlx::test(migrations = "../../migrations")]
async fn recall_finds_a_companion_by_its_outcome_details(pool: PgPool) {
    let (server, _scoped) = app_role(&pool).await;
    let w = private_plan(&pool).await;
    let details = "zircon lattice migration stalled on the vanadium shard";
    let body = report(&pool, &server, w.alice, params(w.wf, details, None, true))
        .await
        .expect("recorded");
    let c = companion_of(&body);
    let recall = |agent: Uuid| {
        let server = &server;
        let pool = &pool;
        async move {
            let out = epigraph_mcp::tools::memory::recall(
                server,
                &viewer(pool, agent).await,
                serde_json::from_value(serde_json::json!({
                    "query": "zircon lattice vanadium shard stalled",
                    "min_truth": 0.0
                }))
                .expect("params"),
            )
            .await
            .expect("recall");
            first_text(&out)["results"]
                .as_array()
                .expect("results")
                .iter()
                .filter_map(|r| r["claim_id"].as_str().map(str::to_string))
                .collect::<Vec<_>>()
        }
    };
    assert!(
        recall(w.alice).await.contains(&c.to_string()),
        "the reporter recalls its companion"
    );
    assert!(
        !recall(w.bob).await.contains(&c.to_string()),
        "an outsider's recall does not return it"
    );
}

/// While a large ingest of the reporter holds its agent lock, start `report`,
/// wait until it waits on that lock, and answer whether the reported workflow's
/// row in `table` is free. Then let the ingest go, so the report can end.
async fn workflow_row_is_free_while_a_report_waits<T: Send + 'static>(
    pool: &PgPool,
    reporter: Uuid,
    (table, workflow): (&str, Uuid),
    report: impl std::future::Future<Output = T> + Send + 'static,
) -> (bool, T) {
    let claims: Vec<_> = (0..=ClaimRepository::MAX_PAIR_LOCKS_PER_AGENT)
        .map(|n| {
            let text = format!("ingest claim {n} {reporter}");
            let hash = epigraph_crypto::ContentHasher::hash(text.as_bytes());
            (None, hash.to_vec(), reporter)
        })
        .collect();
    let mut ingest = pool.begin().await.expect("begin");
    ClaimRepository::lock_new_claims(&mut ingest, &claims, epigraph_core::TenancyDecl::Inherited)
        .await
        .expect("the ingest's lock");
    let report = tokio::spawn(report);
    let mut waiting = false;
    for _ in 0..100 {
        waiting = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_locks \
              WHERE locktype = 'advisory' AND NOT granted AND objsubid = 2 \
                AND database = (SELECT oid FROM pg_database WHERE datname = current_database()) \
                AND classid::int8 = (hashtext('epigraph.claim_dedup_agent')::int8 & 4294967295))",
        )
        .fetch_one(pool)
        .await
        .expect("pg_locks");
        if waiting {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(waiting, "the report never waited on the reporter's lock");
    let free: Option<Uuid> = sqlx::query_scalar(&format!(
        "SELECT id FROM {table} WHERE id = $1 FOR UPDATE SKIP LOCKED"
    ))
    .bind(workflow)
    .fetch_optional(pool)
    .await
    .expect("probe the row");
    ingest.rollback().await.expect("release");
    (free.is_some(), report.await.expect("the report's task"))
}

/// The companion's lock comes before the report's row updates: a report that
/// has to wait for it holds no lock on the workflow, so a supersession or an
/// ingest that holds the lock and wants that row does not deadlock with it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_report_waits_for_its_companion_lock_before_it_locks_the_workflow(pool: PgPool) {
    let (server, _scoped) = app_role(&pool).await;
    let (agent, home) = fixture::seed_agent_with_group(&pool, "oc-lock-order").await;
    let flat = seed_workflow_claim(&pool, "lock order goal", &["a flat step"]).await;
    let hierarchical = plan(&pool, agent, home, false).await;
    for (table, wf) in [("claims", flat), ("workflows", hierarchical)] {
        let (task_pool, server) = (pool.clone(), server.clone());
        let (free, answer) =
            workflow_row_is_free_while_a_report_waits(&pool, agent, (table, wf), async move {
                let p = params(wf, "waited for an ingest", None, true);
                report(&task_pool, &server, agent, p).await
            })
            .await;
        companion_of(&answer.unwrap_or_else(|e| panic!("{table}: {}", e.message)));
        assert!(free, "{table}: the waiting report holds the workflow's row");
    }
}
