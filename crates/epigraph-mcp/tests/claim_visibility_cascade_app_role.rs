//! What `publicize_claims` and `share_claims_with_team` carry with a moved
//! claim, on the APPLICATION ROLE (migration 215, `epigraph_engine::
//! visibility_act`; spec `docs/tenancy/share-with-team.md` section 4.6).
//!
//! Every server is built from ONE `ScopedPool` downgraded to `epigraph_app`
//! (NOSUPERUSER, NOBYPASSRLS), and every "who can read it" question is asked
//! on a connection of that pool stamped as the reader: a superuser pool would
//! read every row and prove nothing. Seeding runs on the superuser pool.
//!
//! What is pinned, each against migration 206 as built (which fails it):
//! * backlog 3b505b5c (1): an edge whose endpoint is a moved claim's EVIDENCE
//!   is re-met. After a share the team reads it; after a publicize a stranger
//!   does. An edge on a PINNED evidence row stays with the pin owner.
//! * backlog 3b505b5c (2) and fc33ef1a (migrations 215, 242): the harvester
//!   source rule and fragment hold, pinned here until migration 354 dropped
//!   the harvester tables; `share_and_publicize_carry_no_harvester_arm` now
//!   pins that both acts run without them.
//! * backlog 31285392: the moved claim's cached belief is refolded for its new
//!   audience. A claim whose cache folded a BBA citing evidence that stays
//!   behind (pinned) serves, after the act, exactly the value of a control
//!   claim that never had that BBA. Its stored scoped folds
//!   (`ds_combined_beliefs`, `ds_bayesian_divergence`) are deleted as stale,
//!   and another claim's are kept.
//! * backlog 4d8df0cf: the moved claim's `ds_combined_beliefs` rows are then
//!   written afresh at the keys it had, for the new audience (`global`,
//!   `perspective` and `community` scopes, on both acts); a scope with nothing
//!   admissible gets no row, a community with a mass override on the frame
//!   gets none, and the divergence row stays deleted.
//! * backlog 31285392, the cache-owner frame: a claim whose `binary_truth`
//!   (the frame that owns its cache) holds only inputs the new audience may
//!   not read, while its `claim_validity` keeps an admissible one, is served
//!   full ignorance after the act, not the old `binary_truth` fold. Pinned for
//!   publicize (a BBA on evidence left behind) and for share (an edge-factor
//!   BBA from a home-private source claim, through an edge the team cannot
//!   read). The widening keeps the recorded owner
//!   (`cache_owner_frame_keeping_recorded`); the claim's NEXT ordinary
//!   recompute applies the admissible-first owner rule (8d720490) and refolds
//!   the cache from `claim_validity`.
//! * backlog ecd842bf (migration 455): an operated agent does not share or
//!   publicize on its own authority, even when it holds the target team's
//!   writer (share) or the owning team's admin (publicize) membership itself,
//!   and even when its human's team is the target; its human makes the same
//!   call and succeeds. (Before 242 the agent's session also failed the
//!   refold check when only its human wrote the team; the act refuses it first.)
//! * backlog 0d9dfd24: `claims.truth_value`, which `update_with_evidence`
//!   persisted as a copy of a fold that took in a BBA on evidence that stays
//!   behind (pinned), is replaced by the refolded value: the new audience is
//!   served the truth value of a control claim that never had that BBA. The
//!   same holds for a flat workflow claim whose copy `report_workflow_outcome`
//!   wrote, for a vacated cache (`truth_value` 0.5), and for a
//!   non-procedural compound, which has no cache-owner frame but whose cache
//!   `update_with_evidence` folded from its own BBAs (cache and copy both
//!   refolded, on both acts). A current claim at the deprecation marker (a
//!   step's soft delete) keeps 0.05.
//! * backlog 6e4ff46e: the claim's Beta track (`beta_alpha` / `beta_beta`),
//!   which `update_with_evidence` moved with a BBA on evidence that stays
//!   behind (pinned), is rebuilt from the evidence the new audience may read:
//!   it is served exactly the track of a control claim that only ever had the
//!   readable evidence, and a claim with nothing readable left is back at the
//!   `Beta(1, 1)` prior.
//! * backlog a9fb90d0 and 34ce3bac: the BBAs a moved claim's edges give other
//!   claims are derived anew from the value its new audience is served, and
//!   those claims refolded, down the chain, in cycles, and in whatever order
//!   the claims of a chain move. What the act's caller cannot repair is left
//!   whole for the maintenance replay, and its answer names none of it.

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;
use common::*;

use epigraph_auth::{AuthContext, ClientType};
use epigraph_db::visibility::Viewer;
use epigraph_db::{DivergenceRepository, MassFunctionRepository, ScopedPool, SessionGucMode};
use epigraph_engine::edge_factor::{
    auto_wire_ds_for_edge, ensure_binary_frame, recompute_claim_cached_belief,
    resolve_claim_validity_frame, EdgeFactorOutcome,
};
use epigraph_mcp::server::EpiGraphMcpFull;
use epigraph_mcp::tools::claims::{submit_claim, update_with_evidence};
use epigraph_mcp::tools::visibility::{publicize_claims, share_claims_with_team};
use epigraph_mcp::tools::workflows::report_workflow_outcome;
use epigraph_mcp::types::{
    PublicizeClaimsParams, ReportWorkflowOutcomeParams, ShareClaimsWithTeamParams, StepExecution,
    SubmitClaimParams, UpdateWithEvidenceParams,
};
use sqlx::PgPool;
use uuid::Uuid;

struct AppRole {
    server: EpiGraphMcpFull,
    scoped: ScopedPool,
}

async fn app_role(pool: &PgPool) -> AppRole {
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(pool)
            .await
            .expect("read epigraph_app");
    assert!(
        !bypassrls,
        "epigraph_app holds BYPASSRLS: every arm here is vacuous"
    );
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let plain = fixture::downgraded_pool(pool, "epigraph_app").await;
    let server = build_scoped_test_server(plain, scoped.clone());
    server.server_agent_id().await.expect("server agent");
    AppRole { server, scoped }
}

fn token(agent: Uuid) -> AuthContext {
    AuthContext {
        client_id: Uuid::new_v4(),
        agent_id: Some(agent),
        owner_id: Some(Uuid::new_v4()),
        client_type: ClientType::Human,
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

/// A keyed TEAM group (kind 'team' carries a 32-byte key), with no members.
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

fn submit(content: &str, visibility: &str, group: Option<Uuid>) -> SubmitClaimParams {
    SubmitClaimParams {
        content: content.to_string(),
        methodology: "direct_observation".to_string(),
        evidence_data: format!("evidence for {content}"),
        evidence_type: "empirical".to_string(),
        confidence: 0.8,
        source_url: None,
        reasoning: None,
        labels: vec![],
        novelty_threshold: Some(0.0),
        visibility: Some(visibility.to_string()),
        group_id: group.map(|g| g.to_string()),
        dataset: None,
    }
}

/// `agent` submits a claim through MCP; its id.
async fn write(
    pool: &PgPool,
    s: &AppRole,
    agent: Uuid,
    content: &str,
    visibility: &str,
    group: Option<Uuid>,
) -> Uuid {
    let body = submit_claim(
        &s.server,
        &viewer(pool, agent).await,
        submit(content, visibility, group),
        Some(&token(agent)),
    )
    .await
    .map(|r| first_text(&r))
    .unwrap_or_else(|e| panic!("submit {content:?}: {e:?}"));
    parse_uuid_field(&body, "claim_id")
}

async fn publicize(
    pool: &PgPool,
    s: &AppRole,
    agent: Uuid,
    ids: &[Uuid],
) -> Result<serde_json::Value, epigraph_mcp::errors::McpError> {
    publicize_claims(
        &s.server,
        &viewer(pool, agent).await,
        PublicizeClaimsParams {
            claim_ids: ids.iter().map(Uuid::to_string).collect(),
            reason: "ready for the open-science core".to_string(),
            dry_run: Some(false),
            ..Default::default()
        },
        Some(&token(agent)),
    )
    .await
    .map(|r| first_text(&r))
}

async fn share(
    pool: &PgPool,
    s: &AppRole,
    agent: Uuid,
    ids: &[Uuid],
    group: Uuid,
) -> Result<serde_json::Value, epigraph_mcp::errors::McpError> {
    share_claims_with_team(
        &s.server,
        &viewer(pool, agent).await,
        ShareClaimsWithTeamParams {
            claim_ids: ids.iter().map(Uuid::to_string).collect(),
            group_id: group.to_string(),
            reason: "share the draft".to_string(),
            dry_run: Some(false),
            ..Default::default()
        },
        Some(&token(agent)),
    )
    .await
    .map(|r| first_text(&r))
}

/// `(visibility, owner_group_id)` as stored.
async fn tenancy(pool: &PgPool, table: &str, id: Uuid) -> (String, Uuid) {
    sqlx::query_as(&format!(
        "SELECT visibility::text, owner_group_id FROM {table} WHERE id = $1"
    ))
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap_or_else(|e| panic!("tenancy of {table} {id}: {e}"))
}

/// Can `agent` read row `id` of `table`, on an app-role connection stamped as
/// `agent` (row security is the only filter)?
async fn reads_row(pool: &PgPool, s: &AppRole, agent: Uuid, table: &str, id: Uuid) -> bool {
    let v = viewer(pool, agent).await;
    let mut conn = s.scoped.acquire_as(&v).await.expect("stamped connection");
    let n: i64 = sqlx::query_scalar(&format!("SELECT count(*) FROM {table} WHERE id = $1"))
        .bind(id)
        .fetch_one(&mut *conn)
        .await
        .unwrap_or_else(|e| panic!("read {table} as {agent}: {e}"));
    n == 1
}

/// The claim's one evidence row from its submit.
async fn evidence_of(pool: &PgPool, claim: Uuid) -> Uuid {
    sqlx::query_scalar("SELECT id FROM evidence WHERE claim_id = $1 ORDER BY created_at LIMIT 1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("the submit's evidence row")
}

/// Hide `evidence` as `epigraph-operator hide-evidence` does (migration 110):
/// its owner is fixed from now on, and neither act moves or widens it.
async fn pin(pool: &PgPool, evidence: Uuid, by: Uuid) {
    sqlx::query(
        "INSERT INTO evidence_visibility_pins (evidence_id, pinned_by, reason) \
         VALUES ($1, $2, 'test: hidden')",
    )
    .bind(evidence)
    .bind(by)
    .execute(pool)
    .await
    .expect("pin");
}

/// An `evidence -> claim` edge, stamped from its endpoints by 070's trigger.
async fn evidence_edge(pool: &PgPool, evidence: Uuid, claim: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO edges (id, source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, $2, 'evidence', $3, 'claim', 'supports')",
    )
    .bind(id)
    .bind(evidence)
    .bind(claim)
    .execute(pool)
    .await
    .expect("evidence edge");
    id
}

fn group(g: Uuid) -> (String, Uuid) {
    ("group".to_string(), g)
}

async fn audit(pool: &PgPool, event: &str) -> Vec<serde_json::Value> {
    sqlx::query_scalar("SELECT details FROM security_events WHERE event_type = $1")
        .bind(event)
        .fetch_all(pool)
        .await
        .expect("audit rows")
}

// ─────────────────────────────────────────────────────────────────────────────
// 3b505b5c (1): edges on a moved claim's evidence
// ─────────────────────────────────────────────────────────────────────────────

/// Share: the edge from the moved claim's evidence to a public claim follows
/// the evidence into the team, so a teammate reads it; the edge on a pinned
/// evidence row stays the home group's, and the teammate does not.
#[sqlx::test(migrations = "../../migrations")]
async fn share_re_meets_the_edges_on_the_moved_claims_evidence(pool: PgPool) {
    let s = app_role(&pool).await;
    let t = team(&pool, "team").await;
    let (alice, home) = fixture::seed_human_operator(&pool, "casc-alice").await;
    let (bob, _) = fixture::seed_agent_with_group(&pool, "casc-bob").await;
    let (carol, _) = fixture::seed_agent_with_group(&pool, "casc-carol").await;
    add_member(&pool, t, alice, "writer").await;
    add_member(&pool, t, bob, "reader").await;
    let c = write(&pool, &s, alice, "draft finding", "private", None).await;
    let p = write(&pool, &s, carol, "a public neighbour", "public", None).await;
    let ev = evidence_of(&pool, c).await;
    let hidden = fixture::seed_evidence(&pool, c, "reference").await;
    pin(&pool, hidden, alice).await;
    let moved_edge = evidence_edge(&pool, ev, p).await;
    let pinned_edge = evidence_edge(&pool, hidden, p).await;
    assert_eq!(tenancy(&pool, "edges", moved_edge).await, group(home));
    assert_eq!(tenancy(&pool, "edges", pinned_edge).await, group(home));
    assert!(
        !reads_row(&pool, &s, bob, "edges", moved_edge).await,
        "PREMISE: the teammate cannot read the home group's edge"
    );

    share(&pool, &s, alice, &[c], t).await.expect("shared");

    assert_eq!(tenancy(&pool, "evidence", ev).await, group(t), "arm (d)");
    assert_eq!(
        tenancy(&pool, "edges", moved_edge).await,
        group(t),
        "the edge on the moved evidence takes the meet of (team evidence, public claim)"
    );
    assert!(
        reads_row(&pool, &s, bob, "edges", moved_edge).await,
        "the teammate reads the edge on the evidence it now reads"
    );
    assert!(
        !reads_row(&pool, &s, carol, "edges", moved_edge).await,
        "a stranger still does not"
    );
    assert_eq!(tenancy(&pool, "evidence", hidden).await, group(home));
    assert_eq!(
        tenancy(&pool, "edges", pinned_edge).await,
        group(home),
        "the edge on the pinned evidence stays where the pin keeps the evidence"
    );
    assert!(!reads_row(&pool, &s, bob, "edges", pinned_edge).await);
    let events = audit(&pool, "claim.shared_with_team").await;
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["evidence_edges_rewritten"], 1, "{events:?}");
}

/// Publicize: the edge from the moved claim's evidence to a public claim
/// becomes public, so a stranger reads it; the edge on a pinned evidence row
/// stays the team's.
#[sqlx::test(migrations = "../../migrations")]
async fn publicize_re_meets_the_edges_on_the_moved_claims_evidence(pool: PgPool) {
    let s = app_role(&pool).await;
    let t = team(&pool, "team").await;
    let (eve, _) = fixture::seed_human_operator(&pool, "casc-admin").await;
    let (carol, _) = fixture::seed_agent_with_group(&pool, "casc-stranger").await;
    add_member(&pool, t, eve, "admin").await;
    let c = write(&pool, &s, eve, "finding to publish", "team", Some(t)).await;
    let p = write(&pool, &s, carol, "a public neighbour", "public", None).await;
    let ev = evidence_of(&pool, c).await;
    let hidden = fixture::seed_evidence(&pool, c, "reference").await;
    pin(&pool, hidden, eve).await;
    let moved_edge = evidence_edge(&pool, ev, p).await;
    let pinned_edge = evidence_edge(&pool, hidden, p).await;
    assert_eq!(tenancy(&pool, "edges", moved_edge).await, group(t));
    assert!(
        !reads_row(&pool, &s, carol, "edges", moved_edge).await,
        "PREMISE: a stranger cannot read the team's edge"
    );

    publicize(&pool, &s, eve, &[c]).await.expect("publicized");

    assert_eq!(tenancy(&pool, "evidence", ev).await.0, "public", "arm (d)");
    assert_eq!(
        tenancy(&pool, "edges", moved_edge).await.0,
        "public",
        "both endpoints are public now"
    );
    assert!(reads_row(&pool, &s, carol, "edges", moved_edge).await);
    assert_eq!(tenancy(&pool, "edges", pinned_edge).await, group(t));
    assert!(!reads_row(&pool, &s, carol, "edges", pinned_edge).await);
    let events = audit(&pool, "claim.publicized").await;
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["evidence_edges_rewritten"], 1, "{events:?}");
    assert_eq!(events[0]["evidence_kept_private"], 1, "{events:?}");
}

// ─────────────────────────────────────────────────────────────────────────────
// Migration 354: the harvester arms are gone
// ─────────────────────────────────────────────────────────────────────────────

/// The harvester keys every share and publicize audit row carried
/// (215's source rule, 242's fragment hold), which migration 354 drops with
/// the harvester tables.
const HARVESTER_AUDIT_KEYS: [&str; 3] = [
    "harvester_fragments_held",
    "harvester_sources_moved",
    "harvester_sources_held",
];

/// Migration 354 re-states share and publicize without their harvester arms
/// (215's source rule, 242's fragment hold), which read and wrote the tables
/// 354 drops: on the application role both acts still run to completion, and
/// their audit rows carry none of the harvester counts and record the body
/// that wrote them (`migration: 354`).
///
/// Fails before 354: both audit rows carry the three harvester counts and
/// `migration: 284`. With a body still naming a dropped table, the act fails
/// with 42P01 instead.
#[sqlx::test(migrations = "../../migrations")]
async fn share_and_publicize_carry_no_harvester_arm(pool: PgPool) {
    let s = app_role(&pool).await;
    let t = team(&pool, "team").await;
    let (alice, _) = fixture::seed_human_operator(&pool, "casc-alice").await;
    add_member(&pool, t, alice, "admin").await;
    let c = write(&pool, &s, alice, "a finding to share", "private", None).await;
    share(&pool, &s, alice, &[c], t).await.expect("shared");
    assert_eq!(tenancy(&pool, "claims", c).await, group(t));
    publicize(&pool, &s, alice, &[c]).await.expect("publicized");
    assert_eq!(tenancy(&pool, "claims", c).await.0, "public");

    for event in ["claim.shared_with_team", "claim.publicized"] {
        let events = audit(&pool, event).await;
        assert_eq!(events.len(), 1, "{event}: {events:?}");
        for key in HARVESTER_AUDIT_KEYS {
            assert!(
                events[0].get(key).is_none(),
                "{event} reports {key}: {events:?}"
            );
        }
        assert_eq!(events[0]["migration"], 354, "{event}: {events:?}");
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// 31285392: the moved claim's belief, cached and scoped
// ─────────────────────────────────────────────────────────────────────────────

/// `(pignistic_prob, belief, plausibility)` as stored on the claim.
type Cache = (Option<f64>, Option<f64>, Option<f64>);

async fn cache(pool: &PgPool, claim: Uuid) -> Cache {
    sqlx::query_as("SELECT pignistic_prob, belief, plausibility FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("cache")
}

/// The cache as `agent` is served it, on its stamped app-role connection.
async fn served_cache(pool: &PgPool, s: &AppRole, agent: Uuid, claim: Uuid) -> Cache {
    let v = viewer(pool, agent).await;
    let mut conn = s.scoped.acquire_as(&v).await.expect("stamped connection");
    sqlx::query_as("SELECT pignistic_prob, belief, plausibility FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(&mut *conn)
        .await
        .unwrap_or_else(|e| panic!("{agent} reads the claim's cache: {e}"))
}

fn same(a: &Cache, b: &Cache) -> bool {
    let eq = |x: Option<f64>, y: Option<f64>| match (x, y) {
        (Some(x), Some(y)) => (x - y).abs() < 1e-9,
        (None, None) => true,
        _ => false,
    };
    eq(a.0, b.0) && eq(a.1, b.1) && eq(a.2, b.2)
}

/// The frame the submit's own BBA sits on, and its hypothesis count.
async fn submit_frame(pool: &PgPool, claim: Uuid) -> (Uuid, i32) {
    sqlx::query_as(
        "SELECT mf.frame_id, array_length(f.hypotheses, 1) \
           FROM mass_functions mf JOIN frames f ON f.id = mf.frame_id \
          WHERE mf.claim_id = $1 ORDER BY mf.created_at LIMIT 1",
    )
    .bind(claim)
    .fetch_one(pool)
    .await
    .expect("PREMISE: the submit wrote a BBA")
}

/// A strongly refuting BBA on `claim`, by `agent`, citing `evidence`, on the
/// frame of the claim's submit BBA (so it folds into the same cache).
async fn refuting_bba(pool: &PgPool, claim: Uuid, agent: Uuid, evidence: Uuid) {
    refuting_bba_of(pool, claim, agent, evidence, 0.9).await;
}

/// [`refuting_bba`] of mass `t`; 1 is a categorical one.
async fn refuting_bba_of(pool: &PgPool, claim: Uuid, agent: Uuid, evidence: Uuid, t: f64) {
    let (frame, n) = submit_frame(pool, claim).await;
    let all = (0..n).map(|i| i.to_string()).collect::<Vec<_>>().join(",");
    let mut masses = serde_json::Map::new();
    masses.insert("1".to_string(), serde_json::json!(t));
    if t < 1.0 {
        masses.insert(all, serde_json::json!(1.0 - t));
    }
    MassFunctionRepository::store_for_evidence(
        pool,
        claim,
        frame,
        Some(agent),
        Some(evidence),
        &serde_json::Value::Object(masses),
        None,
        Some("auto_wire"),
        Some(1.0),
        None,
        "unknown",
        Some(evidence),
    )
    .await
    .expect("store the refuting BBA");
}

/// The claim's cached belief refolded on an app-role transaction stamped as
/// `agent` (the author), committed.
async fn refold(pool: &PgPool, s: &AppRole, agent: Uuid, claim: Uuid) {
    let v = viewer(pool, agent).await;
    let mut tx = s.scoped.begin_as(&v).await.expect("stamped tx");
    recompute_claim_cached_belief(&mut tx, &v, claim)
        .await
        .expect("refold");
    tx.commit().await.expect("commit");
}

/// The two stored scoped folds of `claim`: a global `ds_combined_beliefs` row
/// and a `ds_bayesian_divergence` row, on the claim's submit frame.
async fn scoped_rows(pool: &PgPool, claim: Uuid) {
    let (frame, _) = submit_frame(pool, claim).await;
    sqlx::query(
        "INSERT INTO ds_combined_beliefs (frame_id, claim_id, scope_type, belief, plausibility, \
                                          pignistic_prob) \
         VALUES ($1, $2, 'global', 0.1, 0.2, 0.15)",
    )
    .bind(frame)
    .bind(claim)
    .execute(pool)
    .await
    .expect("seed ds_combined_beliefs");
    sqlx::query(
        "INSERT INTO ds_bayesian_divergence (claim_id, frame_id, pignistic_prob, \
                                             bayesian_posterior, kl_divergence) \
         VALUES ($1, $2, 0.15, 0.8, 0.4)",
    )
    .bind(claim)
    .bind(frame)
    .execute(pool)
    .await
    .expect("seed ds_bayesian_divergence");
}

/// The `(pignistic_prob, belief, plausibility)` of `claim`'s scoped row at
/// `(scope_type, scope_id)`, as `agent` is served it on its stamped app-role
/// connection; `None` when it reads no row.
async fn served_scoped(
    pool: &PgPool,
    s: &AppRole,
    agent: Uuid,
    claim: Uuid,
    scope_type: &str,
    scope_id: Option<Uuid>,
) -> Option<Cache> {
    let v = viewer(pool, agent).await;
    let mut conn = s.scoped.acquire_as(&v).await.expect("stamped connection");
    sqlx::query_as(
        "SELECT pignistic_prob, belief, plausibility FROM ds_combined_beliefs \
          WHERE claim_id = $1 AND scope_type = $2 AND scope_id IS NOT DISTINCT FROM $3",
    )
    .bind(claim)
    .bind(scope_type)
    .bind(scope_id)
    .fetch_optional(&mut *conn)
    .await
    .unwrap_or_else(|e| panic!("{agent} reads the claim's scoped row: {e}"))
}

async fn scoped_count(pool: &PgPool, claim: Uuid) -> (i64, i64) {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM ds_combined_beliefs WHERE claim_id = $1), \
                (SELECT count(*) FROM ds_bayesian_divergence WHERE claim_id = $1)",
    )
    .bind(claim)
    .fetch_one(pool)
    .await
    .expect("scoped counts")
}

/// Publicize: the claim's cache had folded a refuting BBA citing evidence
/// that stays group-only (pinned). After the act every reader is served the
/// value of a control claim that never had that BBA, not the old fold. The
/// claim's stored scoped folds are gone; the control's are kept.
#[sqlx::test(migrations = "../../migrations")]
async fn publicize_refolds_the_belief_without_the_bba_on_evidence_left_behind(pool: PgPool) {
    let s = app_role(&pool).await;
    let t = team(&pool, "team").await;
    let (eve, _) = fixture::seed_human_operator(&pool, "casc-admin").await;
    let (carol, _) = fixture::seed_agent_with_group(&pool, "casc-stranger").await;
    add_member(&pool, t, eve, "admin").await;
    let c = write(&pool, &s, eve, "a team finding", "team", Some(t)).await;
    let control = write(&pool, &s, eve, "the same finding, public", "public", None).await;
    let hidden = fixture::seed_evidence(&pool, c, "reference").await;
    pin(&pool, hidden, eve).await;
    refuting_bba(&pool, c, eve, hidden).await;
    refold(&pool, &s, eve, c).await;
    refold(&pool, &s, eve, control).await;
    scoped_rows(&pool, c).await;
    scoped_rows(&pool, control).await;
    let stale = cache(&pool, c).await;
    let expected = cache(&pool, control).await;
    assert!(
        expected.0.is_some() && !same(&stale, &expected),
        "PREMISE: the team's fold took in the pinned BBA ({stale:?} vs control {expected:?})"
    );

    publicize(&pool, &s, eve, &[c]).await.expect("publicized");

    assert_eq!(tenancy(&pool, "evidence", hidden).await, group(t), "pinned");
    let served = served_cache(&pool, &s, carol, c).await;
    assert!(
        same(&served, &expected),
        "a stranger is served the fold of what it may read ({served:?}), not the team's \
         fold ({stale:?}); control {expected:?}"
    );
    // 4d8df0cf: the global row is written afresh for the new audience, and
    // the divergence row stays deleted (its Beta track moved with the claim).
    assert_eq!(scoped_count(&pool, c).await, (1, 0), "scoped folds afresh");
    let row = served_scoped(&pool, &s, carol, c, "global", None)
        .await
        .expect("a stranger reads the moved claim's global row");
    assert!(
        same(&row, &expected),
        "the global row is the fold of what the stranger may read ({row:?}), not the stale \
         row; control {expected:?}"
    );
    assert_eq!(
        scoped_count(&pool, control).await,
        (1, 1),
        "another claim's"
    );
    let events = audit(&pool, "claim.publicized").await;
    assert_eq!(events[0]["scoped_beliefs_cleared"], 1, "{events:?}");
    assert_eq!(events[0]["divergence_rows_cleared"], 1, "{events:?}");
}

/// Share: the private claim's cache had folded a refuting BBA citing evidence
/// pinned in the home group. After the act the teammate is served the value
/// of a control team claim that never had that BBA.
#[sqlx::test(migrations = "../../migrations")]
async fn share_refolds_the_belief_without_the_bba_on_evidence_left_at_home(pool: PgPool) {
    let s = app_role(&pool).await;
    let t = team(&pool, "team").await;
    let (alice, home) = fixture::seed_human_operator(&pool, "casc-alice").await;
    let (bob, _) = fixture::seed_agent_with_group(&pool, "casc-bob").await;
    add_member(&pool, t, alice, "writer").await;
    add_member(&pool, t, bob, "reader").await;
    let c = write(&pool, &s, alice, "a private finding", "private", None).await;
    let control = write(&pool, &s, alice, "the same finding, team", "team", Some(t)).await;
    let hidden = fixture::seed_evidence(&pool, c, "reference").await;
    pin(&pool, hidden, alice).await;
    refuting_bba(&pool, c, alice, hidden).await;
    refold(&pool, &s, alice, c).await;
    refold(&pool, &s, alice, control).await;
    scoped_rows(&pool, c).await;
    let stale = cache(&pool, c).await;
    let expected = cache(&pool, control).await;
    assert!(
        expected.0.is_some() && !same(&stale, &expected),
        "PREMISE: the home fold took in the pinned BBA ({stale:?} vs control {expected:?})"
    );

    share(&pool, &s, alice, &[c], t).await.expect("shared");

    assert_eq!(
        tenancy(&pool, "evidence", hidden).await,
        group(home),
        "pinned"
    );
    let served = served_cache(&pool, &s, bob, c).await;
    assert!(
        same(&served, &expected),
        "the teammate is served the fold of what the team may read ({served:?}), not the \
         home fold ({stale:?}); control {expected:?}"
    );
    // 4d8df0cf: the global row is written afresh for the team; the
    // divergence row stays deleted.
    assert_eq!(scoped_count(&pool, c).await, (1, 0), "scoped folds afresh");
    let row = served_scoped(&pool, &s, bob, c, "global", None)
        .await
        .expect("the teammate reads the moved claim's global row");
    assert!(
        same(&row, &expected),
        "the global row is the fold of what the team may read ({row:?}), not the stale row; \
         control {expected:?}"
    );
}

/// An agent `human` operates through a LIVE link, the human a registered
/// human operator. `(human, human_home, crew)`.
async fn operated(pool: &PgPool, label: &str) -> (Uuid, Uuid, Uuid) {
    let (human, human_home) = fixture::seed_human_operator(pool, &format!("{label}-human")).await;
    let (crew, _) = fixture::seed_agent_with_group(pool, &format!("{label}-crew")).await;
    let mut conn = pool.acquire().await.expect("acquire");
    epigraph_db::AgentRepository::link_operator(&mut conn, crew, human)
        .await
        .expect("live link");
    (human, human_home, crew)
}

/// Backlog ecd842bf, the shape 215 already refused (through the refold check)
/// and 242 refuses in the definer: the agent shares its private draft into a
/// team only its HUMAN writes. Refused as not a person; nothing moves.
#[sqlx::test(migrations = "../../migrations")]
async fn an_operated_agent_does_not_share_into_its_humans_team(pool: PgPool) {
    let s = app_role(&pool).await;
    let t = team(&pool, "human's team").await;
    let (human, human_home, crew) = operated(&pool, "gate-humans-team").await;
    add_member(&pool, t, human, "writer").await;
    let c = write(&pool, &s, crew, "crew draft", "private", None).await;
    assert_eq!(tenancy(&pool, "claims", c).await, group(human_home));

    let err = share(&pool, &s, crew, &[c], t)
        .await
        .expect_err("an operated agent does not share on its own authority");
    assert_eq!(err.code, rmcp::model::ErrorCode::INVALID_REQUEST, "{err:?}");
    assert!(err.message.contains("only a registered person"), "{err:?}");
    assert_eq!(
        tenancy(&pool, "claims", c).await,
        group(human_home),
        "nothing moved"
    );
    assert!(audit(&pool, "claim.shared_with_team").await.is_empty());
}

/// Backlog ecd842bf, the hole 215 left open: the operated agent holds its OWN
/// writer membership of the team, so 215 admitted the target (`via = 'own'`)
/// and the refold check passed. 242 refuses it; nothing moves and the
/// teammate reads nothing. The human makes the same call and it succeeds.
#[sqlx::test(migrations = "../../migrations")]
async fn an_operated_agent_that_writes_the_team_itself_does_not_share_into_it(pool: PgPool) {
    let s = app_role(&pool).await;
    let t = team(&pool, "team").await;
    let (human, human_home, crew) = operated(&pool, "gate-share").await;
    let (bob, _) = fixture::seed_agent_with_group(&pool, "gate-share-reader").await;
    add_member(&pool, t, crew, "writer").await;
    add_member(&pool, t, human, "writer").await;
    add_member(&pool, t, bob, "reader").await;
    let c = write(&pool, &s, crew, "crew draft", "private", None).await;
    assert_eq!(
        tenancy(&pool, "claims", c).await,
        group(human_home),
        "PREMISE: private to the human's personal group, the agent's home"
    );

    let err = share(&pool, &s, crew, &[c], t)
        .await
        .expect_err("an operated agent does not share on its own authority");
    assert_eq!(err.code, rmcp::model::ErrorCode::INVALID_REQUEST, "{err:?}");
    assert!(err.message.contains("only a registered person"), "{err:?}");
    assert_eq!(
        tenancy(&pool, "claims", c).await,
        group(human_home),
        "nothing moved"
    );
    assert!(!reads_row(&pool, &s, bob, "claims", c).await);
    assert!(audit(&pool, "claim.shared_with_team").await.is_empty());

    share(&pool, &s, human, &[c], t)
        .await
        .expect("the human shares its agent's draft");
    assert_eq!(tenancy(&pool, "claims", c).await, group(t));
    assert!(reads_row(&pool, &s, bob, "claims", c).await);
    assert_eq!(audit(&pool, "claim.shared_with_team").await.len(), 1);
}

/// Backlog ecd842bf for publicize: an operated agent that is itself an ADMIN
/// of the owning team (215 admitted it: D-V2 asks only for a live admin), and
/// an agent whose link is RETIRED and that holds the same admin membership,
/// are both refused and nothing is published. The human, an admin of the
/// team, publishes it.
#[sqlx::test(migrations = "../../migrations")]
async fn an_operated_agent_that_admins_the_team_itself_does_not_publicize(pool: PgPool) {
    let s = app_role(&pool).await;
    let t = team(&pool, "team").await;
    let (human, _, crew) = operated(&pool, "gate-pub").await;
    let (retired, _) = fixture::seed_agent_with_group(&pool, "gate-pub-retired").await;
    let (carol, _) = fixture::seed_agent_with_group(&pool, "gate-pub-stranger").await;
    {
        let mut conn = pool.acquire().await.expect("acquire");
        epigraph_db::AgentRepository::link_retired_agent(&mut conn, retired, human)
            .await
            .expect("retired link");
    }
    add_member(&pool, t, crew, "admin").await;
    add_member(&pool, t, retired, "admin").await;
    add_member(&pool, t, human, "admin").await;
    let c = write(&pool, &s, crew, "crew finding", "team", Some(t)).await;
    assert_eq!(tenancy(&pool, "claims", c).await, group(t), "PREMISE");

    for (who, agent) in [("live-linked", crew), ("retired-linked", retired)] {
        let err = publicize(&pool, &s, agent, &[c])
            .await
            .expect_err("an operated agent does not publicize on its own authority");
        assert_eq!(
            err.code,
            rmcp::model::ErrorCode::INVALID_REQUEST,
            "{who}: {err:?}"
        );
        assert!(
            err.message.contains("only a registered person"),
            "{who}: {err:?}"
        );
        assert_eq!(
            tenancy(&pool, "claims", c).await,
            group(t),
            "{who}: nothing published"
        );
        assert!(!reads_row(&pool, &s, carol, "claims", c).await, "{who}");
    }
    assert!(audit(&pool, "claim.publicized").await.is_empty());

    publicize(&pool, &s, human, &[c])
        .await
        .expect("the human, an admin of the team, publishes it");
    assert_eq!(tenancy(&pool, "claims", c).await.0, "public");
    assert!(reads_row(&pool, &s, carol, "claims", c).await);
}

// ─────────────────────────────────────────────────────────────────────────────
// 31285392: the cache-owner frame left with no admissible input
// ─────────────────────────────────────────────────────────────────────────────

/// A BBA on `frame` of `claim`, by `agent`, citing `evidence`, with mass `t`
/// on hypothesis 0 and the rest on the whole frame.
async fn bba_on(pool: &PgPool, claim: Uuid, frame: Uuid, agent: Uuid, evidence: Uuid, t: f64) {
    let n: i32 = sqlx::query_scalar("SELECT array_length(hypotheses, 1) FROM frames WHERE id = $1")
        .bind(frame)
        .fetch_one(pool)
        .await
        .expect("frame size");
    let all = (0..n).map(|i| i.to_string()).collect::<Vec<_>>().join(",");
    let mut masses = serde_json::Map::new();
    masses.insert("0".to_string(), serde_json::json!(t));
    masses.insert(all, serde_json::json!(1.0 - t));
    MassFunctionRepository::store_for_evidence(
        pool,
        claim,
        frame,
        Some(agent),
        Some(evidence),
        &serde_json::Value::Object(masses),
        None,
        Some("auto_wire"),
        Some(1.0),
        None,
        "unknown",
        Some(evidence),
    )
    .await
    .expect("store a BBA");
}

/// A genuine perspective (a viewpoint) owned by `owner`.
async fn lens(pool: &PgPool, name: &str, owner: Uuid) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO perspectives (name, owner_agent_id) VALUES ($1, $2) RETURNING id",
    )
    .bind(name)
    .bind(owner)
    .fetch_one(pool)
    .await
    .expect("a perspective")
}

/// [`bba_on`]'s BBA, filed under the genuine perspective `lens` and citing
/// `evidence` through `evidence_id` (no slot).
async fn bba_under_lens(
    pool: &PgPool,
    claim: Uuid,
    frame: Uuid,
    agent: Uuid,
    lens: Uuid,
    evidence: Uuid,
    t: f64,
) {
    let n: i32 = sqlx::query_scalar("SELECT array_length(hypotheses, 1) FROM frames WHERE id = $1")
        .bind(frame)
        .fetch_one(pool)
        .await
        .expect("frame size");
    let all = (0..n).map(|i| i.to_string()).collect::<Vec<_>>().join(",");
    let mut masses = serde_json::Map::new();
    masses.insert("0".to_string(), serde_json::json!(t));
    masses.insert(all, serde_json::json!(1.0 - t));
    MassFunctionRepository::store_with_perspective(
        pool,
        claim,
        frame,
        Some(agent),
        Some(lens),
        &serde_json::Value::Object(masses),
        None,
        Some("auto_wire"),
        Some(1.0),
        None,
        "unknown",
        Some(evidence),
    )
    .await
    .expect("store a BBA under the perspective");
}

/// `(binary_truth, claim_validity)` frame ids.
async fn frames(pool: &PgPool) -> (Uuid, Uuid) {
    let public = fixture::public_viewer(pool).await;
    let mut conn = pool.acquire().await.expect("acquire");
    let binary = ensure_binary_frame(&mut conn, &public)
        .await
        .expect("binary_truth");
    let validity = resolve_claim_validity_frame(&mut conn, &public)
        .await
        .expect("claim_validity");
    (binary, validity)
}

async fn cache_frame(pool: &PgPool, claim: Uuid) -> Option<Uuid> {
    sqlx::query_scalar("SELECT belief_frame_id FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("belief_frame_id")
}

/// Full ignorance on the binary frame: BetP 0.5, Bel 0, Pl 1.
fn vacuous(c: &Cache) -> bool {
    same(c, &(Some(0.5), Some(0.0), Some(1.0)))
}

/// Publicize: the team claim's cache is owned by `binary_truth`, whose only
/// input cites evidence pinned in the team; its `claim_validity` input cites
/// evidence that goes public with it. After the act a stranger is served full
/// ignorance, not the team's `binary_truth` fold of the pinned evidence.
#[sqlx::test(migrations = "../../migrations")]
async fn publicize_vacates_a_cache_whose_owner_frame_cites_only_evidence_left_behind(pool: PgPool) {
    let s = app_role(&pool).await;
    let (binary, validity) = frames(&pool).await;
    let t = team(&pool, "team").await;
    let (eve, _) = fixture::seed_human_operator(&pool, "owner-admin").await;
    let (carol, _) = fixture::seed_agent_with_group(&pool, "owner-stranger").await;
    add_member(&pool, t, eve, "admin").await;
    let c = fixture::seed_group_claim(&pool, eve, t, "a team finding, two frames").await;
    let open = fixture::seed_evidence(&pool, c, "observation").await;
    let hidden = fixture::seed_evidence(&pool, c, "reference").await;
    pin(&pool, hidden, eve).await;
    bba_on(&pool, c, validity, eve, open, 0.7).await;
    bba_on(&pool, c, binary, eve, hidden, 0.9).await;
    refold(&pool, &s, eve, c).await;
    let stale = cache(&pool, c).await;
    assert!(
        cache_frame(&pool, c).await == Some(binary) && stale.0.is_some_and(|p| p > 0.6),
        "PREMISE: binary_truth owns the team's fold of the pinned evidence ({stale:?})"
    );
    // `truth_value` as the mirroring writers leave it: a copy of that fold.
    copy_cache_into_truth(&pool, c).await;
    let stale_truth = truth(&pool, c).await.0;
    assert!(
        (stale_truth - 0.5).abs() > 0.1,
        "PREMISE: the copy carries the pinned evidence ({stale_truth})"
    );

    publicize(&pool, &s, eve, &[c]).await.expect("publicized");

    assert_eq!(tenancy(&pool, "evidence", hidden).await, group(t), "pinned");
    assert_eq!(
        tenancy(&pool, "evidence", open).await.0,
        "public",
        "PREMISE: the claim_validity input went public with the claim"
    );
    let served = served_cache(&pool, &s, carol, c).await;
    assert!(
        vacuous(&served),
        "a stranger must be served full ignorance once binary_truth (the cache owner) has no \
         input it may read; it was served {served:?}, the team's fold was {stale:?}"
    );
    assert_eq!(cache_frame(&pool, c).await, Some(binary), "owner unchanged");
    let (served_tv, _) = served_truth(&pool, &s, carol, c).await;
    assert!(
        (served_tv - 0.5).abs() < 1e-9,
        "the vacated cache's value (0.5) must replace the team's copy {stale_truth} in \
         truth_value; a stranger was served {served_tv}"
    );
}

/// Share: the private claim's `binary_truth` holds only an edge-factor BBA
/// carrying a home-private source claim's belief through a home edge; its
/// `claim_validity` input cites the claim's own evidence, which moves with it.
/// After the share the edge is not the team's to read, and the teammate is
/// served full ignorance, not the home fold that carries the source's belief.
#[sqlx::test(migrations = "../../migrations")]
async fn share_vacates_a_cache_whose_owner_frame_holds_only_a_home_edge_factor_bba(pool: PgPool) {
    let s = app_role(&pool).await;
    let (_, validity) = frames(&pool).await;
    let t = team(&pool, "team").await;
    let (alice, home) = fixture::seed_human_operator(&pool, "owner-alice").await;
    let (bob, _) = fixture::seed_agent_with_group(&pool, "owner-bob").await;
    add_member(&pool, t, alice, "writer").await;
    add_member(&pool, t, bob, "reader").await;
    let source = fixture::seed_group_claim(&pool, alice, home, "a home-private source").await;
    sqlx::query("UPDATE claims SET belief = 0.9, plausibility = 0.95 WHERE id = $1")
        .bind(source)
        .execute(&pool)
        .await
        .expect("the source's belief");
    let c = fixture::seed_group_claim(&pool, alice, home, "a private finding, two frames").await;
    let own = fixture::seed_evidence(&pool, c, "observation").await;
    bba_on(&pool, c, validity, alice, own, 0.7).await;
    let edge = fixture::seed_edge(&pool, source, c).await;
    let wired = auto_wire_ds_for_edge(
        &mut pool.acquire().await.expect("acquire"),
        &viewer(&pool, alice).await,
        edge,
        alice,
        source,
        c,
        "supports",
    )
    .await
    .expect("wire the edge");
    assert!(
        matches!(wired, EdgeFactorOutcome::Wired),
        "PREMISE: {wired:?}"
    );
    let (binary, _) = frames(&pool).await;
    refold(&pool, &s, alice, c).await;
    let stale = cache(&pool, c).await;
    assert!(
        cache_frame(&pool, c).await == Some(binary) && stale.0.is_some() && !vacuous(&stale),
        "PREMISE: binary_truth owns the home fold of the source's belief ({stale:?})"
    );

    share(&pool, &s, alice, &[c], t).await.expect("shared");

    assert_eq!(
        tenancy(&pool, "claims", c).await,
        group(t),
        "PREMISE: moved"
    );
    assert!(
        !reads_row(&pool, &s, bob, "edges", edge).await,
        "PREMISE: the teammate cannot read the home edge"
    );
    let served = served_cache(&pool, &s, bob, c).await;
    assert!(
        vacuous(&served),
        "the teammate must be served full ignorance once binary_truth (the cache owner) holds \
         only the home edge's BBA; it was served {served:?}, the home fold was {stale:?}"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// 0d9dfd24: truth_value follows the refold
// ─────────────────────────────────────────────────────────────────────────────

/// `agent` adds strongly refuting evidence to `claim` through MCP
/// `update_with_evidence`, which stores a BBA citing a new evidence row and
/// persists `truth_value` as a copy of the fold. The new evidence row's id.
async fn refute_through_mcp(pool: &PgPool, s: &AppRole, agent: Uuid, claim: Uuid) -> Uuid {
    let seed = evidence_of(pool, claim).await;
    update_with_evidence(
        &s.server,
        &viewer(pool, agent).await,
        UpdateWithEvidenceParams {
            submission_id: None,
            claim_id: claim.to_string(),
            canonical_name: None,
            step_index: None,
            evidence_data: format!("a refutation of {claim}"),
            evidence_type: "empirical".to_string(),
            supports: false,
            strength: 0.95,
            source_url: None,
            labels: vec![],
        },
        Some(&token(agent)),
    )
    .await
    .unwrap_or_else(|e| panic!("update_with_evidence on {claim}: {e:?}"));
    sqlx::query_scalar("SELECT id FROM evidence WHERE claim_id = $1 AND id <> $2")
        .bind(claim)
        .bind(seed)
        .fetch_one(pool)
        .await
        .expect("the refutation's evidence row")
}

/// `(truth_value, pignistic_prob)` as stored.
async fn truth(pool: &PgPool, claim: Uuid) -> (f64, Option<f64>) {
    sqlx::query_as("SELECT truth_value, pignistic_prob FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("truth")
}

/// `(truth_value, pignistic_prob)` as `agent` is served them, on its stamped
/// app-role connection.
async fn served_truth(pool: &PgPool, s: &AppRole, agent: Uuid, claim: Uuid) -> (f64, Option<f64>) {
    let v = viewer(pool, agent).await;
    let mut conn = s.scoped.acquire_as(&v).await.expect("stamped connection");
    sqlx::query_as("SELECT truth_value, pignistic_prob FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(&mut *conn)
        .await
        .unwrap_or_else(|e| panic!("{agent} reads the claim's truth value: {e}"))
}

/// The premise both tests share: `update_with_evidence` stored `truth_value`
/// as a copy of its fold, which took in the refuting BBA, so it differs from
/// `expected`, the control's refolded value (which never had that BBA).
fn assert_truth_premise(stale: (f64, Option<f64>), expected: f64) {
    let (t0, p0) = stale;
    assert!(
        p0.is_some_and(|p| (t0 - p).abs() < 1e-12),
        "PREMISE: update_with_evidence persisted truth_value as a copy of its fold \
         ({t0} vs {p0:?})"
    );
    assert!(
        (t0 - expected).abs() > 0.05,
        "PREMISE: the copy carries the refuting BBA ({t0}), so it differs from the control's \
         value ({expected})"
    );
}

/// Share: the private claim's `truth_value` was persisted from a fold that
/// took in a BBA citing evidence pinned at home. After the act the teammate is
/// served the truth value of a control claim that never had that BBA, the
/// refolded cache, and not the home copy.
#[sqlx::test(migrations = "../../migrations")]
async fn share_replaces_a_truth_value_copied_from_a_fold_of_evidence_left_at_home(pool: PgPool) {
    let s = app_role(&pool).await;
    let t = team(&pool, "team").await;
    let (alice, home) = fixture::seed_human_operator(&pool, "truth-alice").await;
    let (bob, _) = fixture::seed_agent_with_group(&pool, "truth-bob").await;
    add_member(&pool, t, alice, "writer").await;
    add_member(&pool, t, bob, "reader").await;
    let c = write(
        &pool,
        &s,
        alice,
        "a private finding, refuted at home",
        "private",
        None,
    )
    .await;
    let control = write(&pool, &s, alice, "the same finding, team", "team", Some(t)).await;
    let hidden = refute_through_mcp(&pool, &s, alice, c).await;
    pin(&pool, hidden, alice).await;
    refold(&pool, &s, alice, control).await;
    let expected = cache(&pool, control)
        .await
        .0
        .expect("PREMISE: the control has a cache");
    let stale = truth(&pool, c).await;
    assert_truth_premise(stale, expected);

    share(&pool, &s, alice, &[c], t).await.expect("shared");

    assert_eq!(
        tenancy(&pool, "evidence", hidden).await,
        group(home),
        "pinned"
    );
    let (served, betp) = served_truth(&pool, &s, bob, c).await;
    assert!(
        (served - expected).abs() < 1e-9,
        "the teammate is served truth_value {served}, which must be the team-readable value \
         {expected} (the control's), not the home copy {}",
        stale.0
    );
    assert!(
        betp.is_some_and(|p| (p - served).abs() < 1e-12),
        "truth_value {served} is the refolded cache {betp:?}"
    );
}

/// Publicize: the team claim's `truth_value` was persisted from a fold that
/// took in a BBA citing evidence pinned in the team. After the act a stranger
/// is served the truth value of a public control claim that never had that
/// BBA, not the team's copy.
#[sqlx::test(migrations = "../../migrations")]
async fn publicize_replaces_a_truth_value_copied_from_a_fold_of_evidence_left_behind(pool: PgPool) {
    let s = app_role(&pool).await;
    let t = team(&pool, "team").await;
    let (eve, _) = fixture::seed_human_operator(&pool, "truth-admin").await;
    let (carol, _) = fixture::seed_agent_with_group(&pool, "truth-stranger").await;
    add_member(&pool, t, eve, "admin").await;
    let c = write(
        &pool,
        &s,
        eve,
        "a team finding, refuted in the team",
        "team",
        Some(t),
    )
    .await;
    let control = write(&pool, &s, eve, "the same finding, public", "public", None).await;
    let hidden = refute_through_mcp(&pool, &s, eve, c).await;
    pin(&pool, hidden, eve).await;
    refold(&pool, &s, eve, control).await;
    let expected = cache(&pool, control)
        .await
        .0
        .expect("PREMISE: the control has a cache");
    let stale = truth(&pool, c).await;
    assert_truth_premise(stale, expected);

    publicize(&pool, &s, eve, &[c]).await.expect("publicized");

    assert_eq!(tenancy(&pool, "evidence", hidden).await, group(t), "pinned");
    let (served, betp) = served_truth(&pool, &s, carol, c).await;
    assert!(
        (served - expected).abs() < 1e-9,
        "a stranger is served truth_value {served}, which must be the public value {expected} \
         (the control's), not the team's copy {}",
        stale.0
    );
    assert!(
        betp.is_some_and(|p| (p - served).abs() < 1e-12),
        "truth_value {served} is the refolded cache {betp:?}"
    );
}

/// An in-force `parent -decomposes_to-> child` edge: `parent` becomes a
/// non-procedural compound, which has no cache-owner frame.
async fn decompose(pool: &PgPool, parent: Uuid, child: Uuid) {
    sqlx::query(
        "INSERT INTO edges (id, source_id, source_type, target_id, target_type, relationship, \
                            valid_from) \
         VALUES (gen_random_uuid(), $1, 'claim', $2, 'claim', 'decomposes_to', \
                 now() - interval '1 day')",
    )
    .bind(parent)
    .bind(child)
    .execute(pool)
    .await
    .expect("decomposes_to");
}

/// The premise of the compound tests: `update_with_evidence` wrote the
/// compound's cache as a fold that took in the refuting BBA, and copied it
/// into `truth_value`, so neither is full ignorance.
fn assert_compound_premise(stale: (f64, Option<f64>)) {
    let (t0, p0) = stale;
    assert!(
        p0.is_some_and(|p| (t0 - p).abs() < 1e-12),
        "PREMISE: update_with_evidence persisted the compound's truth_value as a copy of its \
         fold ({t0} vs {p0:?})"
    );
    assert!(
        (t0 - 0.5).abs() > 0.05,
        "PREMISE: the fold took in the refuting BBA ({t0}), so it is not full ignorance"
    );
}

/// Publicize a non-procedural compound (no cache-owner frame), whose cache
/// and `truth_value` `update_with_evidence` wrote as a fold that took in a
/// BBA citing evidence pinned in the team. After the act a stranger is served
/// the vacated cache (full ignorance) and a `truth_value` of 0.5, not the
/// team's fold: no fold is written to a compound's cache.
#[sqlx::test(migrations = "../../migrations")]
async fn publicize_vacates_a_compounds_cache_and_truth_value_folded_from_evidence_left_behind(
    pool: PgPool,
) {
    let s = app_role(&pool).await;
    let t = team(&pool, "team").await;
    let (eve, _) = fixture::seed_human_operator(&pool, "cmp-admin").await;
    let (carol, _) = fixture::seed_agent_with_group(&pool, "cmp-stranger").await;
    add_member(&pool, t, eve, "admin").await;
    let c = write(
        &pool,
        &s,
        eve,
        "a team compound, refuted in the team",
        "team",
        Some(t),
    )
    .await;
    let part = write(&pool, &s, eve, "one part of it", "team", Some(t)).await;
    decompose(&pool, c, part).await;
    let hidden = refute_through_mcp(&pool, &s, eve, c).await;
    pin(&pool, hidden, eve).await;
    let stale = truth(&pool, c).await;
    assert_compound_premise(stale);

    publicize(&pool, &s, eve, &[c]).await.expect("publicized");

    assert_eq!(tenancy(&pool, "evidence", hidden).await, group(t), "pinned");
    let served = served_cache(&pool, &s, carol, c).await;
    assert!(
        vacuous(&served),
        "a stranger is served the compound's vacated cache, not the team's fold; read {served:?}"
    );
    let (truth_served, _) = served_truth(&pool, &s, carol, c).await;
    assert!(
        (truth_served - 0.5).abs() < 1e-12,
        "a stranger is served the compound's truth_value {truth_served}, which must be 0.5, \
         not the team's copy {}",
        stale.0
    );
}

/// Share a non-procedural compound: as the publicize case, with the
/// refuting evidence pinned at home and a teammate as the new reader.
#[sqlx::test(migrations = "../../migrations")]
async fn share_vacates_a_compounds_cache_and_truth_value_folded_from_evidence_left_at_home(
    pool: PgPool,
) {
    let s = app_role(&pool).await;
    let t = team(&pool, "team").await;
    let (alice, home) = fixture::seed_human_operator(&pool, "cmp-alice").await;
    let (bob, _) = fixture::seed_agent_with_group(&pool, "cmp-bob").await;
    add_member(&pool, t, alice, "writer").await;
    add_member(&pool, t, bob, "reader").await;
    let c = write(
        &pool,
        &s,
        alice,
        "a private compound, refuted at home",
        "private",
        None,
    )
    .await;
    let part = write(&pool, &s, alice, "one part of it", "private", None).await;
    decompose(&pool, c, part).await;
    let hidden = refute_through_mcp(&pool, &s, alice, c).await;
    pin(&pool, hidden, alice).await;
    let stale = truth(&pool, c).await;
    assert_compound_premise(stale);

    share(&pool, &s, alice, &[c], t).await.expect("shared");

    assert_eq!(
        tenancy(&pool, "evidence", hidden).await,
        group(home),
        "pinned"
    );
    let served = served_cache(&pool, &s, bob, c).await;
    assert!(
        vacuous(&served),
        "the teammate is served the compound's vacated cache, not the home fold; read {served:?}"
    );
    let (truth_served, _) = served_truth(&pool, &s, bob, c).await;
    assert!(
        (truth_served - 0.5).abs() < 1e-12,
        "the teammate is served the compound's truth_value {truth_served}, which must be 0.5, \
         not the home copy {}",
        stale.0
    );
}

/// The vacate's guard: a compound whose cache was folded BEFORE its one
/// inadmissible input was stored cannot carry that input, so publicizing it
/// keeps the cache and `truth_value` (a fold of evidence that goes public with
/// it). Without the guard the act would erase an admissible value.
#[sqlx::test(migrations = "../../migrations")]
async fn publicize_keeps_a_compounds_cache_folded_before_its_hidden_input_was_stored(pool: PgPool) {
    let s = app_role(&pool).await;
    let (binary, _) = frames(&pool).await;
    let t = team(&pool, "team").await;
    let (eve, _) = fixture::seed_human_operator(&pool, "cmp-keep-admin").await;
    let (carol, _) = fixture::seed_agent_with_group(&pool, "cmp-keep-stranger").await;
    add_member(&pool, t, eve, "admin").await;
    let c = write(
        &pool,
        &s,
        eve,
        "a team compound, refuted in the open",
        "team",
        Some(t),
    )
    .await;
    let part = write(&pool, &s, eve, "one part of it", "team", Some(t)).await;
    decompose(&pool, c, part).await;
    let open = refute_through_mcp(&pool, &s, eve, c).await;
    let before = truth(&pool, c).await;
    assert_compound_premise(before);
    let folded = cache(&pool, c).await;
    let late = fixture::seed_evidence(&pool, c, "reference").await;
    pin(&pool, late, eve).await;
    bba_on(&pool, c, binary, eve, late, 0.9).await;
    assert_eq!(
        cache(&pool, c).await,
        folded,
        "PREMISE: storing the late BBA did not refold the compound's cache"
    );

    publicize(&pool, &s, eve, &[c]).await.expect("publicized");

    assert_eq!(tenancy(&pool, "evidence", open).await.0, "public", "moved");
    assert_eq!(tenancy(&pool, "evidence", late).await, group(t), "pinned");
    let served = served_cache(&pool, &s, carol, c).await;
    assert!(
        same(&served, &folded),
        "the compound's cache, folded before the pinned BBA existed, is kept {folded:?}; \
         read {served:?}"
    );
    let (truth_served, _) = served_truth(&pool, &s, carol, c).await;
    assert!(
        (truth_served - before.0).abs() < 1e-12,
        "the compound's truth_value is kept at {}; read {truth_served}",
        before.0
    );
}

/// `agent` is served full ignorance and a `truth_value` of 0.5.
async fn assert_vacated_for(pool: &PgPool, s: &AppRole, agent: Uuid, claim: Uuid) {
    let served = served_cache(pool, s, agent, claim).await;
    assert!(vacuous(&served), "a stranger is served {served:?}");
    let (truth_served, _) = served_truth(pool, s, agent, claim).await;
    assert!((truth_served - 0.5).abs() < 1e-12, "read {truth_served}");
}

/// A team compound whose cache folded a team source that was then retired: the
/// source's BBA is gone and the cascade kept the cache. The app role, the
/// team's admin, a stranger, and the compound.
async fn compound_outliving_its_source(pool: &PgPool) -> (AppRole, Uuid, Uuid, Uuid) {
    let s = app_role(pool).await;
    let t = team(pool, "team").await;
    let (eve, _) = fixture::seed_human_operator(pool, "cmp-gone-admin").await;
    let (carol, _) = fixture::seed_agent_with_group(pool, "cmp-gone-stranger").await;
    add_member(pool, t, eve, "admin").await;
    let c = write(pool, &s, eve, "a compound with a source", "team", Some(t)).await;
    let part = write(pool, &s, eve, "one part of it", "team", Some(t)).await;
    decompose(pool, c, part).await;
    let own = write(pool, &s, eve, "a source of its own", "team", Some(t)).await;
    wire_refutation(pool, own, eve, c).await;
    support_through_mcp(pool, &s, eve, c).await;
    let folded = cache(pool, c).await;

    sqlx::query("UPDATE claims SET is_current = false WHERE id = $1")
        .bind(own)
        .execute(pool)
        .await
        .expect("retire the source");
    let (_scoped, bypass) = fixture::bypass(pool).await;
    let report = epigraph_engine::retraction_cascade::cascade_after_retraction(
        &mut pool.acquire().await.expect("acquire"),
        &bypass,
        own,
    )
    .await;
    assert!(
        report.invalidated_bbas == 1 && report.unchanged == vec![c],
        "PREMISE: the source's BBA is gone and the compound's cache is kept: {report:?}"
    );
    assert_eq!(cache(pool, c).await, folded, "PREMISE");

    (s, eve, carol, c)
}

/// A private compound's cache folded a private source that is since retired:
/// its BBA is gone and the compound's cache was kept. Published, the compound
/// serves full ignorance, whether or not a row it must not show is still there.
#[sqlx::test(migrations = "../../migrations")]
async fn publicize_vacates_a_compounds_cache_that_folded_a_since_retired_source(pool: PgPool) {
    let (s, eve, carol, c) = compound_outliving_its_source(&pool).await;

    publicize(&pool, &s, eve, &[c]).await.expect("publicized");

    assert_vacated_for(&pool, &s, carol, c).await;
}

/// The same once the claim is no compound any more and holds no BBA.
#[sqlx::test(migrations = "../../migrations")]
async fn publicize_vacates_a_former_compounds_kept_cache(pool: PgPool) {
    publicize_a_former_compound(&pool, false, false).await;
}

/// The same with one BBA on the owner frame, stored after the cache was
/// written, that does not go public with the claim.
#[sqlx::test(migrations = "../../migrations")]
async fn publicize_vacates_a_former_compounds_cache_older_than_its_only_input(pool: PgPool) {
    publicize_a_former_compound(&pool, true, false).await;
}

/// The same again for a claim that was then retired.
#[sqlx::test(migrations = "../../migrations")]
async fn publicize_vacates_a_retired_claims_cache_older_than_its_only_input(pool: PgPool) {
    publicize_a_former_compound(&pool, true, true).await;
}

/// [`compound_outliving_its_source`], its parts and its BBAs then gone; with a
/// late input the public may not read, retired, or neither. Published, it
/// serves full ignorance.
async fn publicize_a_former_compound(pool: &PgPool, late_input: bool, retired: bool) {
    let (binary, _) = frames(pool).await;
    let (s, eve, carol, c) = compound_outliving_its_source(pool).await;
    let kept = cache(pool, c).await;
    for sql in [
        "UPDATE edges SET valid_to = now() WHERE source_id = $1 \
            AND relationship = 'decomposes_to'",
        "DELETE FROM mass_functions WHERE claim_id = $1",
    ] {
        sqlx::query(sql).bind(c).execute(pool).await.expect(sql);
    }
    if late_input {
        let late = fixture::seed_evidence(pool, c, "reference").await;
        pin(pool, late, eve).await;
        bba_on(pool, c, binary, eve, late, 0.9).await;
    }
    if retired {
        sqlx::query("UPDATE claims SET is_current = false WHERE id = $1")
            .bind(c)
            .execute(pool)
            .await
            .expect("retire the claim");
    }
    assert_eq!(cache(pool, c).await, kept, "PREMISE: still kept");

    publicize(pool, &s, eve, &[c]).await.expect("publicized");

    assert_vacated_for(pool, &s, carol, c).await;
}

/// A compound whose cache is the fold of what goes public with it keeps the
/// cache, and `truth_value` follows it, whatever another writer had left there.
#[sqlx::test(migrations = "../../migrations")]
async fn publicize_brings_truth_value_into_line_with_a_kept_cache(pool: PgPool) {
    let s = app_role(&pool).await;
    let t = team(&pool, "team").await;
    let (eve, _) = fixture::seed_human_operator(&pool, "cmp-line-admin").await;
    let (carol, _) = fixture::seed_agent_with_group(&pool, "cmp-line-stranger").await;
    add_member(&pool, t, eve, "admin").await;
    let c = write(&pool, &s, eve, "a compound in the open", "team", Some(t)).await;
    let part = write(&pool, &s, eve, "one part of it", "team", Some(t)).await;
    decompose(&pool, c, part).await;
    support_through_mcp(&pool, &s, eve, c).await;
    let folded = cache(&pool, c).await;
    sqlx::query("UPDATE claims SET truth_value = 0.11 WHERE id = $1")
        .bind(c)
        .execute(&pool)
        .await
        .expect("a value that is not the cache's");

    publicize(&pool, &s, eve, &[c]).await.expect("publicized");

    let served = served_cache(&pool, &s, carol, c).await;
    assert!(same(&served, &folded), "kept {folded:?}; read {served:?}");
    let (truth_served, betp) = served_truth(&pool, &s, carol, c).await;
    assert!(
        betp.is_some_and(|p| (p - truth_served).abs() < 1e-12),
        "truth_value {truth_served} against the cache's {betp:?}"
    );
}

/// An input beside an ingest template, as the act's caller finds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Beside {
    Retracted,
    HiddenFromTheCaller,
    InadmissibleOnTheOwnerFrame,
}

/// Leave `claim` with one ingest template row and the cache that is its fold.
async fn template_cache(pool: &PgPool, claim: Uuid, agent: Uuid) -> Cache {
    let frame: Uuid = sqlx::query_scalar(
        "INSERT INTO frames (name, hypotheses) \
         VALUES ('research_validity', ARRAY['supported', 'unsupported']) \
         ON CONFLICT (name) DO UPDATE SET name = EXCLUDED.name RETURNING id",
    )
    .fetch_one(pool)
    .await
    .expect("the template's frame");
    let masses = serde_json::json!({"0": 0.1, "0,1": 0.9});
    MassFunctionRepository::store(
        pool,
        claim,
        frame,
        Some(agent),
        &masses,
        None,
        None,
        None,
        "unknown",
        None,
    )
    .await
    .expect("the template row");
    sqlx::query(
        "UPDATE mass_functions SET source_strength = 0.3 WHERE claim_id = $1 AND frame_id = $2",
    )
    .bind(claim)
    .bind(frame)
    .execute(pool)
    .await
    .expect("the template's strength");
    let (_scoped, bypass) = fixture::bypass(pool).await;
    let fold = epigraph_engine::edge_factor::preview_claim_belief_on_frame(
        &mut pool.acquire().await.expect("acquire"),
        &bypass,
        claim,
        frame,
    )
    .await
    .expect("preview")
    .expect("a fold");
    sqlx::query(
        "UPDATE claims SET belief = $2, plausibility = $3, pignistic_prob = $4, \
                mass_on_empty = $5, mass_on_missing = $6, open_world_mass = $7, \
                classification = $8, belief_frame_id = $9 WHERE id = $1",
    )
    .bind(claim)
    .bind(fold.belief)
    .bind(fold.plausibility)
    .bind(fold.pignistic_prob)
    .bind(fold.conflict_k)
    .bind(fold.missing_mass)
    .bind(fold.open_world_mass)
    .bind(&fold.classification)
    .bind(frame)
    .execute(pool)
    .await
    .expect("the template's cache");
    cache(pool, claim).await
}

/// Take away the BBAs the submit wrote.
async fn drop_bbas(pool: &PgPool, claim: Uuid) {
    sqlx::query("DELETE FROM mass_functions WHERE claim_id = $1")
        .bind(claim)
        .execute(pool)
        .await
        .expect("drop the submit's BBAs");
}

/// A template's cache stays, and `truth_value` takes it, when the claim also
/// has an input that is retracted, that the caller cannot read, or that sits
/// on the owner frame and stays behind.
#[sqlx::test(migrations = "../../migrations")]
async fn publicize_gives_truth_value_the_templates_cache_beside_another_input(pool: PgPool) {
    const COPIED: f64 = 0.17;
    let s = app_role(&pool).await;
    let t = team(&pool, "team").await;
    let other = team(&pool, "another team").await;
    let (eve, _) = fixture::seed_human_operator(&pool, "tpl-admin").await;
    let (mate, _) = fixture::seed_human_operator(&pool, "tpl-mate").await;
    let (carol, _) = fixture::seed_agent_with_group(&pool, "tpl-stranger").await;
    add_member(&pool, t, eve, "admin").await;
    add_member(&pool, other, mate, "admin").await;
    let mut wrong = Vec::new();
    for beside in [
        Beside::Retracted,
        Beside::HiddenFromTheCaller,
        Beside::InadmissibleOnTheOwnerFrame,
    ] {
        let hidden = beside == Beside::HiddenFromTheCaller;
        let c = write(&pool, &s, eve, &format!("{beside:?}"), "team", Some(t)).await;
        drop_bbas(&pool, c).await;
        let (by, home) = if hidden { (mate, other) } else { (eve, t) };
        let source = format!("the source of {beside:?}");
        let source = write(&pool, &s, by, &source, "team", Some(home)).await;
        wire_refutation(&pool, source, by, c).await;
        let row: Uuid = sqlx::query_scalar(
            "UPDATE mass_functions SET visibility = 'group', owner_group_id = $2 \
              WHERE claim_id = $1 RETURNING id",
        )
        .bind(c)
        .bind(home)
        .fetch_one(&pool)
        .await
        .expect("the edge's BBA, owned by its source's team");
        let mut tx = s
            .scoped
            .begin_as(&viewer(&pool, eve).await)
            .await
            .expect("the admin's own");
        if beside == Beside::Retracted {
            MassFunctionRepository::retract_conn(&mut tx, row, "fixture", None)
                .await
                .expect("retract");
        }
        let live: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM mass_functions WHERE claim_id = $1 AND retracted_at IS NULL",
        )
        .bind(c)
        .fetch_one(&mut *tx)
        .await
        .expect("count");
        tx.commit().await.expect("commit");
        assert_eq!(
            live,
            i64::from(beside == Beside::InadmissibleOnTheOwnerFrame),
            "PREMISE: the live inputs the caller reads, {beside:?}"
        );
        let kept = template_cache(&pool, c, eve).await;
        sqlx::query("UPDATE claims SET truth_value = $2 WHERE id = $1")
            .bind(c)
            .bind(COPIED)
            .execute(&pool)
            .await
            .expect("a copy of the input's fold");

        publicize(&pool, &s, eve, &[c]).await.expect("publicized");

        let served = served_cache(&pool, &s, carol, c).await;
        assert!(
            same(&served, &kept),
            "{beside:?}: {kept:?}, read {served:?}"
        );
        let (truth_served, betp) = served_truth(&pool, &s, carol, c).await;
        if betp.is_none_or(|p| (p - truth_served).abs() > 1e-12) {
            wrong.push((beside, truth_served, betp));
        }
    }
    assert!(wrong.is_empty(), "truth_value beside the cache: {wrong:?}");
}

/// An authored `truth_value` on a claim that has no cache survives the act:
/// there is no fold to put in its place.
#[sqlx::test(migrations = "../../migrations")]
async fn publicize_keeps_an_authored_truth_value_where_there_is_no_cache(pool: PgPool) {
    let s = app_role(&pool).await;
    let t = team(&pool, "team").await;
    let (eve, _) = fixture::seed_human_operator(&pool, "authored-admin").await;
    let (carol, _) = fixture::seed_agent_with_group(&pool, "authored-stranger").await;
    add_member(&pool, t, eve, "admin").await;
    let c = write(&pool, &s, eve, "an authored confidence", "team", Some(t)).await;
    drop_bbas(&pool, c).await;
    sqlx::query(
        "UPDATE claims SET truth_value = 0.83, belief = NULL, plausibility = NULL, \
                pignistic_prob = NULL, belief_frame_id = NULL \
          WHERE id = $1",
    )
    .bind(c)
    .execute(&pool)
    .await
    .expect("no cache");

    publicize(&pool, &s, eve, &[c]).await.expect("publicized");

    let served = served_truth(&pool, &s, carol, c).await;
    assert_eq!(served, (0.83, None));
}

/// The same for a compound that was marked a duplicate: retired, no longer a
/// compound, its cache kept for the un-mark. Published, it serves full
/// ignorance.
#[sqlx::test(migrations = "../../migrations")]
async fn publicize_vacates_a_retired_duplicates_kept_compound_cache(pool: PgPool) {
    let s = app_role(&pool).await;
    let t = team(&pool, "team").await;
    let (eve, _) = fixture::seed_human_operator(&pool, "cmp-dup-admin").await;
    let (carol, _) = fixture::seed_agent_with_group(&pool, "cmp-dup-stranger").await;
    add_member(&pool, t, eve, "admin").await;
    let c = write(&pool, &s, eve, "a compound, merged away", "team", Some(t)).await;
    let part = write(&pool, &s, eve, "one part of it", "team", Some(t)).await;
    decompose(&pool, c, part).await;
    let own = write(&pool, &s, eve, "a source of its own", "team", Some(t)).await;
    wire_refutation(&pool, own, eve, c).await;
    support_through_mcp(&pool, &s, eve, c).await;
    let kept = cache(&pool, c).await;
    // By another agent, so that no BBA of the duplicate stays on it.
    let (mate, _) = fixture::seed_human_operator(&pool, "cmp-dup-mate").await;
    add_member(&pool, t, mate, "admin").await;
    let canonical = write(&pool, &s, mate, "the claim it repeats", "team", Some(t)).await;
    let (_scoped, bypass) = fixture::bypass(&pool).await;
    epigraph_engine::retraction_cascade::mark_duplicate_with_cascade(
        &mut pool.acquire().await.expect("acquire"),
        &bypass,
        c,
        canonical,
    )
    .await
    .expect("mark");
    assert_eq!(cache(&pool, c).await, kept, "PREMISE: the mark keeps it");
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM mass_functions WHERE claim_id = $1")
        .bind(c)
        .fetch_one(&pool)
        .await
        .expect("count BBAs");
    assert_eq!(left, 0, "PREMISE: its BBAs went to the canonical");

    publicize(&pool, &s, eve, &[c]).await.expect("publicized");

    let served = served_cache(&pool, &s, carol, c).await;
    assert!(vacuous(&served), "a stranger is served {served:?}");
}

/// An in-force `source -refutes-> claim` edge and its BBA.
async fn wire_refutation(pool: &PgPool, source: Uuid, agent: Uuid, claim: Uuid) {
    wire(pool, source, agent, claim, "refutes").await;
}

/// Write an edge of `relationship` from `source` to `claim`, stated by `agent`,
/// and its BBA; the edge. A publish opens a link for its publisher or for who
/// stated it (migration 546), so an edge names its writer here as a served one does.
async fn wire(pool: &PgPool, source: Uuid, agent: Uuid, claim: Uuid, relationship: &str) -> Uuid {
    let edge: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', $3) RETURNING id",
    )
    .bind(source)
    .bind(claim)
    .bind(relationship)
    .fetch_one(pool)
    .await
    .expect("refutes");
    let named = sqlx::query(
        "UPDATE edges SET writer_group_id = g.id FROM groups g \
          WHERE edges.id = $1 AND g.kind = 'personal' AND g.created_by_agent_id = $2",
    )
    .bind(edge)
    .bind(agent)
    .execute(pool)
    .await
    .expect("the writer of the edge");
    assert_eq!(named.rows_affected(), 1, "PREMISE: a personal group");
    let (_scoped, bypass) = fixture::bypass(pool).await;
    let wired = epigraph_engine::edge_factor::auto_wire_ds_for_edge(
        &mut pool.acquire().await.expect("acquire"),
        &bypass,
        edge,
        agent,
        source,
        claim,
        relationship,
    )
    .await
    .expect("wire");
    assert_eq!(
        wired,
        epigraph_engine::edge_factor::EdgeFactorOutcome::Wired,
        "PREMISE"
    );
    edge
}

/// `agent` adds supporting evidence through MCP `update_with_evidence`, which
/// writes the claim's cache as a fold of all its BBAs.
async fn support_through_mcp(pool: &PgPool, s: &AppRole, agent: Uuid, claim: Uuid) {
    support_with(pool, s, agent, claim, "an observation").await;
}

/// [`support_through_mcp`] with evidence of its own words.
async fn support_with(pool: &PgPool, s: &AppRole, agent: Uuid, claim: Uuid, what: &str) {
    let before = cache(pool, claim).await;
    update_with_evidence(
        &s.server,
        &viewer(pool, agent).await,
        UpdateWithEvidenceParams {
            submission_id: None,
            claim_id: claim.to_string(),
            canonical_name: None,
            step_index: None,
            evidence_data: format!("{what} for {claim}"),
            evidence_type: "empirical".to_string(),
            supports: true,
            strength: 0.8,
            source_url: None,
            labels: vec![],
        },
        Some(&token(agent)),
    )
    .await
    .unwrap_or_else(|e| panic!("update_with_evidence on {claim}: {e:?}"));
    assert_ne!(before, cache(pool, claim).await, "PREMISE: a fold wrote it");
}

/// Set `truth_value` to the claim's cached BetP, as the mirroring writers
/// (`submit_claim`, `update_with_evidence`) persist it.
async fn copy_cache_into_truth(pool: &PgPool, claim: Uuid) {
    sqlx::query(
        "UPDATE claims SET truth_value = LEAST(GREATEST(pignistic_prob, 0.0), 1.0) \
          WHERE id = $1 AND pignistic_prob IS NOT NULL",
    )
    .bind(claim)
    .execute(pool)
    .await
    .expect("copy the cache into truth_value");
}

/// Make `claim` a legacy flat workflow claim (the `workflow` label, which
/// `report_workflow_outcome`'s flat path and `find_workflow` key on).
async fn label_workflow(pool: &PgPool, claim: Uuid) {
    sqlx::query("UPDATE claims SET labels = array_append(labels, 'workflow') WHERE id = $1")
        .bind(claim)
        .execute(pool)
        .await
        .expect("label the workflow claim");
}

/// Publicize a flat workflow claim: `report_workflow_outcome` persisted its
/// `truth_value` as a copy of a fold that took in a failed run's outcome BBA,
/// whose evidence stays in the team (pinned). After the act a stranger is
/// served the value of a public control workflow that never had that report,
/// not the team's copy, which `find_workflow` would filter and rank on.
#[sqlx::test(migrations = "../../migrations")]
async fn publicize_replaces_a_workflow_truth_value_copied_from_an_outcome_left_behind(
    pool: PgPool,
) {
    let s = app_role(&pool).await;
    let t = team(&pool, "team").await;
    let (eve, _) = fixture::seed_human_operator(&pool, "wf-admin").await;
    let (carol, _) = fixture::seed_agent_with_group(&pool, "wf-stranger").await;
    add_member(&pool, t, eve, "admin").await;
    let c = write(
        &pool,
        &s,
        eve,
        "a team workflow: run the check",
        "team",
        Some(t),
    )
    .await;
    let control = write(&pool, &s, eve, "the same workflow, public", "public", None).await;
    label_workflow(&pool, c).await;
    label_workflow(&pool, control).await;
    let seed = evidence_of(&pool, c).await;
    report_workflow_outcome(
        &s.server,
        &viewer(&pool, eve).await,
        ReportWorkflowOutcomeParams {
            metrics: None,
            workflow_id: c.to_string(),
            success: false,
            execution_log: vec![StepExecution {
                step_index: 0,
                planned: "run the check".to_string(),
                actual: "the check failed".to_string(),
                deviated: false,
                deviation_reason: None,
            }],
            outcome_details: "a team-internal failure".to_string(),
            quality: Some(0.95),
            goal_text: None,
            idempotency_key: None,
            index_outcome: false,
        },
        Some(&token(eve)),
    )
    .await
    .unwrap_or_else(|e| panic!("report_workflow_outcome on {c}: {e:?}"));
    let outcome: Uuid =
        sqlx::query_scalar("SELECT id FROM evidence WHERE claim_id = $1 AND id <> $2")
            .bind(c)
            .bind(seed)
            .fetch_one(&pool)
            .await
            .expect("the outcome's evidence row");
    pin(&pool, outcome, eve).await;
    refold(&pool, &s, eve, control).await;
    let expected = cache(&pool, control)
        .await
        .0
        .expect("PREMISE: the control has a cache");
    let stale = truth(&pool, c).await;
    assert_truth_premise(stale, expected);

    publicize(&pool, &s, eve, &[c]).await.expect("publicized");

    assert_eq!(
        tenancy(&pool, "evidence", outcome).await,
        group(t),
        "pinned"
    );
    let (served, betp) = served_truth(&pool, &s, carol, c).await;
    assert!(
        (served - expected).abs() < 1e-9,
        "a stranger is served the workflow's truth_value {served}, which must be the public \
         value {expected} (the control's), not the team's copy {}",
        stale.0
    );
    assert!(
        betp.is_some_and(|p| (p - served).abs() < 1e-12),
        "truth_value {served} is the refolded cache {betp:?}"
    );
}

/// `x` supports `y` and belongs, public, to a team that neither the person who stated
/// the link nor the one who publishes `y` writes for. The link stays private then, and
/// the readers `y` gains are not served what it gives `y`: they see the number of `y`'s
/// own evidence, 1 - 0.4 / 2, and not 1 - 0.4 * (1 - 0.56 * 0.6) / 2.
#[sqlx::test(migrations = "../../migrations")]
async fn a_publish_leaves_out_a_link_the_team_its_source_moved_to_did_not_state(pool: PgPool) {
    const OWN: f64 = 0.6;
    let s = app_role(&pool).await;
    let theirs = team(&pool, "another team").await;
    let (eve, eves) = fixture::seed_human_operator(&pool, "link-author").await;
    let (dora, _) = fixture::seed_human_operator(&pool, "publisher").await;
    let (carol, _) = fixture::seed_agent_with_group(&pool, "stranger").await;
    let (binary, _) = frames(&pool).await;
    // Left with the link's author, and moved to the other team by an operator.
    for (moved, counts) in [(false, true), (true, false)] {
        let x = write(&pool, &s, eve, &format!("x {moved}"), "public", None).await;
        let y = write(&pool, &s, dora, &format!("y {moved}"), "private", None).await;
        for (claim, author) in [(x, eve), (y, dora)] {
            drop_bbas(&pool, claim).await;
            let ev = fixture::seed_evidence(&pool, claim, "testimony").await;
            bba_on(&pool, claim, binary, author, ev, OWN).await;
            refold(&pool, &s, author, claim).await;
        }
        let link = wire(&pool, x, eve, y, "supports").await;
        sqlx::query("UPDATE edges SET writer_group_id = $2 WHERE id = $1")
            .bind(link)
            .bind(eves)
            .execute(&pool)
            .await
            .expect("stated by eve");
        assert_eq!(tenancy(&pool, "edges", link).await.0, "group", "PREMISE");
        if moved {
            sqlx::query("UPDATE claims SET owner_group_id = $2 WHERE id = $1")
                .bind(x)
                .bind(theirs)
                .execute(&pool)
                .await
                .expect("the operator's move");
        }
        let holds = if moved { theirs } else { eves };
        let now = tenancy(&pool, "claims", x).await;
        assert_eq!(now, ("public".to_string(), holds), "PREMISE");

        publicize(&pool, &s, dora, &[y]).await.expect("public");
        let shown = served_cache(&pool, &s, carol, y).await.0.expect("BetP");
        let left = if counts { 1.0 - 0.56 * OWN } else { 1.0 };
        let want = 1.0 - (1.0 - OWN) * left / 2.0;
        assert_eq!(
            reads_row(&pool, &s, carol, "edges", link).await,
            counts,
            "moved: {moved}, the link"
        );
        assert!((shown - want).abs() < 1e-9, "moved: {moved}, {shown}");
    }
}

/// Publicize a claim at the deprecation marker that is still current, as
/// `delete_step` left a soft-deleted step before migration 364 (which keeps
/// such rows at 0.05; `delete_step` now retires the membership edge instead):
/// its cache is refolded, but its `truth_value` stays 0.05, so the act does
/// not revive it.
#[sqlx::test(migrations = "../../migrations")]
async fn publicize_keeps_a_current_claim_at_the_deprecation_marker(pool: PgPool) {
    let s = app_role(&pool).await;
    let t = team(&pool, "team").await;
    let (eve, _) = fixture::seed_human_operator(&pool, "marker-admin").await;
    let (carol, _) = fixture::seed_agent_with_group(&pool, "marker-stranger").await;
    add_member(&pool, t, eve, "admin").await;
    let c = write(&pool, &s, eve, "a soft-deleted team step", "team", Some(t)).await;
    let hidden = refute_through_mcp(&pool, &s, eve, c).await;
    pin(&pool, hidden, eve).await;
    let stale = cache(&pool, c).await;
    // The pre-364 `delete_step` write: the marker, and the claim stays current.
    sqlx::query("UPDATE claims SET truth_value = 0.05 WHERE id = $1")
        .bind(c)
        .execute(&pool)
        .await
        .expect("soft delete");

    publicize(&pool, &s, eve, &[c]).await.expect("publicized");

    let (served, betp) = served_truth(&pool, &s, carol, c).await;
    assert!(
        betp.is_some_and(|p| stale.0.is_some_and(|q| (p - q).abs() > 0.05)),
        "PREMISE: the act refolded the cache ({:?} -> {betp:?})",
        stale.0
    );
    let current: bool = sqlx::query_scalar("SELECT is_current FROM claims WHERE id = $1")
        .bind(c)
        .fetch_one(&pool)
        .await
        .expect("is_current");
    assert!(current, "PREMISE: the soft-deleted step is still current");
    assert!(
        (served - 0.05).abs() < 1e-9,
        "the deprecation marker must survive the act; a stranger was served {served}"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// 4d8df0cf: the moved claim's scoped rows, written afresh
// ─────────────────────────────────────────────────────────────────────────────

/// A stale scoped row of `claim` on `frame` (values no fold produces here).
async fn stale_scoped_row(pool: &PgPool, claim: Uuid, frame: Uuid, scope: &str, id: Option<Uuid>) {
    sqlx::query(
        "INSERT INTO ds_combined_beliefs (frame_id, claim_id, scope_type, scope_id, belief, \
                                          plausibility, pignistic_prob) \
         VALUES ($1, $2, $3, $4, 0.1, 0.2, 0.15)",
    )
    .bind(frame)
    .bind(claim)
    .bind(scope)
    .bind(id)
    .execute(pool)
    .await
    .expect("seed a scoped row");
}

/// Publicize: the team claim's `binary_truth` holds a BBA on evidence that
/// goes public with it (under the genuine perspective `open`) and one on
/// evidence pinned in the team (under perspective `hidden`), and the claim has
/// a global row and a row per perspective. (Before migration 267 an evidence
/// BBA was keyed on its evidence id AS a perspective, and this test used those
/// ids as the two lenses; since 267 an evidence id is a slot, never a
/// perspective, so the lenses are real `perspectives` rows citing the
/// evidence through `evidence_id`.) Right after the act a stranger reads the global row and the
/// `open` perspective row folded from the public BBA alone, and no `hidden`
/// row: nothing of it is admissible.
///
/// The oracle is arithmetic: one BBA with mass 0.7 on the claim's hypothesis
/// and 0.3 on the whole frame, read undiscounted, is Bel 0.7, Pl 1, BetP 0.85.
#[sqlx::test(migrations = "../../migrations")]
async fn publicize_writes_the_moved_claims_scoped_rows_afresh_for_the_public(pool: PgPool) {
    let s = app_role(&pool).await;
    let (binary, _) = frames(&pool).await;
    let t = team(&pool, "team").await;
    let (eve, _) = fixture::seed_human_operator(&pool, "scoped-admin").await;
    let (carol, _) = fixture::seed_agent_with_group(&pool, "scoped-stranger").await;
    add_member(&pool, t, eve, "admin").await;
    let c = fixture::seed_group_claim(&pool, eve, t, "a team finding, two perspectives").await;
    let open = fixture::seed_evidence(&pool, c, "observation").await;
    let hidden = fixture::seed_evidence(&pool, c, "reference").await;
    pin(&pool, hidden, eve).await;
    let (open_lens, hidden_lens) = (
        lens(&pool, "open", eve).await,
        lens(&pool, "hidden", eve).await,
    );
    bba_under_lens(&pool, c, binary, eve, open_lens, open, 0.7).await;
    bba_under_lens(&pool, c, binary, eve, hidden_lens, hidden, 0.9).await;
    refold(&pool, &s, eve, c).await;
    stale_scoped_row(&pool, c, binary, "global", None).await;
    stale_scoped_row(&pool, c, binary, "perspective", Some(open_lens)).await;
    stale_scoped_row(&pool, c, binary, "perspective", Some(hidden_lens)).await;

    publicize(&pool, &s, eve, &[c]).await.expect("publicized");

    assert_eq!(tenancy(&pool, "evidence", hidden).await, group(t), "pinned");
    let open_only: Cache = (Some(0.85), Some(0.7), Some(1.0));
    let global = served_scoped(&pool, &s, carol, c, "global", None).await;
    assert!(
        global.as_ref().is_some_and(|g| same(g, &open_only)),
        "the stranger reads the global row folded from the public BBA alone {open_only:?}, \
         not nothing and not the team's fold; read {global:?}"
    );
    let persp = served_scoped(&pool, &s, carol, c, "perspective", Some(open_lens)).await;
    assert!(
        persp.as_ref().is_some_and(|p| same(p, &open_only)),
        "the stranger reads the public perspective's row {open_only:?}; read {persp:?}"
    );
    let n_hidden: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM ds_combined_beliefs WHERE claim_id = $1 AND scope_id = $2",
    )
    .bind(c)
    .bind(hidden_lens)
    .fetch_one(&pool)
    .await
    .expect("count");
    assert_eq!(
        n_hidden, 0,
        "the pinned perspective has nothing admissible: no row"
    );
}

/// A public community owned by `owner_group`, holding the perspectives
/// `members`, with `mass_override` as given.
async fn community_of(
    pool: &PgPool,
    owner_group: Uuid,
    members: &[Uuid],
    mass_override: Option<serde_json::Value>,
) -> Uuid {
    let community: Uuid = sqlx::query_scalar(
        "INSERT INTO communities (name, visibility, owner_group_id, mass_override) \
         VALUES ($1, 'public', $2, $3) RETURNING id",
    )
    .bind(format!("community-{}", Uuid::new_v4()))
    .bind(owner_group)
    .bind(mass_override)
    .fetch_one(pool)
    .await
    .expect("seed community");
    for m in members {
        sqlx::query("INSERT INTO community_members (community_id, perspective_id) VALUES ($1, $2)")
            .bind(community)
            .bind(m)
            .execute(pool)
            .await
            .expect("seed community membership");
    }
    community
}

async fn rows_at_scope(pool: &PgPool, claim: Uuid, scope_id: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM ds_combined_beliefs WHERE claim_id = $1 AND scope_id = $2",
    )
    .bind(claim)
    .bind(scope_id)
    .fetch_one(pool)
    .await
    .expect("count")
}

/// Share: the home claim's `binary_truth` holds a BBA on evidence that moves
/// with it (perspective `open`) and one on evidence pinned at home
/// (perspective `hidden`); a community holds both perspectives. Right after
/// the act the teammate reads the `open` perspective row and the community
/// row, both folded from the moved BBA alone, and no `hidden` row.
///
/// The oracle is the same arithmetic as the publicize test above: Bel 0.7,
/// Pl 1, BetP 0.85. A community row that took in the pinned BBA (0.9 on the
/// same hypothesis) would be a two-BBA fold, well above that.
#[sqlx::test(migrations = "../../migrations")]
async fn share_writes_the_moved_claims_perspective_and_community_rows_afresh(pool: PgPool) {
    let s = app_role(&pool).await;
    let (binary, _) = frames(&pool).await;
    let t = team(&pool, "team").await;
    let (alice, home) = fixture::seed_human_operator(&pool, "comm-alice").await;
    let (bob, _) = fixture::seed_agent_with_group(&pool, "comm-bob").await;
    add_member(&pool, t, alice, "writer").await;
    add_member(&pool, t, bob, "reader").await;
    let c = fixture::seed_group_claim(&pool, alice, home, "a home finding, a community").await;
    let open = fixture::seed_evidence(&pool, c, "observation").await;
    let hidden = fixture::seed_evidence(&pool, c, "reference").await;
    pin(&pool, hidden, alice).await;
    let (open_lens, hidden_lens) = (
        lens(&pool, "open", alice).await,
        lens(&pool, "hidden", alice).await,
    );
    bba_under_lens(&pool, c, binary, alice, open_lens, open, 0.7).await;
    bba_under_lens(&pool, c, binary, alice, hidden_lens, hidden, 0.9).await;
    let k = community_of(&pool, home, &[open_lens, hidden_lens], None).await;
    refold(&pool, &s, alice, c).await;
    stale_scoped_row(&pool, c, binary, "perspective", Some(open_lens)).await;
    stale_scoped_row(&pool, c, binary, "perspective", Some(hidden_lens)).await;
    stale_scoped_row(&pool, c, binary, "community", Some(k)).await;

    share(&pool, &s, alice, &[c], t).await.expect("shared");

    assert_eq!(
        tenancy(&pool, "evidence", hidden).await,
        group(home),
        "pinned"
    );
    let open_only: Cache = (Some(0.85), Some(0.7), Some(1.0));
    let persp = served_scoped(&pool, &s, bob, c, "perspective", Some(open_lens)).await;
    assert!(
        persp.as_ref().is_some_and(|p| same(p, &open_only)),
        "the teammate reads the moved perspective's row {open_only:?}; read {persp:?}"
    );
    assert_eq!(
        rows_at_scope(&pool, c, hidden_lens).await,
        0,
        "the pinned perspective has nothing admissible: no row"
    );
    let comm = served_scoped(&pool, &s, bob, c, "community", Some(k)).await;
    assert!(
        comm.as_ref().is_some_and(|p| same(p, &open_only)),
        "the teammate reads the community row folded from the member BBA the team may read \
         {open_only:?}, not nothing and not a fold with the pinned BBA; read {comm:?}"
    );
}

/// Publicize: a community over the claim's two perspectives gets its row
/// written afresh from the public BBA alone. A community with a mass override
/// on the frame gets no row: the override is the community's own frame-wide
/// masses, not the claim's evidence, and the act does not carry it onto a
/// claim the public now reads.
#[sqlx::test(migrations = "../../migrations")]
async fn publicize_writes_a_community_row_from_the_members_public_bbas_alone(pool: PgPool) {
    let s = app_role(&pool).await;
    let (binary, _) = frames(&pool).await;
    let t = team(&pool, "team").await;
    let (eve, _) = fixture::seed_human_operator(&pool, "comm-admin").await;
    let (carol, _) = fixture::seed_agent_with_group(&pool, "comm-stranger").await;
    add_member(&pool, t, eve, "admin").await;
    let c = fixture::seed_group_claim(&pool, eve, t, "a team finding, a community").await;
    let open = fixture::seed_evidence(&pool, c, "observation").await;
    let hidden = fixture::seed_evidence(&pool, c, "reference").await;
    pin(&pool, hidden, eve).await;
    let (open_lens, hidden_lens) = (
        lens(&pool, "open", eve).await,
        lens(&pool, "hidden", eve).await,
    );
    bba_under_lens(&pool, c, binary, eve, open_lens, open, 0.7).await;
    bba_under_lens(&pool, c, binary, eve, hidden_lens, hidden, 0.9).await;
    let k = community_of(&pool, t, &[open_lens, hidden_lens], None).await;
    let overridden = community_of(
        &pool,
        t,
        &[open_lens],
        Some(serde_json::json!({ binary.to_string(): { "0": 0.99, "0,1": 0.01 } })),
    )
    .await;
    refold(&pool, &s, eve, c).await;
    stale_scoped_row(&pool, c, binary, "community", Some(k)).await;
    stale_scoped_row(&pool, c, binary, "community", Some(overridden)).await;

    publicize(&pool, &s, eve, &[c]).await.expect("publicized");

    assert_eq!(tenancy(&pool, "evidence", hidden).await, group(t), "pinned");
    let open_only: Cache = (Some(0.85), Some(0.7), Some(1.0));
    let comm = served_scoped(&pool, &s, carol, c, "community", Some(k)).await;
    assert!(
        comm.as_ref().is_some_and(|p| same(p, &open_only)),
        "the stranger reads the community row folded from the public BBA alone \
         {open_only:?}; read {comm:?}"
    );
    assert_eq!(
        rows_at_scope(&pool, c, overridden).await,
        0,
        "an overridden community's row is not rewritten onto the public claim"
    );
}

/// Make scope `id` of `table` (`communities` or `perspectives`) readable by
/// its owner group alone.
async fn make_group_private(pool: &PgPool, table: &str, id: Uuid) {
    assert!(matches!(table, "communities" | "perspectives"), "{table}");
    sqlx::query(&format!(
        "UPDATE {table} SET visibility = 'group' WHERE id = $1"
    ))
    .bind(id)
    .execute(pool)
    .await
    .unwrap_or_else(|e| panic!("make {table} {id} group-private: {e}"));
}

/// Publicize a team claim whose evidence all goes public with it, under a
/// public perspective, with a community and a perspective that stay readable
/// by the team alone. A scoped row takes the claim's tenancy, so a row for
/// either would hand the public a fold under a scope it may not read: the act
/// writes neither, and the stale rows the act deleted stay gone.
#[sqlx::test(migrations = "../../migrations")]
async fn publicize_writes_no_row_for_a_scope_the_public_may_not_read(pool: PgPool) {
    let s = app_role(&pool).await;
    let (binary, _) = frames(&pool).await;
    let t = team(&pool, "team").await;
    let (eve, _) = fixture::seed_human_operator(&pool, "scope-admin").await;
    let (carol, _) = fixture::seed_agent_with_group(&pool, "scope-stranger").await;
    add_member(&pool, t, eve, "admin").await;
    let c = fixture::seed_group_claim(&pool, eve, t, "a team finding, team-only scopes").await;
    let open = fixture::seed_evidence(&pool, c, "observation").await;
    let also = fixture::seed_evidence(&pool, c, "observation").await;
    let open_lens = lens(&pool, "open", eve).await;
    let team_lens = lens(&pool, "team-only", eve).await;
    sqlx::query("UPDATE perspectives SET owner_group_id = $2 WHERE id = $1")
        .bind(team_lens)
        .bind(t)
        .execute(&pool)
        .await
        .expect("team-owned perspective");
    make_group_private(&pool, "perspectives", team_lens).await;
    bba_under_lens(&pool, c, binary, eve, open_lens, open, 0.7).await;
    bba_under_lens(&pool, c, binary, eve, team_lens, also, 0.7).await;
    let k = community_of(&pool, t, &[open_lens], None).await;
    make_group_private(&pool, "communities", k).await;
    refold(&pool, &s, eve, c).await;
    stale_scoped_row(&pool, c, binary, "community", Some(k)).await;
    stale_scoped_row(&pool, c, binary, "perspective", Some(team_lens)).await;
    stale_scoped_row(&pool, c, binary, "perspective", Some(open_lens)).await;

    publicize(&pool, &s, eve, &[c]).await.expect("publicized");

    assert_eq!(tenancy(&pool, "claims", c).await.0, "public", "moved");
    let open_only: Cache = (Some(0.85), Some(0.7), Some(1.0));
    let persp = served_scoped(&pool, &s, carol, c, "perspective", Some(open_lens)).await;
    assert!(
        persp.as_ref().is_some_and(|p| same(p, &open_only)),
        "PREMISE: the act still writes the public perspective's row {open_only:?}; \
         read {persp:?}"
    );
    assert_eq!(
        rows_at_scope(&pool, c, k).await,
        0,
        "no row for a community the public may not read; a stranger is served {:?}",
        served_scoped(&pool, &s, carol, c, "community", Some(k)).await
    );
    assert_eq!(
        rows_at_scope(&pool, c, team_lens).await,
        0,
        "no row for a perspective the public may not read; a stranger is served {:?}",
        served_scoped(&pool, &s, carol, c, "perspective", Some(team_lens)).await
    );
}

/// Share a home claim to the team, with two group-private communities over
/// its public perspective: one the home group owns, one the team owns. The
/// teammate may read the team's community, so its row is written afresh; the
/// home community it may not read gets no row.
#[sqlx::test(migrations = "../../migrations")]
async fn share_writes_a_community_row_only_where_the_team_may_read_the_community(pool: PgPool) {
    let s = app_role(&pool).await;
    let (binary, _) = frames(&pool).await;
    let t = team(&pool, "team").await;
    let (alice, home) = fixture::seed_human_operator(&pool, "scope-alice").await;
    let (bob, _) = fixture::seed_agent_with_group(&pool, "scope-bob").await;
    add_member(&pool, t, alice, "writer").await;
    add_member(&pool, t, bob, "reader").await;
    let c = fixture::seed_group_claim(&pool, alice, home, "a home finding, two communities").await;
    let open = fixture::seed_evidence(&pool, c, "observation").await;
    let open_lens = lens(&pool, "open", alice).await;
    bba_under_lens(&pool, c, binary, alice, open_lens, open, 0.7).await;
    let at_home = community_of(&pool, home, &[open_lens], None).await;
    make_group_private(&pool, "communities", at_home).await;
    let in_team = community_of(&pool, t, &[open_lens], None).await;
    make_group_private(&pool, "communities", in_team).await;
    refold(&pool, &s, alice, c).await;
    stale_scoped_row(&pool, c, binary, "community", Some(at_home)).await;
    stale_scoped_row(&pool, c, binary, "community", Some(in_team)).await;

    share(&pool, &s, alice, &[c], t).await.expect("shared");

    let open_only: Cache = (Some(0.85), Some(0.7), Some(1.0));
    let team_row = served_scoped(&pool, &s, bob, c, "community", Some(in_team)).await;
    assert!(
        team_row.as_ref().is_some_and(|p| same(p, &open_only)),
        "the teammate reads the team community's row {open_only:?}; read {team_row:?}"
    );
    assert_eq!(
        rows_at_scope(&pool, c, at_home).await,
        0,
        "no row for a home community the team may not read; the teammate is served {:?}",
        served_scoped(&pool, &s, bob, c, "community", Some(at_home)).await
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// 6e4ff46e: the Beta track follows the act
// ─────────────────────────────────────────────────────────────────────────────

/// `agent` adds evidence to `claim` through MCP `update_with_evidence`, which
/// stores a BBA citing a new evidence row and counts it on the claim's Beta
/// track. The new evidence row's id.
async fn evidence_through_mcp(
    pool: &PgPool,
    s: &AppRole,
    agent: Uuid,
    claim: Uuid,
    supports: bool,
    strength: f64,
) -> Uuid {
    let ids = |pool: &PgPool| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, Uuid>("SELECT id FROM evidence WHERE claim_id = $1")
                .bind(claim)
                .fetch_all(&pool)
                .await
                .expect("the claim's evidence rows")
        }
    };
    let before = ids(pool).await;
    update_with_evidence(
        &s.server,
        &viewer(pool, agent).await,
        UpdateWithEvidenceParams {
            submission_id: None,
            claim_id: claim.to_string(),
            canonical_name: None,
            step_index: None,
            evidence_data: format!("evidence on {claim}: supports={supports} at {strength}"),
            evidence_type: "empirical".to_string(),
            supports,
            strength,
            source_url: None,
            labels: vec![],
        },
        Some(&token(agent)),
    )
    .await
    .unwrap_or_else(|e| panic!("update_with_evidence on {claim}: {e:?}"));
    ids(pool)
        .await
        .into_iter()
        .find(|id| !before.contains(id))
        .expect("the update's evidence row")
}

/// `(beta_alpha, beta_beta)`, a NULL read as the `Beta(1, 1)` prior.
type Track = (f64, f64);

const PRIOR: Track = (1.0, 1.0);

async fn track(pool: &PgPool, claim: Uuid) -> Track {
    sqlx::query_as(
        "SELECT COALESCE(beta_alpha, 1.0), COALESCE(beta_beta, 1.0) FROM claims WHERE id = $1",
    )
    .bind(claim)
    .fetch_one(pool)
    .await
    .expect("track")
}

/// The Beta track as `agent` is served it, on its stamped app-role
/// connection.
async fn served_track(pool: &PgPool, s: &AppRole, agent: Uuid, claim: Uuid) -> Track {
    let v = viewer(pool, agent).await;
    let mut conn = s.scoped.acquire_as(&v).await.expect("stamped connection");
    sqlx::query_as(
        "SELECT COALESCE(beta_alpha, 1.0), COALESCE(beta_beta, 1.0) FROM claims WHERE id = $1",
    )
    .bind(claim)
    .fetch_one(&mut *conn)
    .await
    .unwrap_or_else(|e| panic!("{agent} reads the claim's Beta track: {e}"))
}

fn same_track(a: Track, b: Track) -> bool {
    (a.0 - b.0).abs() < 1e-9 && (a.1 - b.1).abs() < 1e-9
}

/// Share: the private claim's Beta track counted a refutation citing evidence
/// pinned at home, beside a support that moves with the claim. After the act
/// the teammate is served the track of a control team claim that only ever
/// had the support, not the home track (whose posterior, and the divergence
/// rows the next evidence write records from it, carry the hidden refutation).
#[sqlx::test(migrations = "../../migrations")]
async fn share_rebuilds_the_beta_track_without_the_evidence_left_at_home(pool: PgPool) {
    let s = app_role(&pool).await;
    let t = team(&pool, "team").await;
    let (alice, home) = fixture::seed_human_operator(&pool, "beta-alice").await;
    let (bob, _) = fixture::seed_agent_with_group(&pool, "beta-bob").await;
    add_member(&pool, t, alice, "writer").await;
    add_member(&pool, t, bob, "reader").await;
    let c = write(
        &pool,
        &s,
        alice,
        "a private finding, tracked",
        "private",
        None,
    )
    .await;
    let control = write(&pool, &s, alice, "the same finding, team", "team", Some(t)).await;
    evidence_through_mcp(&pool, &s, alice, c, true, 0.8).await;
    evidence_through_mcp(&pool, &s, alice, control, true, 0.8).await;
    let hidden = evidence_through_mcp(&pool, &s, alice, c, false, 0.95).await;
    pin(&pool, hidden, alice).await;
    let stale = track(&pool, c).await;
    let expected = track(&pool, control).await;
    assert!(
        !same_track(expected, PRIOR) && !same_track(stale, expected),
        "PREMISE: the control's track counted the support ({expected:?}) and the home track \
         also counted the hidden refutation ({stale:?})"
    );

    share(&pool, &s, alice, &[c], t).await.expect("shared");

    assert_eq!(
        tenancy(&pool, "evidence", hidden).await,
        group(home),
        "pinned"
    );
    let served = served_track(&pool, &s, bob, c).await;
    assert!(
        same_track(served, expected),
        "the teammate is served Beta track {served:?}, which must be the team-readable \
         track {expected:?} (the control's), not the home track {stale:?}"
    );
}

/// Publicize: one team claim's track counted a refutation citing evidence
/// pinned in the team beside a support that goes public; another's counted
/// only pinned evidence. After the act a stranger is served, for the first,
/// the track of a public control claim that only ever had the support, and
/// for the second the `Beta(1, 1)` prior.
#[sqlx::test(migrations = "../../migrations")]
async fn publicize_rebuilds_the_beta_track_without_the_evidence_left_behind(pool: PgPool) {
    let s = app_role(&pool).await;
    let t = team(&pool, "team").await;
    let (eve, _) = fixture::seed_human_operator(&pool, "beta-admin").await;
    let (carol, _) = fixture::seed_agent_with_group(&pool, "beta-stranger").await;
    add_member(&pool, t, eve, "admin").await;
    let c = write(&pool, &s, eve, "a team finding, tracked", "team", Some(t)).await;
    let only_hidden = write(&pool, &s, eve, "a team hunch, tracked", "team", Some(t)).await;
    let control = write(&pool, &s, eve, "the same finding, public", "public", None).await;
    evidence_through_mcp(&pool, &s, eve, c, true, 0.8).await;
    evidence_through_mcp(&pool, &s, eve, control, true, 0.8).await;
    let hidden = evidence_through_mcp(&pool, &s, eve, c, false, 0.95).await;
    pin(&pool, hidden, eve).await;
    let hidden_only = evidence_through_mcp(&pool, &s, eve, only_hidden, false, 0.95).await;
    pin(&pool, hidden_only, eve).await;
    let stale = track(&pool, c).await;
    let expected = track(&pool, control).await;
    assert!(
        !same_track(expected, PRIOR) && !same_track(stale, expected),
        "PREMISE: the control's track counted the support ({expected:?}) and the team track \
         also counted the hidden refutation ({stale:?})"
    );
    let stale_only = track(&pool, only_hidden).await;
    assert!(
        !same_track(stale_only, PRIOR),
        "PREMISE: the second claim's track counted its hidden refutation ({stale_only:?})"
    );

    publicize(&pool, &s, eve, &[c, only_hidden])
        .await
        .expect("publicized");

    assert_eq!(tenancy(&pool, "evidence", hidden).await, group(t), "pinned");
    let served = served_track(&pool, &s, carol, c).await;
    assert!(
        same_track(served, expected),
        "a stranger is served Beta track {served:?}, which must be the public track \
         {expected:?} (the control's), not the team's {stale:?}"
    );
    let served_only = served_track(&pool, &s, carol, only_hidden).await;
    assert!(
        same_track(served_only, PRIOR),
        "a claim with no publicly readable evidence must be back at the Beta(1, 1) prior; a \
         stranger was served {served_only:?} (the team's track was {stale_only:?})"
    );
}

/// `ds_bayesian_divergence` rows of `claim`.
async fn divergence_rows(pool: &PgPool, claim: Uuid) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM ds_bayesian_divergence WHERE claim_id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("count divergence rows")
}

/// A claim shared BEFORE the act rebuilt the Beta track (simulated: the stale
/// home track put back after the share, and a divergence row a later evidence
/// write recorded from it) is fixed by the one-off
/// `rebuild_moved_beta_tracks` on a maintenance connection: a dry run writes
/// nothing and reports the rebuilt track; an applying run serves the
/// teammate the team-readable track and deletes the divergence row; and a
/// `moved_before` earlier than the act names no claim.
#[sqlx::test(migrations = "../../migrations")]
async fn the_one_off_rebuild_fixes_a_claim_shared_before_the_act_rebuilt_its_track(pool: PgPool) {
    let s = app_role(&pool).await;
    let t = team(&pool, "team").await;
    let (alice, _) = fixture::seed_human_operator(&pool, "backfill-alice").await;
    let (bob, _) = fixture::seed_agent_with_group(&pool, "backfill-bob").await;
    add_member(&pool, t, alice, "writer").await;
    add_member(&pool, t, bob, "reader").await;
    let c = write(
        &pool,
        &s,
        alice,
        "a private finding, moved early",
        "private",
        None,
    )
    .await;
    let control = write(&pool, &s, alice, "the same finding, team", "team", Some(t)).await;
    evidence_through_mcp(&pool, &s, alice, c, true, 0.8).await;
    evidence_through_mcp(&pool, &s, alice, control, true, 0.8).await;
    let hidden = evidence_through_mcp(&pool, &s, alice, c, false, 0.95).await;
    pin(&pool, hidden, alice).await;
    let stale = track(&pool, c).await;
    let expected = track(&pool, control).await;
    assert!(
        !same_track(stale, expected),
        "PREMISE: the home track ({stale:?}) counted the hidden refutation"
    );
    share(&pool, &s, alice, &[c], t).await.expect("shared");

    // What a claim moved before this deploy looks like: the stale track, and
    // a divergence row recorded from it by a later evidence write.
    sqlx::query("UPDATE claims SET beta_alpha = $2, beta_beta = $3 WHERE id = $1")
        .bind(c)
        .bind(stale.0)
        .bind(stale.1)
        .execute(&pool)
        .await
        .expect("put the stale track back");
    let frame: Uuid =
        sqlx::query_scalar("SELECT frame_id FROM mass_functions WHERE claim_id = $1 LIMIT 1")
            .bind(c)
            .fetch_one(&pool)
            .await
            .expect("a frame of the claim");
    sqlx::query(
        "INSERT INTO ds_bayesian_divergence (claim_id, frame_id, pignistic_prob, \
                                             bayesian_posterior, kl_divergence) \
         VALUES ($1, $2, 0.6, 0.45, 0.1)",
    )
    .bind(c)
    .bind(frame)
    .execute(&pool)
    .await
    .expect("seed a divergence row from the stale track");
    assert!(
        same_track(served_track(&pool, &s, bob, c).await, stale),
        "PREMISE: the teammate is served the stale home track"
    );

    let (scoped, bypass) = fixture::bypass(&pool).await;
    let (mut conn, _lease) = scoped
        .unscoped_for_maintenance(epigraph_db::visibility::SystemReason::SchemaContractTest)
        .await
        .expect("maintenance connection");
    let rebuild = epigraph_engine::visibility_act::rebuild_moved_beta_tracks;

    let early = rebuild(
        &mut conn,
        &bypass,
        Some(chrono::Utc::now() - chrono::Duration::days(3650)),
        true,
    )
    .await
    .expect("a run limited to acts ten years ago");
    assert_eq!(early.moved_claims, 0, "moved_before excludes later acts");

    let dry = rebuild(&mut conn, &bypass, None, false)
        .await
        .expect("dry run");
    let row = dry
        .rebuilt
        .iter()
        .find(|r| r.claim_id == c)
        .unwrap_or_else(|| panic!("the dry run names the shared claim: {dry:?}"));
    assert!(
        same_track(row.before, stale) && same_track(row.after, expected),
        "the dry run reports {:?} -> {:?}, wanted {stale:?} -> {expected:?}",
        row.before,
        row.after
    );
    assert_eq!(row.divergence_rows_cleared, 1, "the dry run counts the row");
    assert!(
        same_track(track(&pool, c).await, stale) && divergence_rows(&pool, c).await == 1,
        "a dry run writes nothing"
    );

    let applied = rebuild(&mut conn, &bypass, None, true)
        .await
        .expect("applying run");
    assert!(applied.failed.is_empty(), "no claim failed: {applied:?}");
    let served = served_track(&pool, &s, bob, c).await;
    assert!(
        same_track(served, expected),
        "after the rebuild the teammate is served {served:?}, which must be the team-readable \
         track {expected:?}, not the home track {stale:?}"
    );
    assert_eq!(
        divergence_rows(&pool, c).await,
        0,
        "the divergence row recorded from the stale track is deleted"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// The claims downstream of a moved one
// ─────────────────────────────────────────────────────────────────────────────

/// Run every administrative repair that is due, on the maintenance connection.
async fn replay(pool: &PgPool) -> epigraph_engine::admin_cascade::ReplayReport {
    let (_scoped, bypass) = fixture::bypass(pool).await;
    let report = epigraph_engine::admin_cascade::replay_deferred(
        &mut pool.acquire().await.expect("acquire"),
        &bypass,
        "test",
        1_000,
        5,
    )
    .await
    .expect("replay");
    assert_eq!(
        (report.failed, report.unreadable, report.stuck.len()),
        (0, 0, 0),
        "{report:?}"
    );
    report
}

/// Give `claim` a BBA on evidence that stays where it is, of mass `t`, and
/// refold its cache with it.
async fn hide_input(pool: &PgPool, s: &AppRole, agent: Uuid, claim: Uuid, t: f64) {
    let (binary, _) = frames(pool).await;
    let ev = fixture::seed_evidence(pool, claim, "reference").await;
    pin(pool, ev, agent).await;
    bba_on(pool, claim, binary, agent, ev, t).await;
    refold(pool, s, agent, claim).await;
}

/// Retire `claim` and run the cascade of its retirement.
async fn retire(pool: &PgPool, claim: Uuid) {
    sqlx::query("UPDATE claims SET is_current = false WHERE id = $1")
        .bind(claim)
        .execute(pool)
        .await
        .expect("retire");
    let (_scoped, bypass) = fixture::bypass(pool).await;
    let report = epigraph_engine::retraction_cascade::cascade_after_retraction(
        &mut pool.acquire().await.expect("acquire"),
        &bypass,
        claim,
    )
    .await;
    assert!(report.errors.is_empty(), "{report:?}");
}

/// Every number `reader` is served about `claim`: its cache, its truth value
/// (`with_truth`), the BBAs its readers' folds take in and its scoped rows.
/// Rounded, and without an id, so
/// that two claims with the same inputs read the same.
async fn numbers(
    pool: &PgPool,
    s: &AppRole,
    reader: Uuid,
    claim: Uuid,
    with_truth: bool,
) -> String {
    let v = viewer(pool, reader).await;
    let mut conn = s.scoped.acquire_as(&v).await.expect("stamped connection");
    let row: String = sqlx::query_scalar(
        "SELECT jsonb_build_array(round(belief::numeric, 9), round(plausibility::numeric, 9), \
                    round(pignistic_prob::numeric, 9), round(mass_on_empty::numeric, 9), \
                    round(mass_on_missing::numeric, 9), round(open_world_mass::numeric, 9), \
                    classification, CASE WHEN $2 THEN round(truth_value::numeric, 9) END)::text \
           FROM claims WHERE id = $1",
    )
    .bind(claim)
    .bind(with_truth)
    .fetch_one(&mut *conn)
    .await
    .unwrap_or_else(|e| panic!("{reader} reads {claim}: {e}"));
    let bbas: Vec<String> = sqlx::query_scalar(&format!(
        "SELECT concat_ws(' ', mf.slot_kind, round(mf.source_strength::numeric, 9), \
                (SELECT string_agg(k || '=' || round(v::numeric, 9)::text, ',' ORDER BY k) \
                   FROM jsonb_each_text(mf.masses) AS m(k, v))) \
           FROM mass_functions mf JOIN claims c ON c.id = mf.claim_id \
          WHERE mf.claim_id = $1 AND {} ORDER BY 1",
        epigraph_db::repos::derivation_scope::cache_admissible_predicate("mf", "c"),
    ))
    .bind(claim)
    .fetch_all(&mut *conn)
    .await
    .expect("BBAs");
    let scoped: Vec<String> = sqlx::query_scalar(
        "SELECT scope_type || ' ' || round(belief::numeric, 9)::text || ' ' || \
                round(plausibility::numeric, 9)::text \
           FROM ds_combined_beliefs WHERE claim_id = $1 ORDER BY 1",
    )
    .bind(claim)
    .fetch_all(&mut *conn)
    .await
    .expect("scoped rows");
    format!("{row} {bbas:?} {scoped:?}")
}

/// How the claims of a [`chain`] hang together. In each, one input stays with
/// the author; what differs between two chains is only that input's mass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shape {
    /// `s -> t`; `s` has the input.
    Pair,
    /// `s -> c -> t -> u`; `s` has the input.
    Long,
    /// `h -> c -> t`; `h` stays, `c` and `t` move.
    SourceStays,
    /// The same, `h` retired before the act.
    SourceRetired,
    /// The same, `c` a compound whose cache folded `h`.
    CompoundSourceStays,
    /// The same, `h` retired before the act and the compound's cache kept.
    CompoundSourceRetired,
    /// `h -> c -> t`, `t` a compound whose cache folded `c`.
    CompoundTarget,
    /// `a -> b` and `b -> a`; `a` has the input.
    Reciprocal,
    /// `a -> b -> c -> a`; `b` has the input.
    Ring,
}

/// Build `shape` from private claims of `agent`, its input of mass `t` where
/// given; the claims that will move, sources first.
async fn chain(pool: &PgPool, s: &AppRole, agent: Uuid, shape: Shape, t: Option<f64>) -> Vec<Uuid> {
    let mut ids = Vec::new();
    let claims = match shape {
        Shape::Pair | Shape::Reciprocal => 2,
        Shape::Long => 4,
        _ => 3,
    };
    for name in 0..claims {
        let text = format!("{shape:?} {name} {}", Uuid::new_v4());
        ids.push(write(pool, s, agent, &text, "private", None).await);
    }
    // Sources get the higher ids, so that id order is not the order to walk
    // in. A cycle is broken by id: there both chains get the same order.
    ids.sort();
    if !matches!(shape, Shape::Reciprocal | Shape::Ring) {
        ids.reverse();
    }
    let compound = |id: Uuid| async move {
        let part = write(pool, s, agent, &format!("a part of {id}"), "private", None).await;
        decompose(pool, id, part).await;
    };
    match shape {
        Shape::Pair => {
            if let Some(t) = t {
                hide_input(pool, s, agent, ids[0], t).await;
            }
            wire_refutation(pool, ids[0], agent, ids[1]).await;
            ids[..2].to_vec()
        }
        Shape::Long => {
            if let Some(t) = t {
                hide_input(pool, s, agent, ids[0], t).await;
            }
            for i in 0..3 {
                wire_refutation(pool, ids[i], agent, ids[i + 1]).await;
            }
            ids
        }
        Shape::SourceStays
        | Shape::SourceRetired
        | Shape::CompoundSourceStays
        | Shape::CompoundSourceRetired
        | Shape::CompoundTarget => {
            if let Some(t) = t {
                hide_input(pool, s, agent, ids[0], t).await;
            }
            let by_compound = matches!(
                shape,
                Shape::CompoundSourceStays | Shape::CompoundSourceRetired
            );
            if by_compound {
                compound(ids[1]).await;
            }
            wire_refutation(pool, ids[0], agent, ids[1]).await;
            if by_compound {
                support_through_mcp(pool, s, agent, ids[1]).await;
            }
            if shape == Shape::CompoundTarget {
                compound(ids[2]).await;
            }
            wire_refutation(pool, ids[1], agent, ids[2]).await;
            if shape == Shape::CompoundTarget {
                support_through_mcp(pool, s, agent, ids[2]).await;
            }
            if matches!(shape, Shape::SourceRetired | Shape::CompoundSourceRetired) {
                retire(pool, ids[0]).await;
            }
            ids[1..3].to_vec()
        }
        Shape::Reciprocal => {
            if let Some(t) = t {
                hide_input(pool, s, agent, ids[0], t).await;
            }
            wire_refutation(pool, ids[0], agent, ids[1]).await;
            wire_refutation(pool, ids[1], agent, ids[0]).await;
            ids[..2].to_vec()
        }
        Shape::Ring => {
            if let Some(t) = t {
                hide_input(pool, s, agent, ids[1], t).await;
            }
            wire_refutation(pool, ids[1], agent, ids[2]).await;
            wire_refutation(pool, ids[2], agent, ids[0]).await;
            wire_refutation(pool, ids[0], agent, ids[1]).await;
            ids[..3].to_vec()
        }
    }
}

/// Move two chains that differ only in the mass of an input that stays with
/// the author, all claims in one act, or one act each in both orders. After
/// every act, each claim `reader` may read by then serves it the same numbers
/// in both, and at the end a recompute changes nothing. Where the input is the
/// first claim's, both also end as a chain that never had it.
async fn assert_chains_read_alike(pool: PgPool, into_team: bool, cases: &[(Shape, &[&str])]) {
    let s = app_role(&pool).await;
    let t = team(&pool, "team").await;
    let (eve, _) = fixture::seed_human_operator(&pool, "chain-author").await;
    let (reader, _) = fixture::seed_agent_with_group(&pool, "chain-reader").await;
    add_member(&pool, t, eve, "writer").await;
    if into_team {
        add_member(&pool, t, reader, "reader").await;
    }
    let mut wrong = Vec::new();
    for &(shape, orders) in cases {
        for &order in orders {
            let high = chain(&pool, &s, eve, shape, Some(0.9)).await;
            let low = chain(&pool, &s, eve, shape, Some(0.1)).await;
            let last = high.len() - 1;
            assert_ne!(
                numbers(&pool, &s, eve, high[last], false).await,
                numbers(&pool, &s, eve, low[last], false).await,
                "PREMISE: {shape:?}: the author's input reached the last claim"
            );
            let n = high.len();
            let acts: Vec<Vec<usize>> = match order {
                "together" => vec![(0..n).collect()],
                "sources first" => (0..n).map(|i| vec![i]).collect(),
                _ => (0..n).rev().map(|i| vec![i]).collect(),
            };
            let mut readable = Vec::new();
            for act in acts {
                for ids in [&high, &low] {
                    let ids: Vec<Uuid> = act.iter().map(|i| ids[*i]).collect();
                    if into_team {
                        share(&pool, &s, eve, &ids, t).await.expect("shared");
                    } else {
                        publicize(&pool, &s, eve, &ids).await.expect("publicized");
                    }
                }
                readable.extend(act.iter().copied());
                for i in &readable {
                    let h = numbers(&pool, &s, reader, high[*i], true).await;
                    let l = numbers(&pool, &s, reader, low[*i], true).await;
                    if h != l {
                        wrong.push(format!(
                            "{shape:?} {order} after {act:?}, claim {i}: {h} against {l}"
                        ));
                    }
                }
            }
            // A cycle may be one step behind (`retraction_cascade`, "After a
            // widening act"), so only its caches' agreement is asked above.
            if matches!(shape, Shape::Reciprocal | Shape::Ring) {
                continue;
            }
            if matches!(shape, Shape::Pair | Shape::Long) {
                let never = chain(&pool, &s, eve, shape, None).await;
                for (i, never) in never.into_iter().enumerate() {
                    // For its classification, which a submission leaves unset.
                    refold(&pool, &s, eve, never).await;
                    let h = numbers(&pool, &s, reader, high[i], false).await;
                    let n = numbers(&pool, &s, eve, never, false).await;
                    if h != n {
                        wrong.push(format!(
                            "{shape:?} {order}, claim {i}: {h}, and without the input {n}"
                        ));
                    }
                }
            }
            for claim in high {
                let served = numbers(&pool, &s, reader, claim, false).await;
                refold(&pool, &s, eve, claim).await;
                let again = numbers(&pool, &s, reader, claim, false).await;
                if served != again {
                    wrong.push(format!("{shape:?} {order}, recompute: {served} to {again}"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}: {wrong:#?}", wrong.len());
}

/// Publicize: what a claim gives the claims it supports or refutes is derived
/// from the value the public is served, down the chain and in any order.
#[sqlx::test(migrations = "../../migrations")]
async fn publicize_rederives_what_the_moved_claims_give_downstream(pool: PgPool) {
    assert_chains_read_alike(
        pool,
        false,
        &[
            (Shape::Pair, &["together", "sources first", "targets first"]),
            (Shape::Long, &["together", "targets first"]),
            (Shape::Reciprocal, &["together", "sources first"]),
            (Shape::Ring, &["together", "targets first"]),
        ],
    )
    .await;
}

/// The same where the input came through a claim that stays, live or since
/// retired, and through a compound, whose cache no cascade refolds.
#[sqlx::test(migrations = "../../migrations")]
async fn publicize_rederives_what_a_moved_claim_gives_downstream_of_one_that_stays(pool: PgPool) {
    let orders: &[&str] = &["together", "sources first", "targets first"];
    assert_chains_read_alike(
        pool,
        false,
        &[
            (Shape::SourceRetired, orders),
            (Shape::CompoundSourceRetired, orders),
            (Shape::CompoundSourceStays, &["targets first"]),
            (Shape::CompoundTarget, &["sources first"]),
        ],
    )
    .await;
}

/// The same for a share, as a teammate is served it.
#[sqlx::test(migrations = "../../migrations")]
async fn share_rederives_what_the_moved_claims_give_downstream(pool: PgPool) {
    assert_chains_read_alike(
        pool,
        true,
        &[
            (Shape::Pair, &["sources first"]),
            (Shape::SourceStays, &["sources first"]),
            (Shape::CompoundSourceRetired, &["together", "targets first"]),
        ],
    )
    .await;
}

/// Whose the claims downstream of the moved one are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Theirs {
    /// Another member's public claims: the caller reads them, and may not
    /// replace their BBAs.
    Public,
    /// Of a team the caller only reads.
    ReadOnly,
    /// Of a team the caller is not in.
    Unread,
    /// The first the caller's own, the second of a team the caller only reads;
    /// the moved claim has nothing else, so it gives nothing once it moved.
    OwnThenReadOnly,
}

/// `s -> t -> u`: a team claim `s` with an input that stays, and two claims
/// downstream, one or both of others. The caller's answer names neither, whatever became of
/// them. What the act cannot repair keeps its BBA and its cache as they were,
/// and the maintenance replay finishes it, once.
#[sqlx::test(migrations = "../../migrations")]
async fn publicize_leaves_what_its_caller_cannot_repair_to_the_replay(pool: PgPool) {
    let s = app_role(&pool).await;
    let ours = team(&pool, "team").await;
    let other = team(&pool, "other team").await;
    let (eve, _) = fixture::seed_human_operator(&pool, "down-admin").await;
    let (dora, _) = fixture::seed_human_operator(&pool, "down-owner").await;
    add_member(&pool, ours, eve, "admin").await;
    add_member(&pool, other, dora, "admin").await;
    let mut wrong = Vec::new();
    for theirs in [
        Theirs::Unread,
        Theirs::Public,
        Theirs::OwnThenReadOnly,
        Theirs::ReadOnly,
    ] {
        if theirs == Theirs::OwnThenReadOnly {
            add_member(&pool, other, eve, "reader").await;
        }
        let home = |public: bool| {
            if public {
                ("public", None)
            } else {
                ("team", Some(other))
            }
        };
        let (t_home, u_home) = match theirs {
            Theirs::Public => (home(true), home(true)),
            Theirs::OwnThenReadOnly => (home(true), home(false)),
            Theirs::ReadOnly | Theirs::Unread => (home(false), home(false)),
        };
        let t_owner = if theirs == Theirs::OwnThenReadOnly {
            eve
        } else {
            dora
        };
        let mut worlds = Vec::new();
        for mass in [0.9, 0.1] {
            let name = |n: &str| format!("{theirs:?} {mass} {n}");
            let from = write(&pool, &s, eve, &name("moved"), "team", Some(ours)).await;
            let t = write(&pool, &s, t_owner, &name("t"), t_home.0, t_home.1).await;
            let u = write(&pool, &s, dora, &name("u"), u_home.0, u_home.1).await;
            if theirs == Theirs::OwnThenReadOnly {
                drop_bbas(&pool, from).await;
            }
            hide_input(&pool, &s, eve, from, mass).await;
            wire_refutation(&pool, from, eve, t).await;
            wire_refutation(&pool, t, dora, u).await;
            worlds.push((from, [t, u]));
        }
        // As the database holds them, whoever may read them.
        let stored = |id: Uuid| {
            let pool = pool.clone();
            async move {
                let row: String = sqlx::query_scalar(
                    "SELECT jsonb_build_array(c.belief, c.plausibility, c.pignistic_prob, \
                                              c.belief_folded_at, \
                         (SELECT jsonb_agg(jsonb_build_array(m.id, m.masses) ORDER BY m.id) \
                            FROM mass_functions m WHERE m.claim_id = c.id))::text \
                       FROM claims c WHERE c.id = $1",
                )
                .bind(id)
                .fetch_one(&pool)
                .await
                .expect("the stored claim");
                row
            }
        };
        for (from, down) in &worlds {
            let mut before = Vec::new();
            for id in down {
                before.push(stored(*id).await);
            }
            let answer = publicize(&pool, &s, eve, &[*from])
                .await
                .expect("publicized");
            let answer = answer.to_string();
            assert!(answer.contains(&from.to_string()), "PREMISE: {answer}");
            for id in down {
                if answer.contains(&id.to_string()) {
                    wrong.push(format!("{theirs:?}: the answer names a claim downstream"));
                }
            }
            let mut left_whole = Vec::new();
            for (id, was) in down.iter().zip(&before) {
                left_whole.push(stored(*id).await == *was);
            }
            let expected = match theirs {
                Theirs::OwnThenReadOnly => [false, true],
                Theirs::Public | Theirs::ReadOnly | Theirs::Unread => [true, true],
            };
            if left_whole != expected {
                wrong.push(format!(
                    "{theirs:?}: left whole by the act: {left_whole:?}, expected {expected:?}"
                ));
            }
        }
        let read_alike = || async {
            let mut differ = Vec::new();
            for i in 0..2 {
                let h = numbers(&pool, &s, dora, worlds[0].1[i], true).await;
                let l = numbers(&pool, &s, dora, worlds[1].1[i], true).await;
                if h != l {
                    differ.push(format!("claim {i}: {h} against {l}"));
                }
            }
            differ
        };
        let report = replay(&pool).await;
        if (report.pending, report.applied) != (2, 2) {
            wrong.push(format!("{theirs:?}: the replay of two acts: {report:?}"));
        }
        let differ = read_alike().await;
        if !differ.is_empty() {
            wrong.push(format!("{theirs:?} after the replay: {differ:?}"));
        }
        for (_, down) in &worlds {
            for (id, owner) in down.iter().zip([t_owner, dora]) {
                let served = numbers(&pool, &s, dora, *id, false).await;
                refold(&pool, &s, owner, *id).await;
                let again = numbers(&pool, &s, dora, *id, false).await;
                if served != again {
                    wrong.push(format!("{theirs:?}, recompute: {served} to {again}"));
                }
            }
        }
        let settled = stored(worlds[0].1[1]).await;
        let second = replay(&pool).await;
        if second.pending != 0 || stored(worlds[0].1[1]).await != settled {
            wrong.push(format!("{theirs:?}: a second replay ran: {second:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}: {wrong:#?}", wrong.len());
}

/// The audit rows of the publicize acts so far, oldest first.
async fn publicized(pool: &PgPool) -> Vec<Uuid> {
    sqlx::query_scalar(
        "SELECT id FROM security_events WHERE event_type = 'claim.publicized' ORDER BY created_at",
    )
    .fetch_all(pool)
    .await
    .expect("the acts")
}

/// One pass of the replay of `act`, over at most `limit` claims.
async fn replay_pass(
    pool: &PgPool,
    act: Uuid,
    limit: usize,
) -> epigraph_engine::admin_cascade::CascadeStatus {
    use epigraph_engine::admin_cascade::{apply_after_widening, CascadeCause, CascadeTrigger};
    let (_scoped, bypass) = fixture::bypass(pool).await;
    let trigger = CascadeTrigger::new(CascadeCause::Widening, None, None, act, None);
    let mut conn = pool.acquire().await.expect("acquire");
    apply_after_widening(&mut conn, &bypass, &trigger, limit).await
}

/// Run passes of `limit` claims until the repair of `act` is applied; how many
/// there were.
async fn replay_in_passes(pool: &PgPool, act: Uuid, limit: usize) -> usize {
    use epigraph_engine::admin_cascade::CascadeState;
    for pass in 1..=40 {
        let status = replay_pass(pool, act, limit).await;
        match status.status {
            CascadeState::Applied => return pass,
            CascadeState::Continued => {}
            _ => panic!("pass {pass}: {status:?}"),
        }
    }
    panic!("the repair does not end");
}

/// Publicize a private claim of `eve` that has an input of mass `mass` and
/// feeds `claims` public claims of `dora` over `arcs` (0 is the moved claim);
/// all of them, the moved one first.
async fn publicize_onto(
    pool: &PgPool,
    s: &AppRole,
    (eve, dora): (Uuid, Uuid),
    mass: f64,
    claims: usize,
    arcs: &[(usize, usize)],
) -> Vec<Uuid> {
    let tag = Uuid::new_v4();
    let mut ids = vec![write(pool, s, eve, &format!("moved {tag}"), "private", None).await];
    hide_input(pool, s, eve, ids[0], mass).await;
    for i in 1..=claims {
        ids.push(write(pool, s, dora, &format!("{i} {tag}"), "public", None).await);
    }
    for (source, target) in arcs {
        wire_refutation(pool, ids[*source], dora, ids[*target]).await;
    }
    publicize(pool, s, eve, &ids[..1])
        .await
        .expect("publicized");
    ids
}

/// The claims of two worlds that read differently, by their place.
async fn differing(pool: &PgPool, s: &AppRole, reader: Uuid, a: &[Uuid], b: &[Uuid]) -> Vec<usize> {
    let mut places = Vec::new();
    for (i, (one, other)) in a.iter().zip(b).enumerate().skip(1) {
        let one = numbers(pool, s, reader, *one, true).await;
        if one != numbers(pool, s, reader, *other, true).await {
            places.push(i);
        }
    }
    places
}

/// A replay that meets more claims than one pass takes keeps what it repaired
/// and goes on from there: a chain, and a graph whose last claims have a short
/// and a long way from the moved one, end as they do in one pass. That is no
/// failure, and the act counts as open until the last pass.
#[sqlx::test(migrations = "../../migrations")]
async fn a_replay_past_its_limit_goes_on_in_passes_until_all_is_repaired(pool: PgPool) {
    use epigraph_engine::admin_cascade::CascadeState;
    let s = app_role(&pool).await;
    let (eve, _) = fixture::seed_human_operator(&pool, "limit-author").await;
    let (dora, _) = fixture::seed_human_operator(&pool, "limit-owner").await;
    let chain: Vec<(usize, usize)> = (0..7).map(|i| (i, i + 1)).collect();
    let two_ways = vec![
        (0, 1),
        (1, 2),
        (2, 3),
        (3, 4),
        (0, 5),
        (4, 5),
        (5, 6),
        (6, 7),
    ];
    for arcs in [chain, two_ways] {
        let mut worlds = Vec::new();
        for (mass, limit) in [(0.9, 2), (0.1, 2), (0.9, 0), (0.5, 1_000)] {
            let ids = publicize_onto(&pool, &s, (eve, dora), mass, 7, &arcs).await;
            worlds.push((ids, limit));
        }
        assert!(
            !differing(&pool, &s, dora, &worlds[0].0, &worlds[1].0)
                .await
                .is_empty(),
            "PREMISE: the act could not repair them"
        );
        let acts = publicized(&pool).await;
        let acts = &acts[acts.len() - worlds.len()..];

        let first = replay_pass(&pool, acts[0], 2).await;
        assert_eq!(first.status, CascadeState::Continued, "{first:?}");
        let next = epigraph_db::repos::admin_cascade::unwalked_widening_acts(&pool, 1, &[])
            .await
            .expect("the acts of a run");
        assert_eq!(next[0].0, acts[1], "a begun repair goes behind the others");
        let open = epigraph_db::repos::admin_cascade::pending_summary(&pool, 5)
            .await
            .expect("summary");
        assert_eq!(
            (open.pending, open.stuck, open.unwalked),
            (0, 0, 4),
            "{open:?}"
        );

        for (act, (_, limit)) in acts.iter().zip(&worlds) {
            let passes = replay_in_passes(&pool, *act, *limit).await;
            assert!(*limit > 7 || passes > 2, "limit {limit}: {passes} passes");
        }
        let (whole, in_passes) = worlds.split_last().expect("four worlds");
        for (ids, limit) in in_passes {
            let differ = differing(&pool, &s, dora, ids, &whole.0).await;
            assert!(differ.is_empty(), "limit {limit}, {arcs:?}: {differ:?}");
        }
        assert_eq!(replay(&pool).await.pending, 0);
    }
}

/// The passes over a cycle longer than one of them end too, and so do those
/// over claims behind it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_replay_in_passes_over_a_cycle_ends(pool: PgPool) {
    let s = app_role(&pool).await;
    let (eve, _) = fixture::seed_human_operator(&pool, "cycle-author").await;
    let (dora, _) = fixture::seed_human_operator(&pool, "cycle-owner").await;
    let ring = [
        (0, 1),
        (1, 2),
        (2, 3),
        (3, 4),
        (4, 5),
        (5, 1),
        (3, 6),
        (6, 7),
    ];
    for limit in [0, 2, 1_000] {
        publicize_onto(&pool, &s, (eve, dora), 0.9, 7, &ring).await;
        let act = publicized(&pool).await.pop().expect("the act");
        replay_in_passes(&pool, act, limit).await;
        assert_eq!(replay(&pool).await.pending, 0, "limit {limit}");
    }
}

/// Write a `refutes` edge from `source` to `target` and its BBA on `tx`, which
/// stays open.
async fn wire_on(
    tx: &mut sqlx::PgConnection,
    pool: &PgPool,
    source: Uuid,
    agent: Uuid,
    target: Uuid,
) {
    let edge = refutes(tx, source, target).await;
    wire_link_on(tx, pool, edge, source, agent, target).await;
}

async fn refutes(conn: &mut sqlx::PgConnection, source: Uuid, target: Uuid) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', 'refutes') RETURNING id",
    )
    .bind(source)
    .bind(target)
    .fetch_one(conn)
    .await
    .expect("refutes")
}

async fn wire_link_on(
    tx: &mut sqlx::PgConnection,
    pool: &PgPool,
    edge: Uuid,
    source: Uuid,
    agent: Uuid,
    target: Uuid,
) {
    let (_scoped, bypass) = fixture::bypass(pool).await;
    let wired = epigraph_engine::edge_factor::auto_wire_ds_for_edge(
        tx, &bypass, edge, agent, source, target, "refutes",
    )
    .await
    .expect("wire");
    assert_eq!(
        wired,
        epigraph_engine::edge_factor::EdgeFactorOutcome::Wired,
        "PREMISE"
    );
}

/// `(pending, applied, continued, waiting)` of a run.
fn tally(r: &epigraph_engine::admin_cascade::ReplayReport) -> (usize, usize, usize, usize) {
    (r.pending, r.applied, r.continued, r.waiting.len())
}

/// A wire that read the moved claim before the act and commits after a replay:
/// the act stays open, and is listed with the server process it waits for,
/// until that transaction has ended and its BBA is replaced. So the target can
/// be published next, and shows nothing of the input left behind.
#[sqlx::test(migrations = "../../migrations")]
async fn a_wire_that_commits_after_the_replay_is_corrected(pool: PgPool) {
    let s = app_role(&pool).await;
    let (eve, _) = fixture::seed_human_operator(&pool, "late-wire-author").await;
    let (carol, _) = fixture::seed_agent_with_group(&pool, "late-wire-reader").await;
    let mut wrong = Vec::new();
    let mut read = Vec::new();
    for mass in [0.9, 0.1] {
        let from = write(&pool, &s, eve, &format!("moved {mass}"), "private", None).await;
        let to = write(&pool, &s, eve, &format!("target {mass}"), "private", None).await;
        hide_input(&pool, &s, eve, from, mass).await;
        let mut open = pool.begin().await.expect("begin");
        let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *open)
            .await
            .expect("pid");
        // The link is there already: an act on `from` waits for one being written.
        let edge = refutes(&mut pool.acquire().await.expect("acquire"), from, to).await;
        wire_link_on(&mut open, &pool, edge, from, eve, to).await;
        publicize(&pool, &s, eve, &[from])
            .await
            .expect("publicized");

        let first = replay(&pool).await;
        let second = replay(&pool).await;
        if (tally(&first), tally(&second)) != ((1, 0, 1, 1), (0, 0, 0, 1)) {
            wrong.push(format!("{mass}, while open: {first:?}, then {second:?}"));
        }
        if first.waiting.iter().any(|w| w.pids != [pid]) {
            wrong.push(format!("{mass}: waits for {:?}, not {pid}", first.waiting));
        }
        let summary = epigraph_db::repos::admin_cascade::pending_summary(&pool, 5)
            .await
            .expect("summary");
        if (summary.unwalked, summary.waiting) != (1, 1) || summary.oldest_waiting_age_s.is_none() {
            wrong.push(format!("{mass}, while open: {summary:?}"));
        }

        open.commit().await.expect("commit the wire");
        let third = replay(&pool).await;
        if tally(&third) != (1, 1, 0, 0) {
            wrong.push(format!("{mass}, once it ended: {third:?}"));
        }
        publicize(&pool, &s, eve, &[to]).await.expect("publicized");
        replay(&pool).await;
        if replay(&pool).await.pending != 0 {
            wrong.push(format!("{mass}: a finished act ran again"));
        }
        read.push(numbers(&pool, &s, carol, to, true).await);
    }
    if read[0] != read[1] {
        wrong.push(format!("the target: {} against {}", read[0], read[1]));
    }
    assert!(wrong.is_empty(), "{}: {wrong:#?}", wrong.len());
}

/// The same for a claim whose value a pass of the replay changes: a wire that
/// read it before and commits afterwards.
#[sqlx::test(migrations = "../../migrations")]
async fn a_wire_that_read_a_claim_before_a_pass_changed_it_is_corrected(pool: PgPool) {
    use epigraph_engine::admin_cascade::CascadeState;
    let s = app_role(&pool).await;
    let (eve, _) = fixture::seed_human_operator(&pool, "pass-wire-author").await;
    let (dora, _) = fixture::seed_human_operator(&pool, "pass-wire-owner").await;
    let chain: Vec<(usize, usize)> = (0..5).map(|i| (i, i + 1)).collect();
    let mut read = Vec::new();
    for mass in [0.9, 0.1] {
        let ids = publicize_onto(&pool, &s, (eve, dora), mass, 5, &chain).await;
        let onto = write(&pool, &s, dora, &format!("onto {mass}"), "public", None).await;
        let act = publicized(&pool).await.pop().expect("the act");
        let first = replay_pass(&pool, act, 2).await;
        assert_eq!(first.status, CascadeState::Continued, "PREMISE: {first:?}");

        let mut open = pool.begin().await.expect("begin");
        wire_on(&mut open, &pool, ids[5], dora, onto).await;
        for _ in 0..20 {
            let status = replay_pass(&pool, act, 2).await;
            assert_eq!(status.status, CascadeState::Continued, "{status:?}");
        }
        open.commit().await.expect("commit the wire");
        replay_in_passes(&pool, act, 2).await;
        read.push(numbers(&pool, &s, eve, onto, true).await);
    }
    assert_eq!(read[0], read[1]);
}

/// What an act waits for: the client transactions that can have written a
/// belief and were open when it was first followed up. Not one that only
/// reads, has done nothing, or wrote elsewhere, and not one that began later.
/// Nor does the act's repair wait: what the first walk can do is done, also
/// for the other acts of the run when one of them meets a claim that is held.
#[sqlx::test(migrations = "../../migrations")]
async fn an_open_transaction_holds_up_no_repair_it_does_not_have_to(
    options: sqlx::postgres::PgPoolOptions,
    connect: sqlx::postgres::PgConnectOptions,
) {
    // Up to five transactions stay open beside the calls.
    let pool = options
        .max_connections(20)
        .connect_with(connect)
        .await
        .expect("pool");
    let s = app_role(&pool).await;
    let (eve, _) = fixture::seed_human_operator(&pool, "open-author").await;
    let (dora, _) = fixture::seed_human_operator(&pool, "open-owner").await;
    let pair = [(0, 1)];
    let begin = |statement: &'static str| {
        let pool = pool.clone();
        async move {
            let mut tx = pool.begin().await.expect("begin");
            sqlx::query(statement)
                .execute(&mut *tx)
                .await
                .unwrap_or_else(|e| panic!("{statement}: {e}"));
            tx
        }
    };
    let on_claims = "SELECT 1 FROM claims LIMIT 1 FOR SHARE";

    // None of these can have written a belief.
    let harmless = [
        begin("SELECT count(*) FROM claims").await,
        begin("SELECT 1").await,
        begin("SELECT pg_current_xact_id(), count(*) FROM claims").await,
    ];
    let known = publicize_onto(&pool, &s, (eve, dora), 0.5, 1, &pair).await;
    let report = replay(&pool).await;
    assert_eq!(tally(&report), (1, 1, 0, 0), "{report:?}");

    // One that can: the repair is done, the act waits; a later one does not
    // prolong that.
    let writer = begin(on_claims).await;
    let ids = publicize_onto(&pool, &s, (eve, dora), 0.9, 1, &pair).await;
    let report = replay(&pool).await;
    assert_eq!(tally(&report), (1, 0, 1, 1), "{report:?}");
    assert!(differing(&pool, &s, dora, &ids, &known).await.is_empty());
    let later = begin(on_claims).await;
    let report = replay(&pool).await;
    assert_eq!(tally(&report), (0, 0, 0, 1), "{report:?}");
    writer.rollback().await.expect("end the first");
    let report = replay(&pool).await;
    assert_eq!(tally(&report), (1, 1, 0, 0), "{report:?}");
    later.rollback().await.expect("end the later one");

    // One that holds a claim the first of two acts has to repair.
    let blocked = publicize_onto(&pool, &s, (eve, dora), 0.9, 1, &pair).await;
    let free = publicize_onto(&pool, &s, (eve, dora), 0.9, 1, &pair).await;
    let mut holder = pool.begin().await.expect("begin");
    sqlx::query("SELECT 1 FROM claims WHERE id = $1 FOR UPDATE")
        .bind(blocked[1])
        .execute(&mut *holder)
        .await
        .expect("hold a claim downstream");
    let report = tokio::time::timeout(std::time::Duration::from_secs(120), replay(&pool))
        .await
        .expect("a held claim does not stop the run");
    assert_eq!(tally(&report), (2, 0, 2, 2), "{report:?}");
    assert!(differing(&pool, &s, dora, &free, &known).await.is_empty());
    holder.rollback().await.expect("let go");
    let report = replay(&pool).await;
    assert_eq!(tally(&report), (2, 2, 0, 0), "{report:?}");
    assert!(differing(&pool, &s, dora, &blocked, &known)
        .await
        .is_empty());
    for tx in harmless {
        tx.rollback().await.expect("end");
    }
}

/// An act repairs up to its limit of claims downstream; the replay finishes the
/// rest.
#[sqlx::test(migrations = "../../migrations")]
async fn an_act_leaves_the_claims_downstream_past_its_limit_to_the_replay(pool: PgPool) {
    let s = app_role(&pool).await;
    let (eve, _) = fixture::seed_human_operator(&pool, "wide-author").await;
    let from = write(&pool, &s, eve, "moved", "private", None).await;
    hide_input(&pool, &s, eve, from, 0.9).await;
    let past = 2;
    for i in 0..epigraph_engine::retraction_cascade::MAX_ACT_DOWNSTREAM + past {
        let to = write(&pool, &s, eve, &format!("target {i}"), "public", None).await;
        wire_refutation(&pool, from, eve, to).await;
    }
    let kinds = || async {
        let counts: Vec<i64> = sqlx::query_scalar(
            "SELECT count(*) FROM mass_functions m JOIN edges e ON e.id = m.slot_id \
              WHERE e.source_id = $1 AND m.slot_kind = 'edge' GROUP BY m.masses ORDER BY 1",
        )
        .bind(from)
        .fetch_all(&pool)
        .await
        .expect("the edge BBAs");
        counts
    };
    let all = i64::try_from(epigraph_engine::retraction_cascade::MAX_ACT_DOWNSTREAM + past)
        .expect("a small count");
    assert_eq!(kinds().await, vec![all], "PREMISE");
    publicize(&pool, &s, eve, &[from])
        .await
        .expect("publicized");
    assert_eq!(kinds().await, vec![2, all - 2], "the act");
    replay(&pool).await;
    assert_eq!(kinds().await, vec![all], "the replay");
}

/// The stored scoped row of a claim downstream is a fold of its BBAs too: the
/// replay writes it afresh.
#[sqlx::test(migrations = "../../migrations")]
async fn the_replay_writes_a_downstream_claims_scoped_row_afresh(pool: PgPool) {
    let s = app_role(&pool).await;
    let ours = team(&pool, "team").await;
    let (eve, _) = fixture::seed_human_operator(&pool, "down-scoped-admin").await;
    let (carol, _) = fixture::seed_agent_with_group(&pool, "down-scoped-other").await;
    add_member(&pool, ours, eve, "admin").await;
    let (binary, _) = frames(&pool).await;
    let mut served = Vec::new();
    for mass in [0.9, 0.1] {
        let from = write(&pool, &s, eve, &format!("moved {mass}"), "team", Some(ours)).await;
        let t = write(&pool, &s, carol, &format!("theirs {mass}"), "public", None).await;
        hide_input(&pool, &s, eve, from, mass).await;
        wire_refutation(&pool, from, eve, t).await;
        stale_scoped_row(&pool, t, binary, "global", None).await;
        let stale = served_scoped(&pool, &s, carol, t, "global", None).await;
        publicize(&pool, &s, eve, &[from])
            .await
            .expect("publicized");
        replay(&pool).await;
        let fresh = served_scoped(&pool, &s, carol, t, "global", None).await;
        assert!(fresh.is_some() && fresh != stale, "{stale:?} to {fresh:?}");
        served.push(numbers(&pool, &s, carol, t, true).await);
    }
    assert_eq!(served[0], served[1]);
}

/// What the replay cannot fold again for a claim downstream is gone, not left
/// as it was: a key with no input, a scope the claim's readers may not read, a
/// community that has an override by now, and the divergence record. That
/// holds for a claim the act left, one it repaired, and a moved claim fed by
/// the first. A community's own override is no fold of the claim's BBAs and
/// stays, and so do the rows of a claim no moved one feeds.
#[sqlx::test(migrations = "../../migrations")]
async fn the_replay_removes_the_stored_folds_it_cannot_write_again(pool: PgPool) {
    let s = app_role(&pool).await;
    let ours = team(&pool, "team").await;
    let (eve, _) = fixture::seed_human_operator(&pool, "gone-admin").await;
    let (carol, carols) = fixture::seed_agent_with_group(&pool, "gone-other").await;
    add_member(&pool, ours, eve, "admin").await;
    let (binary, _) = frames(&pool).await;
    let open = lens(&pool, "open", carol).await;
    let empty = lens(&pool, "no input", carol).await;
    let closed = lens(&pool, "not public", carol).await;
    sqlx::query("UPDATE perspectives SET owner_group_id = $2 WHERE id = $1")
        .bind(closed)
        .bind(carols)
        .execute(&pool)
        .await
        .expect("own the perspective");
    make_group_private(&pool, "perspectives", closed).await;
    let masses = serde_json::json!({ binary.to_string(): { "0": 0.99, "0,1": 0.01 } });
    let since = community_of(&pool, carols, &[open], Some(masses.clone())).await;
    let own = community_of(&pool, carols, &[open], Some(masses)).await;
    let mut worlds = Vec::new();
    let mut wrong = Vec::new();
    for mass in [0.9, 0.1] {
        let name = |n: &str| format!("{n} {mass}");
        let from = write(&pool, &s, eve, &name("moved"), "team", Some(ours)).await;
        let left = write(&pool, &s, carol, &name("left"), "public", None).await;
        let repaired = write(&pool, &s, eve, &name("repaired"), "public", None).await;
        let fed = write(&pool, &s, eve, &name("moved too"), "team", Some(ours)).await;
        let apart = write(&pool, &s, carol, &name("apart"), "public", None).await;
        hide_input(&pool, &s, eve, from, mass).await;
        for claim in [left, repaired, apart] {
            let ev = fixture::seed_evidence(&pool, claim, "observation").await;
            bba_under_lens(&pool, claim, binary, carol, open, ev, 0.7).await;
            bba_under_lens(&pool, claim, binary, carol, closed, ev, 0.7).await;
        }
        wire_refutation(&pool, from, eve, left).await;
        wire_refutation(&pool, from, eve, repaired).await;
        wire_refutation(&pool, left, carol, fed).await;
        for claim in [left, repaired, fed, apart] {
            stale_scoped_row(&pool, claim, binary, "global", None).await;
            for id in [open, empty, closed] {
                stale_scoped_row(&pool, claim, binary, "perspective", Some(id)).await;
            }
            for id in [since, own] {
                stale_scoped_row(&pool, claim, binary, "community", Some(id)).await;
            }
            DivergenceRepository::store(&pool, claim, binary, 0.15, 0.8, 0.4, None)
                .await
                .expect("a divergence record");
        }
        sqlx::query(
            "UPDATE ds_combined_beliefs SET strategy_used = 'override' WHERE scope_id = $1",
        )
        .bind(own)
        .execute(&pool)
        .await
        .expect("mark the override");

        publicize(&pool, &s, eve, &[from, fed])
            .await
            .expect("publicized");
        // What the act writes for a moved claim fed by one past its limit: a
        // fold of that claim's earlier value.
        let stale: Cache = (Some(0.15), Some(0.1), Some(0.2));
        sqlx::query(
            "UPDATE ds_combined_beliefs SET belief = 0.1, plausibility = 0.2, \
                                            pignistic_prob = 0.15 \
              WHERE claim_id = $1 AND scope_type = 'global'",
        )
        .bind(fed)
        .execute(&pool)
        .await
        .expect("an earlier fold");
        replay(&pool).await;

        for (claim, kept) in [
            (left, [1, 0, 0, 0, 1, 0]),
            (repaired, [1, 0, 0, 0, 1, 0]),
            // The act deleted all of a moved claim's; it has no BBA under a lens.
            (fed, [0, 0, 0, 0, 0, 0]),
            (apart, [1, 1, 1, 1, 1, 1]),
        ] {
            let mut rows = Vec::new();
            for id in [open, empty, closed, since, own] {
                rows.push(rows_at_scope(&pool, claim, id).await);
            }
            rows.push(divergence_rows(&pool, claim).await);
            if rows != kept {
                wrong.push(format!("{claim} of {mass}: {rows:?}, expected {kept:?}"));
            }
            let global = served_scoped(&pool, &s, carol, claim, "global", None).await;
            if global.is_none_or(|g| same(&g, &stale) != (claim == apart)) {
                wrong.push(format!("{claim} of {mass}: its global row"));
            }
        }
        worlds.push([left, repaired, fed]);
    }
    for i in 0..3 {
        let h = numbers(&pool, &s, carol, worlds[0][i], true).await;
        let l = numbers(&pool, &s, carol, worlds[1][i], true).await;
        if h != l {
            wrong.push(format!("claim {i}: {h} against {l}"));
        }
    }
    assert!(wrong.is_empty(), "{}: {wrong:#?}", wrong.len());
}

/// The same for a compound the act took a BBA from: its cache stays, the moved
/// claim gives it nothing any more, and its stored folds follow all the same.
#[sqlx::test(migrations = "../../migrations")]
async fn the_replay_reaches_the_stored_folds_of_a_compound_that_lost_its_input(pool: PgPool) {
    let s = app_role(&pool).await;
    let (eve, _) = fixture::seed_human_operator(&pool, "compound-author").await;
    let (binary, _) = frames(&pool).await;
    let from = write(&pool, &s, eve, "moved", "private", None).await;
    drop_bbas(&pool, from).await;
    hide_input(&pool, &s, eve, from, 0.9).await;
    let compound = write(&pool, &s, eve, "a compound", "public", None).await;
    let part = write(&pool, &s, eve, "its part", "public", None).await;
    decompose(&pool, compound, part).await;
    let edge = wire(&pool, from, eve, compound, "refutes").await;
    stale_scoped_row(&pool, compound, binary, "global", None).await;
    let empty = lens(&pool, "no input", eve).await;
    stale_scoped_row(&pool, compound, binary, "perspective", Some(empty)).await;
    DivergenceRepository::store(&pool, compound, binary, 0.15, 0.8, 0.4, None)
        .await
        .expect("a divergence record");
    let folded_at = || async {
        sqlx::query_scalar::<_, Option<chrono::DateTime<chrono::Utc>>>(
            "SELECT belief_folded_at FROM claims WHERE id = $1",
        )
        .bind(compound)
        .fetch_one(&pool)
        .await
        .expect("when it was folded")
    };
    let before = folded_at().await;
    publicize(&pool, &s, eve, &[from])
        .await
        .expect("publicized");
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM mass_functions WHERE slot_id = $1")
        .bind(edge)
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!((left, folded_at().await), (0, before), "PREMISE");
    replay(&pool).await;
    assert_eq!(rows_at_scope(&pool, compound, empty).await, 0);
    assert_eq!(divergence_rows(&pool, compound).await, 0);
    let stale: Cache = (Some(0.15), Some(0.1), Some(0.2));
    let global = served_scoped(&pool, &s, eve, compound, "global", None).await;
    assert!(global.is_some_and(|g| !same(&g, &stale)));
}

/// A compound of another owner that takes evidence between the act and the
/// replay: the fold that writes takes in the BBA the act could not replace.
/// The replay leaves nothing of it, in the compound or in the claim it feeds,
/// and keeps a compound's cache that is a fold of what the compound holds now.
#[sqlx::test(migrations = "../../migrations")]
async fn the_replay_settles_a_compound_that_folded_an_input_it_replaces(pool: PgPool) {
    let s = app_role(&pool).await;
    let (eve, _) = fixture::seed_human_operator(&pool, "window-author").await;
    let (dora, _) = fixture::seed_human_operator(&pool, "window-owner").await;
    let mut worlds = Vec::new();
    for mass in [0.9, 0.1] {
        let name = |n: &str| format!("{n} {mass}");
        let from = write(&pool, &s, eve, &name("moved"), "private", None).await;
        hide_input(&pool, &s, eve, from, mass).await;
        let compound = write(&pool, &s, dora, &name("compound"), "public", None).await;
        let part = write(&pool, &s, dora, &name("part"), "public", None).await;
        decompose(&pool, compound, part).await;
        let after = write(&pool, &s, dora, &name("after"), "public", None).await;
        wire_refutation(&pool, from, dora, compound).await;
        publicize(&pool, &s, eve, &[from])
            .await
            .expect("publicized");
        support_through_mcp(&pool, &s, dora, compound).await;
        wire_refutation(&pool, compound, dora, after).await;
        worlds.push([from, compound, after]);
    }
    // `truth_value` is the evidence writer's, and no replay's.
    let read = || async {
        let mut read = Vec::new();
        for ids in &worlds {
            let mut world = Vec::new();
            for id in &ids[1..] {
                world.push(numbers(&pool, &s, eve, *id, false).await);
            }
            read.push(world);
        }
        read
    };
    let before = read().await;
    for (one, other) in before[0].iter().zip(&before[1]) {
        assert_ne!(one, other, "PREMISE: the fold took the old BBA in");
    }
    replay(&pool).await;
    let settled = read().await;
    assert_eq!(settled[0], settled[1]);

    // A compound wired since holds the BBA of the new value, and its evidence
    // folds that one: a replay that reaches it finds nothing to change.
    let [from, ..] = worlds[0];
    let compound = write(&pool, &s, dora, "a later compound", "public", None).await;
    let part = write(&pool, &s, dora, "its part", "public", None).await;
    decompose(&pool, compound, part).await;
    wire_refutation(&pool, from, dora, compound).await;
    refute_through_mcp(&pool, &s, dora, compound).await;
    let folded = cache(&pool, compound).await;
    assert!(!vacuous(&folded), "PREMISE: {folded:?}");
    sqlx::query(
        "INSERT INTO security_events (event_type, agent_id, success, details, created_at) \
         SELECT event_type, agent_id, success, details, now() FROM security_events \
          WHERE event_type = 'claim.publicized' AND details::text LIKE '%' || $1 || '%'",
    )
    .bind(from.to_string())
    .execute(&pool)
    .await
    .expect("the same act again");
    let again = replay(&pool).await;
    assert_eq!((again.pending, again.applied), (1, 1), "PREMISE: {again:?}");
    assert_eq!(cache(&pool, compound).await, folded);
}

/// Edges wired from a claim while an act on it runs, to a claim the act knows and
/// to one it does not: each wire waits for the act, because its link locks the moved
/// claim (544), and derives its BBA from the new value. (A third connection holds
/// the moved claim's evidence, which stops the act after it has its first locks.)
#[sqlx::test(migrations = "../../migrations")]
async fn an_edge_wired_while_the_act_runs_ends_on_the_new_value(
    pool_opts: sqlx::postgres::PgPoolOptions,
    conn_opts: sqlx::postgres::PgConnectOptions,
) {
    let pool = pool_opts
        .max_connections(12)
        .connect_with(conn_opts)
        .await
        .expect("pool");
    let s = std::sync::Arc::new(app_role(&pool).await);
    let (eve, _) = fixture::seed_human_operator(&pool, "race-author").await;
    let masses = |edge: Uuid| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, serde_json::Value>(
                "SELECT masses FROM mass_functions WHERE slot_kind = 'edge' AND slot_id = $1",
            )
            .bind(edge)
            .fetch_one(&pool)
            .await
            .expect("the edge's BBA")
        }
    };
    let mut worlds = Vec::new();
    for mass in [0.9, 0.1] {
        let mut ids = Vec::new();
        for name in ["moved", "known", "unknown"] {
            let text = format!("{name} {mass}");
            ids.push(write(&pool, &s, eve, &text, "private", None).await);
        }
        let (from, known, unknown) = (ids[0], ids[1], ids[2]);
        hide_input(&pool, &s, eve, from, mass).await;
        wire_refutation(&pool, from, eve, known).await;

        let mut held = pool.begin().await.expect("begin");
        sqlx::query("SELECT 1 FROM evidence WHERE claim_id = $1 FOR UPDATE")
            .bind(from)
            .execute(&mut *held)
            .await
            .expect("hold the evidence");
        let act = {
            let (pool, s) = (pool.clone(), s.clone());
            tokio::spawn(async move {
                publicize(&pool, &s, eve, &[from])
                    .await
                    .map(|_| ())
                    .map_err(|e| e.message.to_string())
            })
        };
        until_waiting(&pool, 1, &act).await;
        let mut wires = Vec::new();
        for (n, to) in [(2, known), (3, unknown)] {
            let (all, pool) = (pool.clone(), pool.clone());
            wires.push(tokio::spawn(async move {
                wire(&pool, from, eve, to, "supports").await
            }));
            until_waiting(&all, n, &wires[wires.len() - 1]).await;
        }
        held.commit().await.expect("release");
        act.await.expect("the act's task").expect("publicized");
        let mut wired = Vec::new();
        for wire in wires {
            wired.push(wire.await.expect("the wire's task"));
        }
        worlds.push((wired[0], wired[1], known, unknown));
    }
    let [(k, u, known, unknown), (k_low, u_low, known_low, unknown_low)] = worlds[..] else {
        panic!("two worlds");
    };
    for (high, low) in [(k, k_low), (u, u_low)] {
        assert_eq!(masses(high).await, masses(low).await, "right after the act");
    }
    let report = replay(&pool).await;
    assert_eq!((report.pending, report.applied), (2, 2), "{report:?}");
    for (high, low) in [(known, known_low), (unknown, unknown_low)] {
        assert_eq!(
            numbers(&pool, &s, eve, high, true).await,
            numbers(&pool, &s, eve, low, true).await,
        );
    }
}

/// An act is followed up however long the replay was away, and counted until
/// it is. One from before the fixed first act is historical: neither.
#[sqlx::test(migrations = "../../migrations")]
async fn an_act_waits_for_the_replay_without_a_time_limit_and_is_counted(pool: PgPool) {
    use epigraph_db::repos::admin_cascade::{pending_summary, WIDENING_ACTS_FROM};
    let s = app_role(&pool).await;
    let (eve, _) = fixture::seed_human_operator(&pool, "old-author").await;
    let (dora, _) = fixture::seed_human_operator(&pool, "old-owner").await;
    let mut targets = Vec::new();
    for seconds in [1.0, -1.0] {
        let from = write(&pool, &s, eve, &format!("moved {seconds}"), "private", None).await;
        hide_input(&pool, &s, eve, from, 0.9).await;
        let to = write(
            &pool,
            &s,
            dora,
            &format!("theirs {seconds}"),
            "public",
            None,
        )
        .await;
        wire_refutation(&pool, from, dora, to).await;
        publicize(&pool, &s, eve, &[from])
            .await
            .expect("publicized");
        let mut tx = pool.begin().await.expect("begin");
        sqlx::query("SET LOCAL session_replication_role = replica")
            .execute(&mut *tx)
            .await
            .expect("the audit table is append-only");
        let aged = sqlx::query(
            "UPDATE security_events SET created_at = $2::timestamptz + make_interval(secs => $3) \
              WHERE event_type = 'claim.publicized' AND details->'claim_ids' ? $1",
        )
        .bind(from.to_string())
        .bind(WIDENING_ACTS_FROM)
        .bind(seconds)
        .execute(&mut *tx)
        .await
        .expect("age the act")
        .rows_affected();
        assert_eq!(aged, 1, "PREMISE");
        tx.commit().await.expect("commit");
        targets.push(to);
    }
    let edge_bba = |claim: Uuid| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, Uuid>(
                "SELECT id FROM mass_functions WHERE claim_id = $1 AND slot_kind = 'edge'",
            )
            .bind(claim)
            .fetch_one(&pool)
            .await
            .expect("the edge's BBA")
        }
    };
    let before = [edge_bba(targets[0]).await, edge_bba(targets[1]).await];
    let summary = pending_summary(&pool, 5).await.expect("summary");
    assert_eq!((summary.pending, summary.unwalked), (0, 1), "{summary:?}");
    assert!(
        summary.oldest_unwalked_age_s.is_some_and(|age| age > 0),
        "{summary:?}"
    );
    let report = replay(&pool).await;
    assert_eq!((report.pending, report.applied), (1, 1), "{report:?}");
    assert_ne!(edge_bba(targets[0]).await, before[0], "derived anew");
    assert_eq!(edge_bba(targets[1]).await, before[1], "historical");
    let summary = pending_summary(&pool, 5).await.expect("summary");
    assert_eq!((summary.pending, summary.unwalked), (0, 0), "{summary:?}");
    assert_eq!(summary.oldest_unwalked_age_s, None);
}

/// Wait until `n` backends of this database wait on a lock, or sleep between two
/// looks at a row (what an act does, migration 545); panic when `task`
/// finishes first or the deadline passes.
async fn until_waiting<T>(pool: &PgPool, n: i64, task: &tokio::task::JoinHandle<T>) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    loop {
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity \
              WHERE datname = current_database() \
                AND (wait_event_type = 'Lock' OR wait_event = 'PgSleep') \
                AND pid <> pg_backend_pid()",
        )
        .fetch_one(pool)
        .await
        .expect("read pg_stat_activity");
        if waiting >= n {
            return;
        }
        assert!(!task.is_finished(), "finished before it met a lock");
        assert!(std::time::Instant::now() < deadline, "never met a lock");
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
    }
}

/// A share locks the claims next to the moved one and those downstream of it
/// in one id order: waiting for a claim that sorts before the moved one and
/// before the one downstream, it holds neither.
#[sqlx::test(migrations = "../../migrations")]
async fn a_share_waits_for_a_neighbour_before_it_holds_a_later_claim(pool: PgPool) {
    let s = app_role(&pool).await;
    let t = team(&pool, "team").await;
    let (eve, _) = fixture::seed_human_operator(&pool, "order-author").await;
    add_member(&pool, t, eve, "writer").await;
    let mut ids = Vec::new();
    for n in 0..3 {
        ids.push(write(&pool, &s, eve, &format!("in order {n}"), "private", None).await);
    }
    ids.sort();
    let (neighbour, moved, downstream) = (ids[0], ids[1], ids[2]);
    wire_refutation(&pool, moved, eve, downstream).await;
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', 'supports')",
    )
    .bind(neighbour)
    .bind(moved)
    .execute(&pool)
    .await
    .expect("join the neighbour");

    for hull in [false, true] {
        let mut held = pool.begin().await.expect("begin");
        sqlx::query("SELECT 1 FROM claims WHERE id = $1 FOR NO KEY UPDATE")
            .bind(neighbour)
            .execute(&mut *held)
            .await
            .expect("hold the neighbour");
        let act = {
            let (scoped, v) = (s.scoped.clone(), viewer(&pool, eve).await);
            tokio::spawn(async move {
                let mut tx = scoped.begin_as(&v).await.expect("begin");
                let done = epigraph_engine::visibility_act::share_claims_with_team(
                    &mut tx,
                    &v,
                    &[moved],
                    t,
                    "in order",
                    hull,
                    None,
                )
                .await
                .map(|o| o.results.into_iter().map(|o| o.outcome).collect::<Vec<_>>())
                .map_err(|e| e.to_string());
                tx.rollback().await.expect("rollback");
                done
            })
        };
        until_waiting(&pool, 1, &act).await;
        let free: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM (SELECT 1 FROM claims WHERE id = ANY($1) \
                                    FOR NO KEY UPDATE SKIP LOCKED) l",
        )
        .bind(vec![moved, downstream])
        .fetch_one(&pool)
        .await
        .expect("free claims");
        held.commit().await.expect("release");
        let done = act.await.expect("the act's task");
        assert_eq!(done, Ok(vec!["shared".to_string()]), "hull {hull}");
        assert_eq!(free, 2, "hull {hull}: it holds a later claim as it waits");
    }
}

/// An act on a claim, and the marking of a duplicate that supports or refutes
/// it, at the same time. The mark waits for a lock held by the act. A share
/// that encounters the mark's lock on a newly reachable claim can ask for a
/// retry. Both operations must finish and the BBA must follow the moved edge.
/// The third connection holds the claim's evidence to stop the act mid-flight.
#[sqlx::test(migrations = "../../migrations")]
async fn an_act_and_a_mark_that_meet_on_a_claim_both_finish(
    pool_opts: sqlx::postgres::PgPoolOptions,
    conn_opts: sqlx::postgres::PgConnectOptions,
) {
    let pool = pool_opts
        .max_connections(12)
        .connect_with(conn_opts)
        .await
        .expect("pool");
    let s = std::sync::Arc::new(app_role(&pool).await);
    let t = team(&pool, "team").await;
    let (eve, _) = fixture::seed_human_operator(&pool, "meet-author").await;
    add_member(&pool, t, eve, "writer").await;
    for into_team in [false, true] {
        let duplicate = write(
            &pool,
            &s,
            eve,
            &format!("the duplicate, {into_team}"),
            "private",
            None,
        )
        .await;
        let canonical = write(
            &pool,
            &s,
            eve,
            &format!("the canonical, {into_team}"),
            "private",
            None,
        )
        .await;
        let target = write(
            &pool,
            &s,
            eve,
            &format!("what they refute, {into_team}"),
            "private",
            None,
        )
        .await;
        for id in [duplicate, canonical] {
            if into_team {
                share(&pool, &s, eve, &[id], t).await.expect("shared");
            } else {
                publicize(&pool, &s, eve, &[id]).await.expect("publicized");
            }
        }
        wire_refutation(&pool, duplicate, eve, target).await;

        let before = tenancy(&pool, "claims", target).await;
        let mut held = pool.begin().await.expect("begin");
        let rows = sqlx::query("SELECT 1 FROM evidence WHERE claim_id = $1 FOR UPDATE")
            .bind(target)
            .execute(&mut *held)
            .await
            .expect("hold the evidence")
            .rows_affected();
        assert_eq!(rows, 1, "PREMISE");
        let act = {
            let (pool, s) = (pool.clone(), s.clone());
            tokio::spawn(async move {
                if into_team {
                    share(&pool, &s, eve, &[target], t).await
                } else {
                    publicize(&pool, &s, eve, &[target]).await
                }
            })
        };
        until_waiting(&pool, 1, &act).await;
        let mark = {
            let pool = pool.clone();
            tokio::spawn(async move {
                let (_scoped, bypass) = fixture::bypass(&pool).await;
                epigraph_engine::retraction_cascade::mark_duplicate_with_cascade(
                    &mut pool.acquire().await.expect("acquire"),
                    &bypass,
                    duplicate,
                    canonical,
                )
                .await
            })
        };
        until_waiting(&pool, 2, &mark).await;
        held.commit().await.expect("release");
        let acted = act.await.expect("the act's task");
        let marked = mark.await.expect("the mark's task").expect("the mark");
        assert!(
            marked.errors.is_empty(),
            "into_team={into_team}: {marked:?}"
        );
        if let Err(err) = acted {
            assert!(into_team, "publicize failed: {err:?}");
            assert_eq!(
                err.message,
                epigraph_core::lock_conflict::SHARE_LATE_CLAIM_RETRY,
                "{err:?}"
            );
            let data = err.data.expect("structured retry details");
            assert_eq!(data["code"], "lock_conflict");
            assert_eq!(data["retryable"], true);
            assert_eq!(tenancy(&pool, "claims", target).await, before);
            share(&pool, &s, eve, &[target], t)
                .await
                .expect("share succeeds after the mark finishes");
        }
        if into_team {
            assert_eq!(tenancy(&pool, "claims", target).await, ("group".into(), t));
        }
        let edges: Vec<Uuid> = sqlx::query_scalar(
            "SELECT e.source_id FROM mass_functions m JOIN edges e ON e.id = m.slot_id \
              WHERE m.claim_id = $1 AND m.slot_kind = 'edge'",
        )
        .bind(target)
        .fetch_all(&pool)
        .await
        .expect("the target's edge BBAs");
        assert_eq!(edges, vec![canonical], "into_team={into_team}");
    }
}

/// The home groups whose share lock some transaction of this database holds.
async fn share_locks_held(pool: &PgPool) -> Vec<Uuid> {
    sqlx::query_scalar(
        "SELECT g.id FROM groups g JOIN pg_locks l \
             ON l.locktype = 'advisory' AND l.objsubid = 1 AND l.granted \
            AND l.database = (SELECT oid FROM pg_database WHERE datname = current_database()) \
            AND ((l.classid::bigint << 32) | l.objid::bigint) \
                = hashtextextended('epigraph.share_hull:' || g.id::text, 0)",
    )
    .fetch_all(pool)
    .await
    .expect("read pg_locks")
}

/// Two shares by one person that meet on a claim, the first stopped after it
/// has locked its claims and before its definer runs: the second waits for the
/// person's group, not for a claim, and both finish. Another person's share
/// does not wait for either. (The third connection holds the edge between the
/// claims, which the first locks after them.)
#[sqlx::test(migrations = "../../migrations")]
async fn a_share_takes_its_group_lock_before_any_claim_lock(
    pool_opts: sqlx::postgres::PgPoolOptions,
    conn_opts: sqlx::postgres::PgConnectOptions,
) {
    let pool = pool_opts
        .max_connections(12)
        .connect_with(conn_opts)
        .await
        .expect("pool");
    let s = std::sync::Arc::new(app_role(&pool).await);
    let t = team(&pool, "team").await;
    let (eve, eves) = fixture::seed_human_operator(&pool, "share-first").await;
    let (ann, anns) = fixture::seed_human_operator(&pool, "share-apart").await;
    for person in [eve, ann] {
        add_member(&pool, t, person, "writer").await;
    }
    let source = write(&pool, &s, eve, "what supports it", "private", None).await;
    let target = write(&pool, &s, eve, "what it supports", "private", None).await;
    let apart = write(&pool, &s, ann, "another person's draft", "private", None).await;
    let edge = wire(&pool, source, eve, target, "supports").await;

    let mut held = pool.begin().await.expect("begin");
    sqlx::query("SELECT 1 FROM edges WHERE id = $1 FOR UPDATE")
        .bind(edge)
        .fetch_one(&mut *held)
        .await
        .expect("hold the edge");
    let sharing = |claim: Uuid| {
        let (pool, s) = (pool.clone(), s.clone());
        tokio::spawn(async move {
            share(&pool, &s, eve, &[claim], t)
                .await
                .map_err(|e| e.message.to_string())
        })
    };
    let first = sharing(source);
    until_waiting(&pool, 1, &first).await;
    let locked_first = share_locks_held(&pool).await;
    let second = sharing(target);
    until_waiting(&pool, 2, &second).await;
    // Bounded: were it to wait for the others, it would wait for `held`.
    let other = tokio::time::timeout(
        std::time::Duration::from_secs(60),
        share(&pool, &s, ann, &[apart], t),
    )
    .await
    .expect("another person's share does not wait");
    held.commit().await.expect("release");

    let first = first.await.expect("the first share's task");
    let second = second.await.expect("the second share's task");
    assert!(first.is_ok(), "the first share: {first:?}");
    assert!(second.is_ok(), "the second share: {second:?}");
    other.expect("another person's share");
    assert_eq!(locked_first, vec![eves], "not {anns}, nor any other group");
    for claim in [source, target, apart] {
        assert_eq!(tenancy(&pool, "claims", claim).await, group(t));
    }
}

/// [`replay_pass`] on a task of its own.
fn replaying(
    pool: &PgPool,
    act: Uuid,
    limit: usize,
) -> tokio::task::JoinHandle<epigraph_engine::admin_cascade::CascadeStatus> {
    let pool = pool.clone();
    tokio::spawn(async move { replay_pass(&pool, act, limit).await })
}

/// A lock wait that runs out makes the act wait, whichever row is held: an
/// edge or a BBA held by a transaction that touches no claim, as well as a
/// claim. The run names the holder's server process, and the repair is done
/// once it has ended.
#[sqlx::test(migrations = "../../migrations")]
async fn a_held_edge_or_bba_makes_the_act_wait_and_not_fail(
    options: sqlx::postgres::PgPoolOptions,
    connect: sqlx::postgres::PgConnectOptions,
) {
    let pool = options
        .max_connections(12)
        .connect_with(connect)
        .await
        .expect("pool");
    let s = app_role(&pool).await;
    let (eve, _) = fixture::seed_human_operator(&pool, "held-author").await;
    let (dora, _) = fixture::seed_human_operator(&pool, "held-owner").await;
    let known = publicize_onto(&pool, &s, (eve, dora), 0.5, 1, &[(0, 1)]).await;
    replay(&pool).await;
    for hold in [
        "SELECT pg_backend_pid() FROM edges WHERE target_id = $1 FOR UPDATE",
        "SELECT pg_backend_pid() FROM mass_functions WHERE claim_id = $1 FOR UPDATE",
    ] {
        let ids = publicize_onto(&pool, &s, (eve, dora), 0.9, 1, &[(0, 1)]).await;
        let mut held = pool.begin().await.expect("begin");
        let pid: i32 = sqlx::query_scalar(hold)
            .bind(ids[1])
            .fetch_one(&mut *held)
            .await
            .expect("hold a row");
        let report = replay(&pool).await;
        assert_eq!(
            (tally(&report), report.failed),
            ((1, 0, 1, 1), 0),
            "{hold}: {report:?}"
        );
        assert_eq!(report.waiting[0].pids, [pid], "{hold}");
        held.rollback().await.expect("let go");
        let report = replay(&pool).await;
        assert_eq!(tally(&report), (1, 1, 0, 0), "{hold}: {report:?}");
        assert!(
            differing(&pool, &s, dora, &ids, &known).await.is_empty(),
            "{hold}"
        );
    }
}

/// A round is followed by another when any of its passes changed a value, not
/// only its last: a wire reads a claim while the first pass changes it, the
/// last pass changes nothing, and the act waits for that wire and replaces its
/// BBA. (The audit table, locked, stops the first pass before it commits.)
#[sqlx::test(migrations = "../../migrations")]
async fn a_change_in_an_early_pass_calls_for_another_round(
    options: sqlx::postgres::PgPoolOptions,
    connect: sqlx::postgres::PgConnectOptions,
) {
    use epigraph_engine::admin_cascade::CascadeState;
    let pool = options
        .max_connections(12)
        .connect_with(connect)
        .await
        .expect("pool");
    let s = app_role(&pool).await;
    let (eve, _) = fixture::seed_human_operator(&pool, "early-author").await;
    let (dora, _) = fixture::seed_human_operator(&pool, "early-owner").await;
    let mut read = Vec::new();
    for mass in [0.9, 0.1] {
        let ids = publicize_onto(&pool, &s, (eve, dora), mass, 1, &[(0, 1)]).await;
        let onto = write(&pool, &s, dora, &format!("onto {mass}"), "public", None).await;
        let act = publicized(&pool).await.pop().expect("the act");
        let mut stop = pool.begin().await.expect("begin");
        sqlx::query("LOCK TABLE security_events IN SHARE MODE")
            .execute(&mut *stop)
            .await
            .expect("stop the audit rows");
        let first = replaying(&pool, act, 0);
        until_waiting(&pool, 1, &first).await;
        let mut open = pool.begin().await.expect("begin");
        wire_on(&mut open, &pool, ids[1], dora, onto).await;
        stop.rollback().await.expect("go on");
        let first = first.await.expect("the first pass's task");
        assert_eq!(first.status, CascadeState::Continued, "PREMISE: {first:?}");

        let last = replay_pass(&pool, act, 0).await;
        assert_eq!(last.status, CascadeState::Continued, "{mass}: {last:?}");
        open.commit().await.expect("commit the wire");
        replay_in_passes(&pool, act, 0).await;
        read.push(numbers(&pool, &s, eve, onto, true).await);
    }
    assert_eq!(read[0], read[1]);
}

/// An edge wired onto a claim the pass has not locked, after the pass chose its
/// claims: its source is where the next pass starts. (The transaction that
/// wires it holds the source, which stops the pass at its locks.)
#[sqlx::test(migrations = "../../migrations")]
async fn the_next_pass_starts_from_the_source_of_an_edge_wired_meanwhile(
    options: sqlx::postgres::PgPoolOptions,
    connect: sqlx::postgres::PgConnectOptions,
) {
    use epigraph_engine::admin_cascade::CascadeState;
    let pool = options
        .max_connections(12)
        .connect_with(connect)
        .await
        .expect("pool");
    let s = app_role(&pool).await;
    let (eve, _) = fixture::seed_human_operator(&pool, "meanwhile-author").await;
    let (dora, _) = fixture::seed_human_operator(&pool, "meanwhile-owner").await;
    let mut read = Vec::new();
    for mass in [0.9, 0.1] {
        let ids = publicize_onto(&pool, &s, (eve, dora), mass, 1, &[(0, 1)]).await;
        let onto = write(&pool, &s, dora, &format!("onto {mass}"), "public", None).await;
        let act = publicized(&pool).await.pop().expect("the act");
        let mut open = pool.begin().await.expect("begin");
        sqlx::query("SELECT 1 FROM claims WHERE id = $1 FOR UPDATE")
            .bind(ids[1])
            .execute(&mut *open)
            .await
            .expect("hold the source");
        let pass = replaying(&pool, act, 1_000);
        until_waiting(&pool, 1, &pass).await;
        wire_on(&mut open, &pool, ids[1], dora, onto).await;
        open.commit().await.expect("commit the wire");
        let pass = pass.await.expect("the pass's task");
        assert_eq!(pass.status, CascadeState::Continued, "{pass:?}");
        let progress = epigraph_db::repos::admin_cascade::widening_progress(&pool, act)
            .await
            .expect("read the progress")
            .expect("a progress row");
        assert_eq!(progress.next, [ids[1]], "{progress:?}");

        replay_in_passes(&pool, act, 1_000).await;
        read.push(numbers(&pool, &s, eve, onto, true).await);
    }
    assert_eq!(read[0], read[1]);
}

/// A compound whose cache was vacated and which takes evidence again keeps the
/// label of the vacated cache beside the new numbers. A later act that reaches
/// it judges the numbers, and the value stays.
#[sqlx::test(migrations = "../../migrations")]
async fn a_vacated_compound_that_takes_evidence_again_keeps_its_value(pool: PgPool) {
    let s = app_role(&pool).await;
    let (eve, _) = fixture::seed_human_operator(&pool, "again-author").await;
    let (dora, _) = fixture::seed_human_operator(&pool, "again-owner").await;
    let from = write(&pool, &s, eve, "moved", "private", None).await;
    hide_input(&pool, &s, eve, from, 0.9).await;
    let compound = write(&pool, &s, dora, "compound", "public", None).await;
    let part = write(&pool, &s, dora, "part", "public", None).await;
    decompose(&pool, compound, part).await;
    wire_refutation(&pool, from, dora, compound).await;
    publicize(&pool, &s, eve, &[from])
        .await
        .expect("publicized");
    support_through_mcp(&pool, &s, dora, compound).await;
    replay(&pool).await;
    let vacated = cache(&pool, compound).await;
    assert!(vacuous(&vacated), "PREMISE: {vacated:?}");

    sqlx::query(
        "INSERT INTO security_events (event_type, agent_id, success, details, created_at) \
         SELECT event_type, agent_id, success, details, now() FROM security_events \
          WHERE event_type = 'claim.publicized'",
    )
    .execute(&pool)
    .await
    .expect("a second act");
    refute_through_mcp(&pool, &s, dora, compound).await;
    let folded = cache(&pool, compound).await;
    assert!(!vacuous(&folded), "PREMISE: {folded:?}");
    let label: Option<String> =
        sqlx::query_scalar("SELECT classification FROM claims WHERE id = $1")
            .bind(compound)
            .fetch_one(&pool)
            .await
            .expect("the label");
    assert_eq!(label.as_deref(), Some("not_enough_info"), "PREMISE");
    let again = replay(&pool).await;
    assert_eq!((again.pending, again.applied), (1, 1), "PREMISE: {again:?}");
    assert_eq!(cache(&pool, compound).await, folded);
}

/// The lock a share takes first is the one its definer takes: the definer adds
/// no second one. And it is the lock of the group the session's claims go home
/// to, which for an operated agent is its operator's.
#[sqlx::test(migrations = "../../migrations")]
async fn the_share_lock_is_the_definers_and_an_operated_agents_is_its_operators(pool: PgPool) {
    let s = app_role(&pool).await;
    let t = team(&pool, "team").await;
    let (human, human_home, crew) = operated(&pool, "share-lock").await;
    add_member(&pool, t, human, "writer").await;
    let draft = write(&pool, &s, human, "a draft", "private", None).await;
    let own =
        "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND pid = pg_backend_pid()";

    let mut conn = s
        .scoped
        .acquire_as(&viewer(&pool, human).await)
        .await
        .expect("stamped");
    let mut tx = sqlx::Acquire::begin(&mut *conn).await.expect("begin");
    epigraph_db::ClaimRepository::lock_share_home_group_conn(&mut tx)
        .await
        .expect("lock");
    let first: i64 = sqlx::query_scalar(own)
        .fetch_one(&mut *tx)
        .await
        .expect("count");
    assert_eq!(share_locks_held(&pool).await, [human_home]);
    let moved = sqlx::query("SELECT * FROM epigraph_share_claims_with_team($1, $2, 'r', true)")
        .bind(vec![draft])
        .bind(t)
        .fetch_all(&mut *tx)
        .await
        .expect("share")
        .len();
    let then: i64 = sqlx::query_scalar(own)
        .fetch_one(&mut *tx)
        .await
        .expect("count");
    assert_eq!((first, then, moved), (1, 1, 1));
    tx.rollback().await.expect("release");
    drop(conn);

    let mut conn = s
        .scoped
        .acquire_as(&viewer(&pool, crew).await)
        .await
        .expect("stamped");
    let mut tx = sqlx::Acquire::begin(&mut *conn).await.expect("begin");
    epigraph_db::ClaimRepository::lock_share_home_group_conn(&mut tx)
        .await
        .expect("lock");
    assert_eq!(share_locks_held(&pool).await, [human_home]);
}

/// `agent` adds `times` certain observations for `claim`, or against it.
async fn certain_evidence(
    pool: &PgPool,
    s: &AppRole,
    agent: Uuid,
    claim: Uuid,
    supports: bool,
    times: usize,
) {
    for _ in 0..times {
        update_with_evidence(
            &s.server,
            &viewer(pool, agent).await,
            UpdateWithEvidenceParams {
                submission_id: None,
                claim_id: claim.to_string(),
                canonical_name: None,
                step_index: None,
                evidence_data: format!("a certain observation {}", Uuid::new_v4()),
                evidence_type: "empirical".to_string(),
                supports,
                strength: 1.0,
                source_url: None,
                labels: vec![],
            },
            Some(&token(agent)),
        )
        .await
        .expect("evidence");
    }
}

/// A public compound whose cache is older than the act keeps it, and so does
/// the claim it supports: the act replaces an edge BBA that cache cannot hold.
/// Whether the moved claim leaves an input behind or not, and whether the
/// compound's value comes from evidence or from its submission.
#[sqlx::test(migrations = "../../migrations")]
async fn the_replay_keeps_a_compounds_cache_written_before_the_act(pool: PgPool) {
    let s = app_role(&pool).await;
    let (eve, _) = fixture::seed_human_operator(&pool, "clean-author").await;
    let (dora, _) = fixture::seed_human_operator(&pool, "clean-owner").await;
    for (hidden, evidence) in [(true, true), (false, true), (true, false), (false, false)] {
        let shape = format!("hidden={hidden} evidence={evidence}");
        let name = |n: &str| format!("{n} {shape}");
        let from = write(&pool, &s, eve, &name("moved"), "private", None).await;
        if hidden {
            hide_input(&pool, &s, eve, from, 0.9).await;
        }
        let compound = write(&pool, &s, dora, &name("compound"), "public", None).await;
        if evidence {
            support_through_mcp(&pool, &s, dora, compound).await;
        }
        let part = write(&pool, &s, dora, &name("part"), "public", None).await;
        decompose(&pool, compound, part).await;
        let after = write(&pool, &s, dora, &name("after"), "public", None).await;
        wire(&pool, compound, dora, after, "supports").await;
        wire_refutation(&pool, from, dora, compound).await;
        let before = [cache(&pool, compound).await, cache(&pool, after).await];
        assert!(!before.iter().any(vacuous), "PREMISE: {before:?}");
        publicize(&pool, &s, eve, &[from])
            .await
            .expect("publicized");
        let report = replay(&pool).await;
        assert_eq!(tally(&report), (1, 1, 0, 0), "{shape}: {report:?}");
        assert_eq!(
            [cache(&pool, compound).await, cache(&pool, after).await],
            before,
            "{shape}"
        );
    }
}

/// Where the fold time does not show whether a compound's cache was written
/// since the act, the replay judges it: a fold time that is unknown, and a
/// certain interval (Bel 1, or Pl 0), which further input leaves as it is while
/// the mass on the empty set changes. Two worlds that differ in the input left
/// behind read alike afterwards.
#[sqlx::test(migrations = "../../migrations")]
async fn the_replay_judges_a_compounds_cache_whose_age_does_not_show(pool: PgPool) {
    let s = app_role(&pool).await;
    let (eve, _) = fixture::seed_human_operator(&pool, "age-author").await;
    let (dora, _) = fixture::seed_human_operator(&pool, "age-owner").await;
    // `None`: the fold time is unknown. Else the side the value is certain on.
    for certain in [None, Some(true), Some(false)] {
        let mut worlds = Vec::new();
        let mut window = Vec::new();
        for mass in [0.6, 0.3] {
            let name = |n: &str| format!("{n} {mass} {certain:?}");
            let from = write(&pool, &s, eve, &name("moved"), "private", None).await;
            hide_input(&pool, &s, eve, from, mass).await;
            let compound = write(&pool, &s, dora, &name("compound"), "public", None).await;
            match certain {
                Some(true) => certain_evidence(&pool, &s, dora, compound, true, 40).await,
                Some(false) => {
                    let evidence = fixture::seed_evidence(&pool, compound, "reference").await;
                    refuting_bba_of(&pool, compound, dora, evidence, 1.0).await;
                    refold(&pool, &s, dora, compound).await;
                }
                None => {}
            }
            let part = write(&pool, &s, dora, &name("part"), "public", None).await;
            decompose(&pool, compound, part).await;
            // Against the certain side, so that it moves the empty set's mass.
            let against = if certain == Some(false) {
                "supports"
            } else {
                "refutes"
            };
            wire(&pool, from, dora, compound, against).await;
            publicize(&pool, &s, eve, &[from])
                .await
                .expect("publicized");
            let folded_at = || async {
                sqlx::query_scalar::<_, Option<chrono::DateTime<chrono::Utc>>>(
                    "SELECT belief_folded_at FROM claims WHERE id = $1",
                )
                .bind(compound)
                .fetch_one(&pool)
                .await
                .expect("the fold time")
            };
            let before = folded_at().await;
            if let Some(side) = certain {
                certain_evidence(&pool, &s, dora, compound, side, 1).await;
                assert_eq!(folded_at().await, before, "PREMISE: the time stays");
                let (_, bel, pl) = cache(&pool, compound).await;
                assert_eq!(
                    (bel > Some(1.0 - 1e-9), pl < Some(1e-9)),
                    (side, !side),
                    "PREMISE: {bel:?} {pl:?}"
                );
            } else {
                support_through_mcp(&pool, &s, dora, compound).await;
                let mut conn = pool.acquire().await.expect("acquire");
                for statement in [
                    "ALTER TABLE claims DISABLE TRIGGER claims_stamp_belief_folded_at_upd",
                    "UPDATE claims SET belief_folded_at = NULL WHERE belief IS NOT NULL",
                    "ALTER TABLE claims ENABLE TRIGGER claims_stamp_belief_folded_at_upd",
                ] {
                    sqlx::query(statement)
                        .execute(&mut *conn)
                        .await
                        .expect("forget the fold time");
                }
                assert_eq!(folded_at().await, None, "PREMISE");
            }
            window.push(numbers(&pool, &s, eve, compound, false).await);
            worlds.push(compound);
        }
        assert_ne!(window[0], window[1], "PREMISE: {certain:?}");
        replay(&pool).await;
        assert_eq!(
            numbers(&pool, &s, eve, worlds[0], false).await,
            numbers(&pool, &s, eve, worlds[1], false).await,
            "{certain:?}"
        );
    }
}

/// Two acts that reach one compound, and evidence taken between them, which
/// folds in the BBA the first act could not replace: whichever is followed up
/// first, nothing of it is left once both are.
#[sqlx::test(migrations = "../../migrations")]
async fn evidence_between_two_acts_is_judged_by_the_first_ones_replay(pool: PgPool) {
    let s = app_role(&pool).await;
    let (eve, _) = fixture::seed_human_operator(&pool, "between-author").await;
    let (dora, _) = fixture::seed_human_operator(&pool, "between-owner").await;
    for later_first in [true, false] {
        let mut read = Vec::new();
        for mass in [0.9, 0.1] {
            let name = |n: &str| format!("{n} {mass} {later_first}");
            let one = write(&pool, &s, eve, &name("one"), "private", None).await;
            let two = write(&pool, &s, eve, &name("two"), "private", None).await;
            for from in [one, two] {
                hide_input(&pool, &s, eve, from, mass).await;
            }
            let compound = write(&pool, &s, dora, &name("compound"), "public", None).await;
            let part = write(&pool, &s, dora, &name("part"), "public", None).await;
            decompose(&pool, compound, part).await;
            for from in [one, two] {
                wire_refutation(&pool, from, dora, compound).await;
            }
            publicize(&pool, &s, eve, &[one]).await.expect("publicized");
            support_through_mcp(&pool, &s, dora, compound).await;
            publicize(&pool, &s, eve, &[two]).await.expect("publicized");
            if later_first {
                let act = publicized(&pool).await.pop().expect("the later act");
                replay_in_passes(&pool, act, 1_000).await;
            }
            replay(&pool).await;
            assert_eq!(replay(&pool).await.pending, 0);
            read.push(numbers(&pool, &s, eve, compound, false).await);
        }
        assert_eq!(read[0], read[1], "later_first={later_first}");
    }
}

/// How [`the_replay_judges_a_compound_a_later_act_moved`] moves the compound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LaterMove {
    Publicize,
    Share,
    PlanRevert,
    PlanReassign,
}

/// A privatization plan of `actor` that takes `claim` into the group `target`,
/// with its one item in `item_state` and the tenancy it had `before`.
async fn plan_of(
    tx: &mut sqlx::PgConnection,
    actor: Uuid,
    claim: Uuid,
    target: Uuid,
    before: (&str, Uuid),
    item_state: &str,
) -> Uuid {
    // Who may plan what is not asked here: the plan is put in place as it is.
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *tx)
        .await
        .expect("past the plan guards");
    let plan_id: Uuid = sqlx::query_scalar(
        "INSERT INTO privatization_plans (state, mode, target_group_id, selector, created_by) \
         VALUES ('applied', 'restrict', $1, '{}'::jsonb, $2) RETURNING id",
    )
    .bind(target)
    .bind(actor)
    .fetch_one(&mut *tx)
    .await
    .expect("a plan");
    sqlx::query(
        "INSERT INTO privatization_plan_items (plan_id, kind, entity_id, depth, \
                before_visibility, before_owner_group_id, before_had_embedding, state) \
         VALUES ($1, 'claim', $2, 0, $3, $4, false, $5)",
    )
    .bind(plan_id)
    .bind(claim)
    .bind(before.0)
    .bind(before.1)
    .bind(item_state)
    .execute(&mut *tx)
    .await
    .expect("its item");
    sqlx::query("SET LOCAL session_replication_role = origin")
        .execute(&mut *tx)
        .await
        .expect("the guards again");
    plan_id
}

/// Take `claim`, private to `group`, into the group `target` as a
/// privatization plan with `on_conflict = 'reassign'` does: the move, then the
/// plan's record.
async fn reassign_by_a_plan(
    tx: &mut sqlx::PgConnection,
    actor: Uuid,
    claim: Uuid,
    group: Uuid,
    target: Uuid,
) {
    use epigraph_db::repos::privatization::{
        ConflictPolicy, ItemAuditBatch, ItemAuditDirection, PrivatizationRepository,
    };
    let plan_id = plan_of(&mut *tx, actor, claim, target, ("group", group), "pending").await;
    let moves = PrivatizationRepository::restrict_plan_items_conn(
        &mut *tx,
        plan_id,
        &[claim],
        target,
        ConflictPolicy::of("reassign", actor),
    )
    .await
    .expect("the move");
    let reassigned: Vec<Uuid> = moves.reassigned.iter().map(|c| c.claim_id).collect();
    assert_eq!(reassigned, [claim], "PREMISE: {moves:?}");
    PrivatizationRepository::record_item_audit_conn(
        &mut *tx,
        ItemAuditBatch {
            plan_id,
            actor_agent_id: actor,
            action: "item.reassign",
            entity_ids: &reassigned,
            correlation_id: None,
            direction: ItemAuditDirection::Apply,
            target_group_id: target,
        },
    )
    .await
    .expect("the record");
    PrivatizationRepository::recompute_boundary_meet_conn(&mut *tx, &[claim])
        .await
        .expect("the edges");
}

/// Put `claim`, private to `group`, back to public as the revert of a
/// privatization plan does: the plan's record, then the move.
async fn revert_a_plan(tx: &mut sqlx::PgConnection, actor: Uuid, claim: Uuid, group: Uuid) {
    use epigraph_db::repos::privatization::{
        ItemAuditBatch, ItemAuditDirection, PrivatizationRepository,
    };
    let plan_id = plan_of(&mut *tx, actor, claim, group, ("public", group), "applied").await;
    let recorded = PrivatizationRepository::record_item_audit_conn(
        &mut *tx,
        ItemAuditBatch {
            plan_id,
            actor_agent_id: actor,
            action: "item.revert",
            entity_ids: &[claim],
            correlation_id: None,
            direction: ItemAuditDirection::Revert,
            target_group_id: group,
        },
    )
    .await
    .expect("the record");
    let moved = PrivatizationRepository::restore_claims_conn(&mut *tx, plan_id, &[claim], group)
        .await
        .expect("the move");
    assert_eq!((recorded, moved), (1, 1), "PREMISE");
    PrivatizationRepository::recompute_boundary_meet_conn(&mut *tx, &[claim])
        .await
        .expect("the edges");
}

/// A claim of `author` with a hidden input of weight `mass`, and a compound it
/// refutes that has folded what it gives. `targets` claims are refuted; the
/// compound is the last of them in id order, the order an act takes them in.
async fn compound_downstream(
    pool: &PgPool,
    s: &AppRole,
    author: Uuid,
    mass: f64,
    targets: usize,
    label: &str,
) -> (Uuid, Uuid) {
    let private =
        |text: String| async move { write(pool, s, author, &text, "private", None).await };
    let from = private(format!("moved {mass} {label}")).await;
    hide_input(pool, s, author, from, mass).await;
    let mut to = Vec::new();
    for i in 0..targets {
        to.push(private(format!("target {i} {mass} {label}")).await);
    }
    to.sort();
    for target in &to {
        wire_refutation(pool, from, author, *target).await;
    }
    let compound = *to.last().expect("a target");
    let part = private(format!("part {mass} {label}")).await;
    decompose(pool, compound, part).await;
    support_through_mcp(pool, s, author, compound).await;
    (from, compound)
}

/// Widen `claim` by the database function alone, and refold it: what a server
/// does that leaves all claims downstream to the replay. The act's time.
async fn widen_alone(
    pool: &PgPool,
    s: &AppRole,
    actor: Uuid,
    claim: Uuid,
    into: Option<Uuid>,
) -> chrono::DateTime<chrono::Utc> {
    let v = viewer(pool, actor).await;
    let mut conn = s.scoped.acquire_as(&v).await.expect("stamped");
    sqlx::query(if into.is_some() {
        "SELECT * FROM epigraph_share_claims_with_team(ARRAY[$1], $2, 'the act')"
    } else {
        "SELECT * FROM epigraph_publicize_claims(ARRAY[$1], 'the act') WHERE $2::uuid IS NULL"
    })
    .bind(claim)
    .bind(into)
    .fetch_all(&mut *conn)
    .await
    .expect("the act");
    drop(conn);
    let (_scoped, bypass) = fixture::bypass(pool).await;
    epigraph_engine::edge_factor::recompute_widened_claim_cached_belief(
        &mut pool.acquire().await.expect("acquire"),
        &bypass,
        claim,
    )
    .await
    .expect("the moved claim's own value");
    last_act(pool).await
}

/// The time the last recorded publicize or share bears.
async fn last_act(pool: &PgPool) -> chrono::DateTime<chrono::Utc> {
    sqlx::query_scalar(
        "SELECT max(created_at) FROM security_events \
          WHERE event_type IN ('claim.publicized', 'claim.shared_with_team')",
    )
    .fetch_one(pool)
    .await
    .expect("the act's time")
}

/// Whether a replay of an act at `since` judges the compound, asked as the
/// replay's own login (`maintenance`) reads the records.
async fn is_judged(
    pool: &PgPool,
    maintenance: &PgPool,
    compound: Uuid,
    since: chrono::DateTime<chrono::Utc>,
) -> bool {
    let (_scoped, bypass) = fixture::bypass(pool).await;
    epigraph_db::repos::derivation_scope::DerivationScopeRepository::cache_may_be_written_since(
        maintenance,
        &bypass,
        compound,
        since,
    )
    .await
    .expect("ask")
}

/// A compound that another act moved was folded for the audience of before, as
/// far as the record shows: the replay judges its cache, however old. Two worlds
/// that differ in the input left behind read alike afterwards, whichever act
/// moved the compound, and whether the first act stopped at its limit or was
/// recorded by a server that leaves all claims downstream to the replay. A
/// publicize or share of the compound does not wait for the replay: it judges the
/// cache itself, and leaves full ignorance.
#[sqlx::test(migrations = "../../migrations")]
async fn the_replay_judges_a_compound_a_later_act_moved(pool: PgPool) {
    use epigraph_engine::retraction_cascade::MAX_ACT_DOWNSTREAM;
    let s = app_role(&pool).await;
    let t = team(&pool, "later-team").await;
    let (eve, _) = fixture::seed_human_operator(&pool, "later-author").await;
    let (dora, _) = fixture::seed_human_operator(&pool, "later-reader").await;
    add_member(&pool, t, eve, "admin").await;
    add_member(&pool, t, dora, "reader").await;
    let maintenance = fixture::downgraded_pool(&pool, "epigraph_maintenance").await;
    for (by, past_limit) in [
        (LaterMove::Publicize, true),
        (LaterMove::Publicize, false),
        (LaterMove::Share, false),
        (LaterMove::PlanRevert, false),
        (LaterMove::PlanReassign, false),
    ] {
        let shape = format!("{by:?} past_limit={past_limit}");
        let (mut worlds, mut judged) = (Vec::new(), Vec::new());
        for mass in [0.9, 0.1] {
            let targets = if past_limit {
                MAX_ACT_DOWNSTREAM + 1
            } else {
                1
            };
            let (from, compound) = compound_downstream(&pool, &s, eve, mass, targets, &shape).await;
            let folded = cache(&pool, compound).await;
            let since = if past_limit {
                publicize(&pool, &s, eve, &[from]).await.expect("the act");
                last_act(&pool).await
            } else {
                let into = (by == LaterMove::Share).then_some(t);
                widen_alone(&pool, &s, eve, from, into).await
            };
            assert!(
                !is_judged(&pool, &maintenance, compound, since).await,
                "PREMISE: {shape}: nothing has moved it"
            );
            match by {
                LaterMove::Publicize => {
                    publicize(&pool, &s, eve, &[compound]).await.expect("moved");
                }
                LaterMove::Share => {
                    share(&pool, &s, eve, &[compound], t).await.expect("moved");
                }
                LaterMove::PlanRevert => {
                    let home = tenancy(&pool, "claims", compound).await.1;
                    let mut tx = pool.begin().await.expect("begin");
                    revert_a_plan(&mut tx, eve, compound, home).await;
                    tx.commit().await.expect("commit");
                }
                LaterMove::PlanReassign => {
                    let home = tenancy(&pool, "claims", compound).await.1;
                    let mut tx = pool.begin().await.expect("begin");
                    reassign_by_a_plan(&mut tx, eve, compound, home, t).await;
                    tx.commit().await.expect("commit");
                }
            }
            let shows = cache(&pool, compound).await;
            if matches!(by, LaterMove::Publicize | LaterMove::Share) {
                let ignorance = (Some(0.5), Some(0.0), Some(1.0));
                assert_eq!(shows, ignorance, "{shape}, mass {mass}: at once");
                replay(&pool).await;
                let shows = cache(&pool, compound).await;
                assert_eq!(shows, ignorance, "{shape}, mass {mass}: after the replay");
                continue;
            }
            assert_eq!(shows, folded, "PREMISE: {shape}");
            judged.push(is_judged(&pool, &maintenance, compound, since).await);
            worlds.push(compound);
        }
        if worlds.is_empty() {
            continue;
        }
        assert_replay_makes_alike(&pool, &s, dora, &worlds, &shape).await;
        assert_eq!(judged, [true, true], "{shape}: as the replay's login asks");
    }
}

/// `worlds` read differently to `reader` before the replay, and alike after it.
async fn assert_replay_makes_alike(
    pool: &PgPool,
    s: &AppRole,
    reader: Uuid,
    worlds: &[Uuid],
    shape: &str,
) {
    let first = numbers(pool, s, reader, worlds[0], false).await;
    let second = numbers(pool, s, reader, worlds[1], false).await;
    assert_ne!(first, second, "PREMISE: {shape}");
    replay(pool).await;
    let first = numbers(pool, s, reader, worlds[0], false).await;
    let second = numbers(pool, s, reader, worlds[1], false).await;
    assert_eq!(first, second, "{shape}");
}

/// A record bears the time its transaction began. The replay judges a moved
/// compound in whatever order the two acts began and ended: here the move's
/// transaction begins first and ends last, before or after the compound's own
/// fold.
#[sqlx::test(migrations = "../../migrations")]
async fn the_replay_judges_a_moved_compound_whichever_act_began_first(pool: PgPool) {
    let s = app_role(&pool).await;
    let (eve, _) = fixture::seed_human_operator(&pool, "overlap-author").await;
    let (dora, _) = fixture::seed_human_operator(&pool, "overlap-reader").await;
    let maintenance = fixture::downgraded_pool(&pool, "epigraph_maintenance").await;
    for (by, fold_inside) in [
        (LaterMove::Publicize, false),
        (LaterMove::Publicize, true),
        (LaterMove::PlanRevert, false),
        (LaterMove::PlanRevert, true),
    ] {
        let shape = format!("{by:?} fold_inside={fold_inside}");
        let (mut worlds, mut judged) = (Vec::new(), Vec::new());
        for mass in [0.9, 0.1] {
            let (from, compound) = compound_downstream(&pool, &s, eve, mass, 1, &shape).await;
            let v = viewer(&pool, eve).await;
            let (mut acting, mut plan) = if by == LaterMove::Publicize {
                (Some(s.scoped.begin_as(&v).await.expect("begin")), None)
            } else {
                (None, Some(pool.begin().await.expect("begin")))
            };
            let tx: &mut sqlx::PgConnection = match (&mut acting, &mut plan) {
                (Some(tx), _) => tx,
                (None, Some(tx)) => tx,
                (None, None) => unreachable!("one of them is open"),
            };
            let began: chrono::DateTime<chrono::Utc> = sqlx::query_scalar("SELECT now()")
                .fetch_one(&mut *tx)
                .await
                .expect("the move's time");
            if fold_inside {
                support_with(&pool, &s, eve, compound, "a second one").await;
            }
            let folded = cache(&pool, compound).await;
            let since = widen_alone(&pool, &s, eve, from, None).await;
            assert!(began < since, "PREMISE: {shape}: the move began first");
            if by == LaterMove::Publicize {
                sqlx::query("SELECT * FROM epigraph_publicize_claims(ARRAY[$1], 'the move')")
                    .bind(compound)
                    .fetch_all(&mut *tx)
                    .await
                    .expect("moved");
            } else {
                let home = tenancy(&pool, "claims", compound).await.1;
                revert_a_plan(tx, eve, compound, home).await;
            }
            if let Some(tx) = acting {
                tx.commit().await.expect("the move ends last");
            }
            if let Some(tx) = plan {
                tx.commit().await.expect("the move ends last");
            }
            assert_eq!(cache(&pool, compound).await, folded, "PREMISE: {shape}");
            judged.push(is_judged(&pool, &maintenance, compound, since).await);
            worlds.push(compound);
        }
        assert_replay_makes_alike(&pool, &s, dora, &worlds, &shape).await;
        assert_eq!(judged, [true, true], "{shape}: as the replay's login asks");
    }
}

/// The fold time is the moment of the write, not the start of its transaction:
/// a value written after the act is judged, however early its transaction began.
#[sqlx::test(migrations = "../../migrations")]
async fn a_fold_is_dated_by_its_write_and_not_by_its_transaction(pool: PgPool) {
    let s = app_role(&pool).await;
    let (eve, _) = fixture::seed_human_operator(&pool, "dated-author").await;
    let maintenance = fixture::downgraded_pool(&pool, "epigraph_maintenance").await;
    let (from, compound) = compound_downstream(&pool, &s, eve, 0.9, 1, "dated").await;
    let mut tx = pool.begin().await.expect("begin");
    let began: chrono::DateTime<chrono::Utc> = sqlx::query_scalar("SELECT now()")
        .fetch_one(&mut *tx)
        .await
        .expect("the fold's transaction");
    let since = widen_alone(&pool, &s, eve, from, None).await;
    assert!(began < since, "PREMISE: the fold's transaction began first");
    assert!(
        !is_judged(&pool, &maintenance, compound, since).await,
        "PREMISE: the cache is older than the act"
    );
    sqlx::query("UPDATE claims SET belief = belief * 0.99 WHERE id = $1")
        .bind(compound)
        .execute(&mut *tx)
        .await
        .expect("a new value");
    tx.commit().await.expect("commit");
    assert!(is_judged(&pool, &maintenance, compound, since).await);
}

/// A compound that was publicized long ago keeps its value, and so does the
/// claim it supports, when a claim that bears on it is widened: the value is a
/// fold of what the compound holds without the BBA the replay replaces. Act
/// after act, with evidence taken between them, and whether the widened claim
/// leaves an input behind or not.
#[sqlx::test(migrations = "../../migrations")]
async fn the_replay_keeps_a_moved_compounds_cache_that_folds_nothing_it_replaces(pool: PgPool) {
    let s = app_role(&pool).await;
    let (eve, _) = fixture::seed_human_operator(&pool, "kept-author").await;
    let (dora, _) = fixture::seed_human_operator(&pool, "kept-owner").await;
    let maintenance = fixture::downgraded_pool(&pool, "epigraph_maintenance").await;
    for hidden in [true, false] {
        let name = |n: &str| format!("{n} hidden={hidden}");
        let compound = write(&pool, &s, dora, &name("compound"), "private", None).await;
        let part = write(&pool, &s, dora, &name("part"), "private", None).await;
        decompose(&pool, compound, part).await;
        support_through_mcp(&pool, &s, dora, compound).await;
        publicize(&pool, &s, dora, &[compound, part])
            .await
            .expect("long ago");
        replay(&pool).await;
        assert_eq!(replay(&pool).await.pending, 0, "PREMISE: it is answered");
        support_with(&pool, &s, dora, compound, "after its move").await;
        let supported = write(&pool, &s, dora, &name("supported"), "public", None).await;
        wire(&pool, compound, dora, supported, "supports").await;
        for round in 1..=3 {
            let shape = format!("hidden={hidden} round {round}");
            let from = write(&pool, &s, eve, &format!("from {shape}"), "private", None).await;
            if hidden {
                hide_input(&pool, &s, eve, from, 0.9).await;
            }
            wire_refutation(&pool, from, dora, compound).await;
            let before = [cache(&pool, compound).await, cache(&pool, supported).await];
            assert!(!before.iter().any(vacuous), "PREMISE: {shape}: {before:?}");
            publicize(&pool, &s, eve, &[from]).await.expect("the act");
            let since = last_act(&pool).await;
            assert!(
                is_judged(&pool, &maintenance, compound, since).await,
                "PREMISE: {shape}: the record shows its move"
            );
            let report = replay(&pool).await;
            assert_eq!(tally(&report), (1, 1, 0, 0), "{shape}: {report:?}");
            assert_eq!(
                [cache(&pool, compound).await, cache(&pool, supported).await],
                before,
                "{shape}"
            );
            support_with(&pool, &s, dora, compound, &format!("round {round}")).await;
        }
    }
}

/// A moved compound whose value holds a BBA the replay replaces is judged, also
/// when that BBA goes later in the walk than another one, and the value was a
/// fold of what the compound held in between. Two worlds that differ in the
/// input left behind read alike afterwards.
#[sqlx::test(migrations = "../../migrations")]
async fn the_replay_judges_a_moved_compounds_cache_that_folds_what_it_replaces(pool: PgPool) {
    let s = app_role(&pool).await;
    let (eve, _) = fixture::seed_human_operator(&pool, "held-author").await;
    let (dora, _) = fixture::seed_human_operator(&pool, "held-reader").await;
    // A claim between them changes as the old BBAs go; a compound between them
    // only once the new ones are derived.
    for (also_direct, by_compound) in [(false, false), (true, false), (true, true)] {
        let shape = format!("also_direct={also_direct} by_compound={by_compound}");
        let mut worlds = Vec::new();
        for mass in [0.9, 0.1] {
            let name = |n: &str| format!("{n} {mass} {shape}");
            let from = write(&pool, &s, eve, &name("moved"), "private", None).await;
            hide_input(&pool, &s, eve, from, mass).await;
            let between = write(&pool, &s, eve, &name("between"), "private", None).await;
            wire_refutation(&pool, from, eve, between).await;
            if by_compound {
                let part = write(&pool, &s, eve, &name("its part"), "private", None).await;
                decompose(&pool, between, part).await;
                support_with(&pool, &s, eve, between, &name("its evidence")).await;
            }
            let compound = write(&pool, &s, eve, &name("compound"), "private", None).await;
            let part = write(&pool, &s, eve, &name("part"), "private", None).await;
            decompose(&pool, compound, part).await;
            wire(&pool, between, eve, compound, "supports").await;
            support_through_mcp(&pool, &s, eve, compound).await;
            if also_direct {
                wire_refutation(&pool, from, eve, compound).await;
            }
            let folded = cache(&pool, compound).await;
            widen_alone(&pool, &s, eve, from, None).await;
            let home = tenancy(&pool, "claims", compound).await.1;
            let mut tx = pool.begin().await.expect("begin");
            for claim in [between, compound] {
                revert_a_plan(&mut tx, eve, claim, home).await;
            }
            tx.commit().await.expect("commit");
            assert_eq!(cache(&pool, compound).await, folded, "PREMISE: {shape}");
            worlds.push(compound);
        }
        // A client's transaction lets the replay do its first walk only: the
        // value is judged there, and not when a later one comes by again.
        let other = write(&pool, &s, eve, &format!("other {shape}"), "private", None).await;
        let mut client = pool.begin().await.expect("begin");
        sqlx::query("SELECT 1 FROM claims WHERE id = $1 FOR SHARE")
            .bind(other)
            .execute(&mut *client)
            .await
            .expect("hold another claim");
        assert_replay_makes_alike(&pool, &s, dora, &worlds, &shape).await;
        client.rollback().await.expect("end");
        assert_eq!(replay(&pool).await.applied, 2, "{shape}: both acts end");
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// An act beside another one whose follow-up is still to come
// ─────────────────────────────────────────────────────────────────────────────

/// The belief of a claim's own evidence, and of the evidence that stays behind.
const OWN: f64 = 0.6;
const STAYS: f64 = 0.9;

/// `1 - (1 - 0.6)(1 - 0.56 * b1)... / 2`: own evidence, and `supports` edges from
/// sources of belief `b1...`, each of which passes on 0.56 of it.
fn supported_by(sources: &[f64]) -> f64 {
    let left: f64 = sources.iter().map(|b| 1.0 - 0.56 * b).product();
    1.0 - (1.0 - OWN) * left / 2.0
}

/// A claim of `author` alone, with one BBA of its own, of mass [`OWN`].
async fn own_claim(pool: &PgPool, s: &AppRole, author: Uuid, what: &str) -> Uuid {
    let claim = write(pool, s, author, what, "private", None).await;
    only_own(pool, s, author, claim).await;
    claim
}

/// Give `claim` one BBA of `author`'s, of mass [`OWN`], for all it has.
async fn only_own(pool: &PgPool, s: &AppRole, author: Uuid, claim: Uuid) {
    drop_bbas(pool, claim).await;
    let (binary, _) = frames(pool).await;
    let ev = fixture::seed_evidence(pool, claim, "testimony").await;
    bba_on(pool, claim, binary, author, ev, OWN).await;
    refold(pool, s, author, claim).await;
}

/// [`own_claim`] with evidence of mass [`STAYS`] that stays behind when it moves.
async fn claim_with_more(pool: &PgPool, s: &AppRole, author: Uuid, what: &str) -> Uuid {
    let claim = own_claim(pool, s, author, what).await;
    hide_input(pool, s, author, claim, STAYS).await;
    claim
}

/// What `reader` is served as the claim's pignistic probability.
async fn betp(pool: &PgPool, s: &AppRole, reader: Uuid, claim: Uuid) -> f64 {
    served_cache(pool, s, reader, claim).await.0.expect("BetP")
}

/// The stored masses of the BBAs that edges give `claim`.
async fn edge_masses(pool: &PgPool, claim: Uuid) -> Vec<serde_json::Value> {
    sqlx::query_scalar(
        "SELECT masses FROM mass_functions WHERE claim_id = $1 AND slot_kind = 'edge' ORDER BY id",
    )
    .bind(claim)
    .fetch_all(pool)
    .await
    .expect("the edges' BBAs")
}

/// The act that moved a feeding claim first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MovedFirst {
    Publicize,
    Share,
    PlanRevert,
    OperatorMove,
}

/// Move `claim`, private to `home`, by `act`: to the readers of `team`, or to
/// everyone. Its own number is brought up to date, and nothing downstream is.
async fn move_first(
    pool: &PgPool,
    s: &AppRole,
    act: MovedFirst,
    author: Uuid,
    claim: Uuid,
    team: Option<Uuid>,
) {
    use epigraph_db::repos::admin_cascade::{record_operator_move, record_plan_revert};
    match act {
        MovedFirst::Publicize => {
            publicize(pool, s, author, &[claim]).await.expect("public");
        }
        MovedFirst::Share => {
            let team = team.expect("PREMISE: a share is with a team");
            share(pool, s, author, &[claim], team)
                .await
                .expect("shared");
        }
        MovedFirst::PlanRevert | MovedFirst::OperatorMove => {
            let home = tenancy(pool, "claims", claim).await.1;
            let (_scoped, bypass) = fixture::bypass(pool).await;
            let mut tx = pool.begin().await.expect("begin");
            if act == MovedFirst::PlanRevert {
                revert_a_plan(&mut tx, author, claim, home).await;
                let plan: Uuid = sqlx::query_scalar(
                    "SELECT plan_id FROM privatization_plan_items WHERE entity_id = $1",
                )
                .bind(claim)
                .fetch_one(&mut *tx)
                .await
                .expect("its plan");
                record_plan_revert(&mut *tx, plan).await.expect("recorded");
            } else {
                sqlx::query("SET LOCAL epigraph.allow_declassify = 'yes'")
                    .execute(&mut *tx)
                    .await
                    .expect("as the operator's commands set it");
                sqlx::query(
                    "UPDATE claims SET owner_group_id = COALESCE($2, owner_group_id), \
                            visibility = CASE WHEN $2 IS NULL THEN 'public' ELSE 'group' END \
                      WHERE id = $1",
                )
                .bind(claim)
                .bind(team)
                .execute(&mut *tx)
                .await
                .expect("the move");
                record_operator_move(&mut tx, "regroup-claims", &[claim], &[])
                    .await
                    .expect("recorded");
            }
            epigraph_engine::edge_factor::recompute_widened_claim_cached_belief(
                &mut tx, &bypass, claim,
            )
            .await
            .expect("the moved claim's own value");
            tx.commit().await.expect("commit");
        }
    }
}

/// `x` supports `y`, two people's own claims, and has evidence that stays with
/// its author. `x` moves first; its author may not write `y`, so the BBA it gives
/// `y` waits for the replay. `y` then moves, and its new readers must see it count
/// what they may read of `x`: 1 - 0.4 * (1 - 0.56 * 0.6) / 2 = 0.8672. With the
/// evidence that stayed behind, `x` had 0.96, and `y` would show 0.9075.
#[sqlx::test(migrations = "../../migrations")]
async fn an_act_does_not_count_what_an_earlier_one_has_yet_to_follow(pool: PgPool) {
    use MovedFirst::*;
    let s = app_role(&pool).await;
    let ours = team(&pool, "team").await;
    let (eve, _) = fixture::seed_human_operator(&pool, "feeder-author").await;
    let (dora, _) = fixture::seed_human_operator(&pool, "fed-author").await;
    let (mate, _) = fixture::seed_agent_with_group(&pool, "team-reader").await;
    let (carol, _) = fixture::seed_agent_with_group(&pool, "stranger").await;
    add_member(&pool, ours, eve, "admin").await;
    add_member(&pool, ours, dora, "admin").await;
    add_member(&pool, ours, mate, "reader").await;
    let x_was = 1.0 - (1.0 - OWN) * (1.0 - STAYS);
    let mut wrong = Vec::new();
    for (first, to_team) in [
        (Publicize, false),
        (PlanRevert, false),
        (OperatorMove, false),
        (Publicize, true),
        (Share, true),
        (PlanRevert, true),
        (OperatorMove, true),
    ] {
        let label = format!(
            "{first:?}, then to {}",
            if to_team { "team" } else { "all" }
        );
        let x = claim_with_more(&pool, &s, eve, &format!("x {label}")).await;
        let y = own_claim(&pool, &s, dora, &format!("y {label}")).await;
        wire(&pool, x, eve, y, "supports").await;
        refold(&pool, &s, dora, y).await;
        let near = |a: f64, b: f64| (a - b).abs() < 1e-9;
        assert!(
            near(betp(&pool, &s, dora, y).await, supported_by(&[])),
            "PREMISE, {label}: its author does not read `x`"
        );
        let given = edge_masses(&pool, y).await;

        let team = to_team.then_some(ours);
        move_first(&pool, &s, first, eve, x, team).await;
        assert!(
            near(betp(&pool, &s, dora, x).await, supported_by(&[])),
            "PREMISE, {label}: `x` shows what its new readers may read"
        );
        assert_eq!(edge_masses(&pool, y).await, given, "PREMISE, {label}: left");

        let reader = if to_team {
            share(&pool, &s, dora, &[y], ours).await.expect("shared");
            mate
        } else {
            publicize(&pool, &s, dora, &[y]).await.expect("public");
            carol
        };
        for when in ["at once", "after the replay"] {
            if when != "at once" {
                replay(&pool).await;
            }
            let shows = betp(&pool, &s, reader, y).await;
            if !near(shows, supported_by(&[OWN])) {
                wrong.push(format!(
                    "{label}, {when}: {shows}, not {} (with all `x` had: {})",
                    supported_by(&[OWN]),
                    supported_by(&[x_was])
                ));
            }
            let truth = truth(&pool, y).await.0;
            if !near(truth, supported_by(&[OWN])) {
                wrong.push(format!("{label}, {when}: truth_value {truth}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}: {wrong:#?}", wrong.len());
}

/// How a claim with evidence filed for a team moves.
#[derive(Debug, Clone, Copy)]
enum FiledOn {
    /// Another author's public claim, which an operator gives to another team.
    Regrouped,
    /// Another author's public claim, which narrows and is then published.
    NarrowedAndBack,
    /// A claim of the team itself, which is published.
    TheTeams,
}

/// The feeders `agent`'s session is told of for `holder`, and the maintenance one.
async fn feeders_of(
    pool: &PgPool,
    s: &AppRole,
    agent: Uuid,
    holder: Uuid,
) -> [Vec<(Uuid, Uuid)>; 2] {
    use epigraph_db::repos::admin_cascade::unfollowed_feeders;
    let v = viewer(pool, agent).await;
    let mut conn = s.scoped.acquire_as(&v).await.expect("stamped connection");
    let own = unfollowed_feeders(&mut conn, &[holder], &[]).await;
    let all = fixture::as_role(pool, "epigraph_maintenance", |mut conn| async move {
        let all = unfollowed_feeders(&mut conn, &[holder], &[]).await;
        (conn, all)
    })
    .await;
    [own.expect("the holder's writer"), all.expect("maintenance")]
}

/// Evidence filed for a named team (migration 554) beside migration 555. `x`
/// supports `y`, and gains evidence of mass [`STAYS`] that its writer files for
/// the team, or for nobody, before `x` moves. Whoever owns that row, no feeder is
/// reported before the act, `x` is until its replay, and `y`, published meanwhile,
/// counts the evidence, which its new readers read: 1 - 0.4 * (1 - 0.56 * 0.96) / 2.
#[sqlx::test(migrations = "../../migrations")]
async fn evidence_filed_for_a_team_is_followed_like_any_other(pool: PgPool) {
    use epigraph_core::{AgentId, ClaimId, Evidence, EvidenceType};
    use epigraph_db::{EvidenceEdge, EvidenceRepository};
    use FiledOn::*;
    let s = app_role(&pool).await;
    let ours = team(&pool, "team").await;
    let theirs = team(&pool, "another team").await;
    let (eve, eves) = fixture::seed_human_operator(&pool, "feeder-author").await;
    let (dora, doras) = fixture::seed_human_operator(&pool, "fed-author").await;
    let (carol, _) = fixture::seed_agent_with_group(&pool, "stranger").await;
    add_member(&pool, ours, eve, "admin").await;
    add_member(&pool, ours, dora, "writer").await;
    // Who states `x`'s link writes where the operator moves `x`: 546 opens it then.
    add_member(&pool, theirs, eve, "writer").await;
    let near = |a: f64, b: f64| (a - b).abs() < 1e-9;
    let public = |g: Uuid| ("public".to_string(), g);
    let x_has = 1.0 - (1.0 - OWN) * (1.0 - STAYS);
    let (binary, _) = frames(&pool).await;

    for (on, named, before, after) in [
        (Regrouped, true, public(ours), public(ours)),
        (Regrouped, false, public(doras), public(doras)),
        (NarrowedAndBack, true, public(ours), public(eves)),
        (NarrowedAndBack, false, public(doras), public(eves)),
        (TheTeams, true, group(ours), public(ours)),
        (TheTeams, false, group(ours), public(ours)),
    ] {
        let label = format!("{on:?}, named: {named}");
        let (visibility, owner) = match on {
            TheTeams => ("team", Some(ours)),
            _ => ("public", None),
        };
        let x = write(&pool, &s, eve, &format!("x {label}"), visibility, owner).await;
        only_own(&pool, &s, eve, x).await;
        let y = own_claim(&pool, &s, dora, &format!("y {label}")).await;
        wire(&pool, x, eve, y, "supports").await;

        let body = format!("seen by the team, {label}");
        let row = Evidence::new(
            AgentId::from_uuid(dora),
            [0u8; 32],
            epigraph_crypto::ContentHasher::hash(body.as_bytes()),
            EvidenceType::Observation {
                observed_at: chrono::Utc::now(),
                method: "microscopy".to_string(),
                location: None,
            },
            Some(body),
            ClaimId::from_uuid(x),
        );
        let edge = EvidenceEdge::supports(None);
        let mut tx = s
            .scoped
            .begin_as(&viewer(&pool, dora).await)
            .await
            .expect("stamped tx");
        let filed = if named {
            EvidenceRepository::create_for_owner(&mut *tx, &row, None, ours, edge).await
        } else {
            EvidenceRepository::create(&mut *tx, &row, edge).await
        };
        let evidence: Uuid = filed.expect("filed").id.into();
        tx.commit().await.expect("commit");
        bba_on(&pool, x, binary, dora, evidence, STAYS).await;
        refold(&pool, &s, eve, x).await;
        assert_eq!(
            tenancy(&pool, "evidence", evidence).await,
            before,
            "{label}"
        );
        assert!(
            near(betp(&pool, &s, dora, x).await, 1.0 - (1.0 - x_has) / 2.0),
            "{label}"
        );
        let none = [vec![], vec![]];
        assert_eq!(
            feeders_of(&pool, &s, dora, y).await,
            none,
            "{label}: before"
        );
        let given = edge_masses(&pool, y).await;

        match on {
            Regrouped => {
                sqlx::query("UPDATE claims SET owner_group_id = $2 WHERE id = $1")
                    .bind(x)
                    .bind(theirs)
                    .execute(&pool)
                    .await
                    .expect("another team's");
                move_first(&pool, &s, MovedFirst::OperatorMove, eve, x, None).await;
            }
            NarrowedAndBack | TheTeams => {
                if matches!(on, NarrowedAndBack) {
                    sqlx::query("UPDATE claims SET visibility = 'group' WHERE id = $1")
                        .bind(x)
                        .execute(&pool)
                        .await
                        .expect("narrowed");
                    let held = tenancy(&pool, "evidence", evidence).await;
                    assert_eq!(held, group(eves), "{label}: narrowed");
                }
                publicize(&pool, &s, eve, &[x]).await.expect("public");
            }
        }
        assert_eq!(tenancy(&pool, "evidence", evidence).await, after, "{label}");
        assert_eq!(edge_masses(&pool, y).await, given, "PREMISE, {label}: left");
        let holds = match on {
            Regrouped => theirs,
            NarrowedAndBack => eves,
            TheTeams => ours,
        };
        assert_eq!(tenancy(&pool, "claims", x).await, public(holds), "{label}");
        let told = [vec![(x, y)], vec![(x, y)]];
        assert_eq!(feeders_of(&pool, &s, dora, y).await, told, "{label}: after");

        publicize(&pool, &s, dora, &[y]).await.expect("public");
        assert!(
            reads_row(&pool, &s, carol, "evidence", evidence).await,
            "{label}"
        );
        for when in ["at once", "after the replay"] {
            if when != "at once" {
                replay(&pool).await;
            }
            let shows = betp(&pool, &s, carol, y).await;
            let counted = supported_by(&[x_has]);
            assert!(
                near(shows, counted),
                "{label}, {when}: {shows}, not {counted}"
            );
        }
        assert_eq!(
            feeders_of(&pool, &s, dora, y).await,
            none,
            "{label}: followed"
        );
    }
}

/// Where the act cannot take back what the earlier one's claim gives a claim it
/// moves, it fails, and the claim keeps its readers and its number.
#[sqlx::test(migrations = "../../migrations")]
async fn an_act_that_cannot_derive_such_an_edge_anew_changes_nothing(pool: PgPool) {
    let s = app_role(&pool).await;
    let (dora, _) = fixture::seed_human_operator(&pool, "fed-author").await;
    let (eve, _) = fixture::seed_human_operator(&pool, "feeder-author").await;
    let x = claim_with_more(&pool, &s, eve, "moved before").await;
    let y = own_claim(&pool, &s, dora, "moves").await;
    wire(&pool, x, eve, y, "supports").await;
    publicize(&pool, &s, eve, &[x]).await.expect("public");
    sqlx::raw_sql(
        "CREATE FUNCTION keep_edge_bbas() RETURNS trigger LANGUAGE plpgsql AS \
           $$ BEGIN RAISE EXCEPTION 'kept'; END $$; \
         CREATE TRIGGER keep_edge_bbas BEFORE DELETE ON mass_functions FOR EACH ROW \
           WHEN (OLD.slot_kind = 'edge') EXECUTE FUNCTION keep_edge_bbas()",
    )
    .execute(&pool)
    .await
    .expect("no such entry can go");
    let before = (tenancy(&pool, "claims", y).await, cache(&pool, y).await);
    assert!(publicize(&pool, &s, dora, &[y]).await.is_err());
    let after = (tenancy(&pool, "claims", y).await, cache(&pool, y).await);
    assert_eq!(after, before);

    sqlx::raw_sql("DROP TRIGGER keep_edge_bbas ON mass_functions")
        .execute(&pool)
        .await
        .expect("drop");
    publicize(&pool, &s, dora, &[y]).await.expect("public");
    let shows = betp(&pool, &s, dora, y).await;
    assert!((shows - supported_by(&[OWN])).abs() < 1e-9, "{shows}");
}

/// `x`, public, supports `y`, two people's own claims, and `y`'s author publishes
/// it. The author writes nothing for `x`'s group, so the link opens only for who
/// stated it (migration 546). One that names nobody stays private, and `y` does not
/// count it, at once or after the replay: 1 - 0.4 / 2 = 0.8, not 0.8672.
#[sqlx::test(migrations = "../../migrations")]
async fn a_link_that_names_no_writer_stays_private_and_is_not_counted(pool: PgPool) {
    let s = app_role(&pool).await;
    let (dora, doras) = fixture::seed_human_operator(&pool, "fed-author").await;
    let (eve, eves) = fixture::seed_human_operator(&pool, "feeder-author").await;
    let (carol, _) = fixture::seed_agent_with_group(&pool, "stranger").await;
    for (names_writer, stands, shows) in [
        (false, group(doras), 0.8),
        (true, ("public".to_string(), eves), supported_by(&[OWN])),
    ] {
        let label = format!("names its writer: {names_writer}");
        let x = own_claim(&pool, &s, eve, &format!("x, {label}")).await;
        publicize(&pool, &s, eve, &[x]).await.expect("public");
        let y = own_claim(&pool, &s, dora, &format!("y, {label}")).await;
        let link = wire(&pool, x, eve, y, "supports").await;
        if !names_writer {
            sqlx::query("UPDATE edges SET writer_group_id = NULL WHERE id = $1")
                .bind(link)
                .execute(&pool)
                .await
                .expect("no writer");
        }
        let before = tenancy(&pool, "edges", link).await;
        assert_eq!(before, group(doras), "PREMISE, {label}");

        publicize(&pool, &s, dora, &[y]).await.expect("public");
        for when in ["at once", "after the replay"] {
            if when != "at once" {
                replay(&pool).await;
            }
            assert_eq!(
                tenancy(&pool, "edges", link).await,
                stands,
                "{label}, {when}"
            );
            assert_eq!(
                reads_row(&pool, &s, carol, "edges", link).await,
                names_writer,
                "{label}, {when}"
            );
            let number = betp(&pool, &s, carol, y).await;
            assert!(
                (number - shows).abs() < 1e-9,
                "{label}, {when}: {number}, not {shows}"
            );
        }
    }
}

/// The advisory lock that holds an act in [`an_act_beside`].
const PAUSE: i64 = 555_001;

/// `x` and `y` feed `z`, which stays private to dora; `x` has evidence that stays
/// private to eve. dora shares `y` with a team eve is not in. eve makes `x`
/// public: before that, or (`beside`) while dora's act is held at its write of
/// `y`'s number. The two acts lock nothing in common there, since eve does not see
/// `z`, so eve's commits. dora's folds `z` too: `y` is another group's now and no
/// longer counts, and of `x` only what it shows now does,
/// 1 - 0.4 * (1 - 0.56 * 0.6) / 2 = 0.8672. With all `x` had it would be 0.9075.
async fn an_act_beside(pool: &PgPool, x_in_team: bool, beside: bool) {
    use sqlx::Executor;
    let s = app_role(pool).await;
    let ours = team(pool, "team").await;
    let third = team(pool, "third-team").await;
    let (dora, _) = fixture::seed_human_operator(pool, "fed-author").await;
    let (eve, _) = fixture::seed_human_operator(pool, "feeder-author").await;
    add_member(pool, ours, eve, "admin").await;
    add_member(pool, ours, dora, "reader").await;
    add_member(pool, third, dora, "admin").await;
    let x = if x_in_team {
        let x = write(pool, &s, eve, "x", "team", Some(ours)).await;
        only_own(pool, &s, eve, x).await;
        hide_input(pool, &s, eve, x, STAYS).await;
        x
    } else {
        claim_with_more(pool, &s, eve, "x").await
    };
    let y = own_claim(pool, &s, dora, "y").await;
    let z = own_claim(pool, &s, dora, "z").await;
    wire(pool, x, eve, z, "supports").await;
    wire(pool, y, dora, z, "supports").await;
    refold(pool, &s, dora, z).await;

    if beside {
        sqlx::raw_sql(&format!(
            "CREATE FUNCTION pause_act() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER AS \
               $$ BEGIN PERFORM pg_advisory_xact_lock({PAUSE}); RETURN NEW; END $$; \
             CREATE TRIGGER pause_act AFTER UPDATE OF pignistic_prob ON claims FOR EACH ROW \
               WHEN (NEW.id = '{y}') EXECUTE FUNCTION pause_act()"
        ))
        .execute(pool)
        .await
        .expect("pause the act at `y`");
        let mut hold = pool.acquire().await.expect("acquire").detach();
        hold.execute(format!("SELECT pg_advisory_lock({PAUSE})").as_str())
            .await
            .expect("hold");
        let meanwhile = async {
            let mut held = false;
            for _ in 0..1_200 {
                held = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM pg_locks l JOIN pg_database d ON d.oid = l.database \
                      WHERE l.locktype = 'advisory' AND l.objid::bigint = $1 AND NOT l.granted \
                        AND d.datname = current_database())",
                )
                .bind(PAUSE)
                .fetch_one(pool)
                .await
                .expect("pg_locks");
                if held {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            assert!(held, "PREMISE: dora's act reached the pause");
            tokio::time::timeout(
                std::time::Duration::from_secs(60),
                publicize(pool, &s, eve, &[x]),
            )
            .await
            .expect("PREMISE: eve's act does not wait for dora's")
            .expect("public");
            assert_eq!(
                tenancy(pool, "claims", x).await.0,
                "public",
                "PREMISE: eve's act committed while dora's was held"
            );
            assert_ne!(
                tenancy(pool, "claims", y).await.1,
                third,
                "PREMISE: dora's act is still open"
            );
            hold.execute(format!("SELECT pg_advisory_unlock({PAUSE})").as_str())
                .await
                .expect("let go");
        };
        let ids = [y];
        let (shared, ()) = tokio::join!(share(pool, &s, dora, &ids, third), meanwhile);
        shared.expect("shared");
    } else {
        publicize(pool, &s, eve, &[x]).await.expect("public");
        share(pool, &s, dora, &[y], third).await.expect("shared");
    }
    let want = supported_by(&[OWN]);
    for when in ["at once", "after the replay"] {
        if when != "at once" {
            replay(pool).await;
        }
        let shows = betp(pool, &s, dora, z).await;
        assert!((shows - want).abs() < 1e-9, "{when}: {shows}, not {want}");
    }
}

/// The other act commits after this one asked which feeding claims are still to
/// be followed: it asks again after its walk.
#[sqlx::test(migrations = "../../migrations")]
async fn an_act_does_not_count_what_one_that_commits_beside_it_has_yet_to_follow(pool: PgPool) {
    an_act_beside(&pool, false, true).await;
}

/// The same, where the claim that becomes public was a team's.
#[sqlx::test(migrations = "../../migrations")]
async fn an_act_does_not_count_what_a_teams_claim_showed_before_one_beside_it(pool: PgPool) {
    an_act_beside(&pool, true, true).await;
}

/// One act after the other: the question names the claims downstream too, not
/// only the moved ones.
#[sqlx::test(migrations = "../../migrations")]
async fn an_act_asks_for_the_claims_downstream_of_it_too(pool: PgPool) {
    an_act_beside(&pool, false, false).await;
}
