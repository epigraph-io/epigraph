//! Migration 392 (backlog bc68d4f8): an operated agent inherits its live
//! human operator's writer grant in a team for EVIDENCE, LABEL and EDGE writes
//! on claims that team already owns, driven through the real MCP tools on an
//! APPLICATION-ROLE server (both pools downgraded to `epigraph_app`; a
//! superuser pool bypasses row security, so every arm here would be vacuous on
//! it).
//!
//! The shape: a registered human operator `H` administers a team `T`; the
//! server's own agent `A` (stdio: no `AuthContext`) is live-linked to `H`
//! (`operator_links`) and holds NO membership of its own in `T`. Migration
//! 234 already lets `A` READ `T`'s claims; before 392 every write onto one of
//! them was refused by row security (the stamp's writable set is `A`'s own
//! memberships), so `update_with_evidence` answered `not_writer`.
//!
//! What is pinned:
//!
//! * `update_with_evidence` with labels on a `T` claim lands: the evidence,
//!   its BBA (filed by `A`), the claim's moved truth and the merged labels;
//! * `update_labels`, `link_epistemic` and `link_hierarchical` between two
//!   `T` claims land, each edge owned by `T`;
//! * the evidence attach files exactly `A`'s evidence BBA and the claim
//!   author's (`H`'s) truth-value seed, `ds_auto`'s convention for any writer;
//!   the fixture's truth is NOT 0.5 (where the seed is vacuous and unfiled);
//! * with 370's scopes armed: `submit_ds_evidence` with no declared scope in
//!   `T` (or one in another group) files no BBA and moves no belief; with
//!   `evidence_write` it lands; `edge_write` alone links (the edge's factor
//!   BBA, under the source claim's author, and the target's recompute) but
//!   does not attach evidence;
//! * `patch_claim` of a `T` claim's properties is still refused (the arm is
//!   labels and belief only, not every column);
//! * the same `update_with_evidence` is refused `not_writer`, nothing
//!   written, once `H` is only a READER of `T` (the claim is still readable,
//!   so the write arm decides), and refused once the link is retired;
//! * on a PUBLIC `T` claim the same `update_with_evidence` moves the truth,
//!   merges the labels and stores rows `T` owns (migration 469 and
//!   `foreign_attach`); once `H` only reads `T`, once the link is retired, and
//!   on another team's public claim, `A` is a non-owner (labels refused,
//!   evidence its own, truth unmoved);
//! * the same body attached to a public `T` claim before migration 469 and
//!   again after it is one piece of evidence: the second attach is refused and
//!   moves nothing;
//! * on a public `T` claim, with 370's scopes armed, each half follows its own
//!   class: `edge_write` alone gives `T` the link and its factor and leaves the
//!   evidence `A`'s own; `evidence_write` alone gives `T` the evidence, and the
//!   link, which is `T`'s (migration 482), is refused;
//! * `A`'s BBA on a `T` claim, private or public, is `T`'s: `retract_bba` by `A`
//!   is refused by name and `H` retracts it; `A`'s link between two public `T`
//!   claims is `T`'s too: `A` is refused its delete by name;
//! * `submit_ds_evidence` at `A`'s own key once `H` only reads `T` is refused
//!   `not_writer`, nothing written, on a private and a public claim;
//! * `share_claims_with_team` and `publicize_claims` by `A` stay refused
//!   `refused_not_human` (migration 242), the grant notwithstanding.
//!
//! # Verified to fail
//!
//! Without migration 392 (the file moved out of `migrations/`): the
//! "lands" tests fail with the `not_writer` / row-security refusal; the
//! refusal and share/publicize tests pass either way (they pin what 392 must
//! not widen). With the definer's armed-scope conjunct removed,
//! `armed_scopes_narrow_submit_ds_evidence_through_the_arm` files the BBA
//! undeclared. With the fixture truth at 0.5, the attach test's seed premise
//! fails (no seed is filed). With `classification` dropped from 392's claims
//! column allowlist, `submit_ds_evidence` fails `OPW01` even declared (its
//! verdict label is a belief cache column). With the edge-factor attribution
//! arm dropped, `link_epistemic`'s edge wiring is refused by row security and
//! swallowed (`belief_wired: false`), so the armed link test finds no factor.
//! With `EvidenceRepository`'s look at the session's own `writer_owned` rows
//! removed, the body attached before 469 lands again and moves the truth. With
//! `submit_ds_evidence`'s row-security mapping removed, the demoted operator's
//! agent gets an internal error.

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;
use common::*;

use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_mcp::server::EpiGraphMcpFull;
use epigraph_mcp::tools::bba_retract::{retract_bba, RetractBbaParams};
use epigraph_mcp::tools::claims::{patch_claim, update_labels, update_with_evidence};
use epigraph_mcp::tools::ds::submit_ds_evidence;
use epigraph_mcp::tools::ds_auto::ensure_binary_frame;
use epigraph_mcp::tools::edge_mutation::do_delete_edge;
use epigraph_mcp::tools::link_epistemic::link_epistemic;
use epigraph_mcp::tools::link_hierarchical::link_hierarchical;
use epigraph_mcp::tools::visibility::{publicize_claims, share_claims_with_team};
use epigraph_mcp::types::{
    DeleteEdgeParams, LinkEpistemicParams, LinkHierarchicalParams, PatchClaimParams,
    PublicizeClaimsParams, ShareClaimsWithTeamParams, SubmitDsEvidenceParams, UpdateLabelsParams,
    UpdateWithEvidenceParams,
};
use rmcp::model::ErrorCode;
use sqlx::PgPool;
use uuid::Uuid;

/// The actors: the server's agent `agent`, live-linked to the registered
/// human `human`, who administers `team`; `claim` and `claim2` are
/// group-visible `team` claims authored by `human`.
struct World {
    server: EpiGraphMcpFull,
    agent: Uuid,
    human: Uuid,
    team: Uuid,
    claim: Uuid,
    claim2: Uuid,
}

async fn world(pool: &PgPool) -> World {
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
    let server = build_scoped_test_server(plain, scoped);
    let agent = server.server_agent_id().await.expect("server agent");

    let (human, _) = fixture::seed_human_operator(pool, "bc68d4f8-human").await;
    let team = team(pool).await;
    add_member(pool, team, human, "admin").await;
    {
        let mut conn = pool.acquire().await.expect("acquire");
        epigraph_db::AgentRepository::link_operator(&mut conn, agent, human)
            .await
            .expect("live link");
    }
    let claim = team_claim(pool, human, team, "one").await;
    let claim2 = team_claim(pool, human, team, "two").await;
    let own: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM group_memberships WHERE group_id = $1 AND agent_id = $2",
    )
    .bind(team)
    .bind(agent)
    .fetch_one(pool)
    .await
    .expect("count");
    assert_eq!(own, 0, "PREMISE: the agent holds no membership of its own");
    World {
        server,
        agent,
        human,
        team,
        claim,
        claim2,
    }
}

/// A keyed TEAM group with no members.
async fn team(pool: &PgPool) -> Uuid {
    let id = Uuid::new_v4();
    let key: Vec<u8> = id.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO groups (id, display_name, did_key, public_key, kind) \
         VALUES ($1, 'bc68d4f8 team', 'did:epigraph:test-team:' || $1::text, $2, 'team')",
    )
    .bind(id)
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

/// The fixture claims' authored truth. NOT 0.5: at 0.5 the truth-value seed
/// is the vacuous BBA, which `ds_auto` does not file, so a 0.5 fixture would
/// hide the seed BBA the first evidence attach files under the author.
/// Also BELOW what the operated agent's supporting evidence carries: the seed
/// is filed under the human, the evidence under its operated agent, and
/// across agents of one human the fold keeps the stronger of two supports
/// (the same-human rule's cautious combine). At 0.8 the seed is m(true) =
/// 0.6, which outweighs the evidence's 0.9 strength after the
/// `agent_assessment` discount (0.6 x 0.9 = 0.54), so the truth would not
/// move; at 0.7 the seed is m(true) = 0.4 and the evidence moves it.
const SEED_TRUTH: f64 = 0.7;

/// A group-visible claim owned by `group`, authored by `agent`, labelled
/// `backlog`, `truth_value = SEED_TRUTH`.
async fn team_claim(pool: &PgPool, agent: Uuid, group: Uuid, tag: &str) -> Uuid {
    let id = Uuid::new_v4();
    let hash: Vec<u8> = id.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id, labels) \
         VALUES ($1, $2, $3, $4, $5, true, 'group', $6, ARRAY['backlog'])",
    )
    .bind(id)
    .bind(format!("bc68d4f8 team claim {tag} {id}"))
    .bind(&hash)
    .bind(SEED_TRUTH)
    .bind(agent)
    .bind(group)
    .execute(pool)
    .await
    .expect("seed claim");
    id
}

async fn viewer(pool: &PgPool, agent: Uuid) -> Viewer {
    Viewer::resolve(pool, agent).await.expect("resolve")
}

fn evidence_params(claim: Uuid, labels: &[&str]) -> UpdateWithEvidenceParams {
    UpdateWithEvidenceParams {
        submission_id: None,
        claim_id: claim.to_string(),
        canonical_name: None,
        step_index: None,
        evidence_data: format!("bc68d4f8 observation {}", Uuid::new_v4()),
        evidence_type: "empirical".into(),
        supports: true,
        strength: 0.9,
        source_url: None,
        labels: labels.iter().map(|s| (*s).to_string()).collect(),
    }
}

/// `(labels, truth_value, properties, evidence rows, BBA rows)` of `claim`,
/// read on the superuser harness connection so nothing is filtered.
async fn state_of(pool: &PgPool, claim: Uuid) -> (Vec<String>, f64, serde_json::Value, i64, i64) {
    let (labels, truth, props): (Vec<String>, f64, serde_json::Value) = sqlx::query_as(
        "SELECT COALESCE(labels, ARRAY[]::text[]), truth_value, COALESCE(properties, '{}') \
           FROM claims WHERE id = $1",
    )
    .bind(claim)
    .fetch_one(pool)
    .await
    .expect("claim");
    let evidence: i64 = sqlx::query_scalar("SELECT count(*) FROM evidence WHERE claim_id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("evidence");
    let bbas: i64 = sqlx::query_scalar("SELECT count(*) FROM mass_functions WHERE claim_id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("mass_functions");
    (labels, truth, props, evidence, bbas)
}

fn assert_not_writer(e: &rmcp::ErrorData, what: &str) {
    assert_eq!(e.code, ErrorCode::INVALID_REQUEST, "{what}: {e:?}");
    let data = e.data.clone().expect("the refusal carries data");
    assert_eq!(data["error"], "not_writer", "{what}: {data}");
}

/// Migration 242's refusal of an operated agent's own share or publicize:
/// the act refuses the whole call and says why.
fn assert_refused_not_human(out: &Result<rmcp::model::CallToolResult, rmcp::ErrorData>, act: &str) {
    let e = out
        .as_ref()
        .expect_err("an operated agent's share or publicize is refused");
    assert!(
        e.message.contains("refused") && e.message.contains("only a registered person"),
        "{act} by an operated agent is refused_not_human: {e:?}"
    );
}

/// The reported case: the operated agent attaches evidence, with a run label,
/// to a claim its operator's team owns, holding no membership of its own.
#[sqlx::test(migrations = "../../migrations")]
async fn an_operated_agent_attaches_evidence_and_labels_to_its_operators_team_claim(pool: PgPool) {
    let w = world(&pool).await;
    let v = viewer(&pool, w.agent).await;

    update_with_evidence(
        &w.server,
        &v,
        evidence_params(w.claim, &["run-bc68d4f8"]),
        None,
    )
    .await
    .expect("the operated agent attaches evidence to its operator's team claim");

    let (labels, truth, _, evidence, bbas) = state_of(&pool, w.claim).await;
    assert_eq!(evidence, 1, "the evidence landed");
    assert!(bbas >= 1, "its BBA landed");
    assert!(
        labels.contains(&"run-bc68d4f8".to_string()) && labels.contains(&"backlog".to_string()),
        "the run label merged into the claim's labels: {labels:?}"
    );
    assert!(
        (truth - SEED_TRUTH).abs() > f64::EPSILON,
        "supporting evidence moved the claim's truth: {truth}"
    );
    // The acting agent is the operated agent, not its operator.
    let (owner, source_agent): (Uuid, Uuid) = sqlx::query_as(
        "SELECT ev.owner_group_id, mf.source_agent_id \
           FROM evidence ev JOIN mass_functions mf ON mf.evidence_id = ev.id \
          WHERE ev.claim_id = $1",
    )
    .bind(w.claim)
    .fetch_one(&pool)
    .await
    .expect("the evidence and its BBA");
    assert_eq!(owner, w.team, "the evidence is the team's, as the claim is");
    assert_eq!(
        source_agent, w.agent,
        "the BBA is filed by the acting agent"
    );
    assert_ne!(source_agent, w.human, "never by its operator");
}

/// Labels and an edge between two of the team's claims.
#[sqlx::test(migrations = "../../migrations")]
async fn an_operated_agent_relabels_and_links_its_operators_team_claims(pool: PgPool) {
    let w = world(&pool).await;
    let v = viewer(&pool, w.agent).await;

    update_labels(
        &w.server,
        &v,
        UpdateLabelsParams {
            claim_id: w.claim.to_string(),
            add: vec!["triaged-bc68d4f8".to_string()],
            remove: vec![],
        },
        None,
    )
    .await
    .expect("the operated agent relabels its operator's team claim");
    let (labels, ..) = state_of(&pool, w.claim).await;
    assert!(
        labels.contains(&"triaged-bc68d4f8".to_string()),
        "{labels:?}"
    );

    link_epistemic(
        &w.server,
        &v,
        LinkEpistemicParams {
            source_claim_id: w.claim.to_string(),
            target_claim_id: w.claim2.to_string(),
            relationship: "supports".to_string(),
            properties: None,
        },
        None,
    )
    .await
    .expect("the operated agent links two of its operator's team claims");
    let owner: Uuid = sqlx::query_scalar(
        "SELECT owner_group_id FROM edges \
          WHERE source_id = $1 AND target_id = $2 AND relationship = 'supports'",
    )
    .bind(w.claim)
    .bind(w.claim2)
    .fetch_one(&pool)
    .await
    .expect("the edge");
    assert_eq!(owner, w.team, "the edge is the team's");
}

/// A structural edge between two of the team's claims (`link_hierarchical`
/// reaches the edge write through its own Rust path).
#[sqlx::test(migrations = "../../migrations")]
async fn an_operated_agent_decomposes_its_operators_team_claim(pool: PgPool) {
    let w = world(&pool).await;
    let v = viewer(&pool, w.agent).await;
    link_hierarchical(
        &w.server,
        &v,
        LinkHierarchicalParams {
            source_claim_id: w.claim.to_string(),
            target_claim_id: w.claim2.to_string(),
            relationship: "decomposes_to".to_string(),
            ..Default::default()
        },
        None,
    )
    .await
    .expect("the operated agent links two of its operator's team claims hierarchically");
    let owner: Uuid = sqlx::query_scalar(
        "SELECT owner_group_id FROM edges \
          WHERE source_id = $1 AND target_id = $2 AND relationship = 'decomposes_to'",
    )
    .bind(w.claim)
    .bind(w.claim2)
    .fetch_one(&pool)
    .await
    .expect("the edge");
    assert_eq!(owner, w.team, "the edge is the team's");
}

/// The inherited arm reaches only teams the operator writes. A PUBLIC root
/// claim of another team, which the operator is no member of, is readable to
/// the operated agent, but a `decomposes_to` edge above it is refused by
/// migration 407's root-attach guard (`DCR01`): the session writes that
/// team neither through a membership of its own nor through its operator's.
#[sqlx::test(migrations = "../../migrations")]
async fn an_operated_agent_cannot_attach_above_a_root_of_a_team_its_operator_does_not_write(
    pool: PgPool,
) {
    let w = world(&pool).await;
    let other_team = team(&pool).await;
    let (stranger, _) = fixture::seed_human_operator(&pool, "bf139ec8-stranger").await;
    add_member(&pool, other_team, stranger, "admin").await;
    let root = Uuid::new_v4();
    let hash: Vec<u8> = root.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id) \
         VALUES ($1, $2, $3, 0.6, $4, true, 'public', $5)",
    )
    .bind(root)
    .bind(format!("bf139ec8 another team's public root {root}"))
    .bind(&hash)
    .bind(stranger)
    .bind(other_team)
    .execute(&pool)
    .await
    .expect("seed the other team's public root");
    let operator_in_other: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM group_memberships WHERE group_id = $1 AND agent_id IN ($2, $3)",
    )
    .bind(other_team)
    .bind(w.human)
    .bind(w.agent)
    .fetch_one(&pool)
    .await
    .expect("count");
    assert_eq!(
        operator_in_other, 0,
        "PREMISE: neither the agent nor its operator is a member of the other team"
    );
    let v = viewer(&pool, w.agent).await;

    let e = link_hierarchical(
        &w.server,
        &v,
        LinkHierarchicalParams {
            source_claim_id: w.claim.to_string(),
            target_claim_id: root.to_string(),
            relationship: "decomposes_to".to_string(),
            ..Default::default()
        },
        None,
    )
    .await
    .expect_err("an attach above a root of a team the operator does not write is refused");
    assert!(
        e.message.contains("DCR01"),
        "refused by the root-attach guard: {e:?}"
    );
    let edges: i64 =
        sqlx::query_scalar("SELECT count(*) FROM edges WHERE source_id = $1 AND target_id = $2")
            .bind(w.claim)
            .bind(root)
            .fetch_one(&pool)
            .await
            .expect("count edges");
    assert_eq!(edges, 0, "nothing written");
}

/// The BBAs the attach files on the claim: the acting agent's evidence BBA,
/// and the claim AUTHOR's truth-value seed (the claim had no BBA, and
/// `ds_auto` files the authored scalar as its author's opinion for every
/// writer). Nothing else is filed under the operator's id.
#[sqlx::test(migrations = "../../migrations")]
async fn the_attach_files_the_agents_bba_and_the_authors_seed(pool: PgPool) {
    let w = world(&pool).await;
    let v = viewer(&pool, w.agent).await;
    update_with_evidence(&w.server, &v, evidence_params(w.claim, &[]), None)
        .await
        .expect("attach");
    let mut rows: Vec<(Option<Uuid>, bool, Option<String>)> = sqlx::query_as(
        "SELECT source_agent_id, evidence_id IS NOT NULL, combination_method \
           FROM mass_functions WHERE claim_id = $1",
    )
    .bind(w.claim)
    .fetch_all(&pool)
    .await
    .expect("bbas");
    rows.sort_by_key(|(_, has_evidence, _)| !*has_evidence);
    assert_eq!(
        rows.len(),
        2,
        "PREMISE: the evidence BBA and the seed: {rows:?}"
    );
    assert_eq!(
        (rows[0].0, rows[0].1),
        (Some(w.agent), true),
        "the evidence BBA is the acting agent's: {rows:?}"
    );
    assert_eq!(
        rows[1],
        (Some(w.human), false, Some("truth_value_seed".to_string())),
        "the only other BBA is the claim author's truth-value seed: {rows:?}"
    );
}

/// Arm 370's scope switch (test-only, on the superuser pool).
async fn arm_scopes(pool: &PgPool) {
    sqlx::query(
        "UPDATE public.agent_scope_arming \
            SET armed = true, changed_at = now(), changed_by = session_user, \
                reason = 'bc68d4f8 test'",
    )
    .execute(pool)
    .await
    .expect("arm the scopes");
}

/// A PUBLIC claim owned by `group`, authored by `agent`.
async fn public_team_claim(pool: &PgPool, agent: Uuid, group: Uuid, tag: &str) -> Uuid {
    let id = Uuid::new_v4();
    let hash: Vec<u8> = id.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id) \
         VALUES ($1, $2, $3, 0.6, $4, true, 'public', $5)",
    )
    .bind(id)
    .bind(format!("bf139ec8 public team claim {tag} {id}"))
    .bind(&hash)
    .bind(agent)
    .bind(group)
    .execute(pool)
    .await
    .expect("seed public claim");
    id
}

async fn decompose(w: &World, v: &Viewer, source: Uuid, target: Uuid) -> Result<(), String> {
    link_hierarchical(
        &w.server,
        v,
        LinkHierarchicalParams {
            source_claim_id: source.to_string(),
            target_claim_id: target.to_string(),
            relationship: "decomposes_to".to_string(),
            ..Default::default()
        },
        None,
    )
    .await
    .map(|_| ())
    .map_err(|e| e.message.to_string())
}

async fn decompositions(pool: &PgPool, source: Uuid, target: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM edges WHERE source_id = $1 AND target_id = $2 \
            AND relationship = 'decomposes_to'",
    )
    .bind(source)
    .bind(target)
    .fetch_one(pool)
    .await
    .expect("count edges")
}

/// While 370's scopes are armed, the root-attach guard (migration 407)
/// credits the operator's team membership only where the agent declared
/// `edge_write` in the TARGET's team. From a world-owned public claim the
/// edge is owned by the writer's own group (120, 482), so 370's edges door
/// charges that group, not the team: the guard is the only check that asks about
/// the team. Disarmed, the arm is the policy's, with no scope asked.
#[sqlx::test(migrations = "../../migrations")]
async fn armed_scopes_narrow_the_root_attach_guards_inherited_arm_to_edge_write_in_the_target_team(
    pool: PgPool,
) {
    let w = world(&pool).await;
    let v = viewer(&pool, w.agent).await;
    let source = public_team_claim(&pool, w.human, Uuid::nil(), "source").await;
    let first_root = public_team_claim(&pool, w.human, w.team, "root-disarmed").await;
    let root = public_team_claim(&pool, w.human, w.team, "root-armed").await;

    // Disarmed: no scope is asked, as the edges policy asks none.
    decompose(&w, &v, source, first_root)
        .await
        .expect("disarmed, the operated agent attaches above its operator's team root");
    let writer_group: Uuid = sqlx::query_scalar(
        "SELECT owner_group_id FROM edges WHERE source_id = $1 AND target_id = $2",
    )
    .bind(source)
    .bind(first_root)
    .fetch_one(&pool)
    .await
    .expect("the disarmed edge");
    assert_ne!(
        writer_group, w.team,
        "PREMISE: an edge from a world-owned claim is the writer's, not the team's"
    );

    // Armed, with `edge_write` only where 370's door charges this edge (the
    // writer's group): the door passes, and the guard refuses for the team.
    arm_scopes(&pool).await;
    declare_scope(&pool, w.agent, writer_group, "edge_write").await;
    let e = decompose(&w, &v, source, root)
        .await
        .expect_err("armed, no edge_write scope in the target's team");
    assert!(e.contains("DCR01"), "refused by the root-attach guard: {e}");
    assert_eq!(
        decompositions(&pool, source, root).await,
        0,
        "nothing written"
    );

    // With `edge_write` in the team, the same attach lands.
    declare_scope(&pool, w.agent, w.team, "edge_write").await;
    decompose(&w, &v, source, root)
        .await
        .expect("armed, with edge_write in the target's team");
    assert_eq!(decompositions(&pool, source, root).await, 1);
}

/// Declare `class` for `agent` in `group`, as a maintenance session does.
async fn declare_scope(pool: &PgPool, agent: Uuid, group: Uuid, class: &str) {
    let mut m = pool.acquire().await.expect("acquire");
    sqlx::query("SET SESSION AUTHORIZATION epigraph_maintenance")
        .execute(&mut *m)
        .await
        .expect("as maintenance");
    let r = sqlx::query(
        "SELECT public.epigraph_agent_scope_grant($1, $2, $3, 'test', NULL, NULL, NULL)",
    )
    .bind(agent)
    .bind(group)
    .bind(class)
    .execute(&mut *m)
    .await;
    sqlx::query("RESET SESSION AUTHORIZATION")
        .execute(&mut *m)
        .await
        .expect("reset");
    r.expect("declare the scope");
}

/// Revoke every scope `agent` holds in `group`, as a maintenance session does.
async fn revoke_scopes(pool: &PgPool, agent: Uuid, group: Uuid) {
    let live: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM agent_scopes \
          WHERE agent_id = $1 AND group_id = $2 AND revoked_at IS NULL",
    )
    .bind(agent)
    .bind(group)
    .fetch_all(pool)
    .await
    .expect("live scopes");
    fixture::as_role(pool, "epigraph_maintenance", |mut m| async move {
        for scope in live {
            sqlx::query("SELECT public.epigraph_agent_scope_revoke($1, 'test')")
                .bind(scope)
                .execute(&mut *m)
                .await
                .expect("revoke the scope");
        }
        (m, ())
    })
    .await;
}

/// `(BBA rows, pignistic_prob, belief)` of `claim`, unfiltered.
async fn ds_state_of(pool: &PgPool, claim: Uuid) -> (i64, Option<f64>, Option<f64>) {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM mass_functions m WHERE m.claim_id = c.id), \
                c.pignistic_prob, c.belief \
           FROM claims c WHERE c.id = $1",
    )
    .bind(claim)
    .fetch_one(pool)
    .await
    .expect("ds state")
}

fn ds_params(claim: Uuid, frame: Uuid) -> SubmitDsEvidenceParams {
    SubmitDsEvidenceParams {
        claim_id: claim.to_string(),
        frame_id: frame.to_string(),
        hypothesis_index: 0,
        masses: serde_json::json!({"0": 0.8, "~": 0.2}),
        reliability: None,
        combination_method: None,
        gamma: None,
        perspective_id: None,
        evidence_type: None,
        locality_tag: None,
    }
}

/// The review's case: with 370's scopes armed, `submit_ds_evidence` on a team
/// claim by an operated agent with NO declared scope there files no BBA and
/// moves no belief (370 doors no DS row; 392 narrows its own DS arm). With
/// `evidence_write` declared in the team it lands, filed by the agent.
#[sqlx::test(migrations = "../../migrations")]
async fn armed_scopes_narrow_submit_ds_evidence_through_the_arm(pool: PgPool) {
    let w = world(&pool).await;
    let v = viewer(&pool, w.agent).await;
    let frame = ensure_binary_frame(&mut pool.acquire().await.expect("acquire"), &v)
        .await
        .expect("binary frame");
    arm_scopes(&pool).await;
    let before = ds_state_of(&pool, w.claim).await;

    submit_ds_evidence(&w.server, &v, ds_params(w.claim, frame), None)
        .await
        .expect_err("armed and undeclared: refused");
    assert_eq!(
        ds_state_of(&pool, w.claim).await,
        before,
        "no BBA filed and no belief moved"
    );

    // A scope in another group does not count.
    declare_scope(
        &pool,
        w.agent,
        personal_group_of(&pool, w.agent).await,
        "evidence_write",
    )
    .await;
    submit_ds_evidence(&w.server, &v, ds_params(w.claim, frame), None)
        .await
        .expect_err("armed, scoped elsewhere: refused");
    assert_eq!(ds_state_of(&pool, w.claim).await, before, "still nothing");

    declare_scope(&pool, w.agent, w.team, "evidence_write").await;
    submit_ds_evidence(&w.server, &v, ds_params(w.claim, frame), None)
        .await
        .expect("armed and declared: lands");
    let sources: Vec<Option<Uuid>> =
        sqlx::query_scalar("SELECT source_agent_id FROM mass_functions WHERE claim_id = $1")
            .bind(w.claim)
            .fetch_all(&pool)
            .await
            .expect("bbas");
    assert_eq!(sources, vec![Some(w.agent)], "filed by the acting agent");
}

/// With 370's scopes armed, an operated agent declared only `edge_write` in
/// the team links two team claims (the edge's factor BBA, under the source
/// claim's author by `link_epistemic`'s convention, and the target's
/// recompute included) but cannot attach evidence; with `evidence_write`
/// added it attaches evidence (no labels: those are `label_write`).
#[sqlx::test(migrations = "../../migrations")]
async fn armed_scopes_admit_each_half_with_its_own_class(pool: PgPool) {
    let w = world(&pool).await;
    let v = viewer(&pool, w.agent).await;
    arm_scopes(&pool).await;

    declare_scope(&pool, w.agent, w.team, "edge_write").await;
    let before = state_of(&pool, w.claim).await;
    update_with_evidence(&w.server, &v, evidence_params(w.claim, &[]), None)
        .await
        .expect_err("edge_write does not attach evidence");
    assert_eq!(state_of(&pool, w.claim).await, before, "nothing written");

    // The source needs a belief interval for the edge to carry a factor.
    sqlx::query("UPDATE claims SET belief = 0.7, plausibility = 0.9 WHERE id = $1")
        .bind(w.claim)
        .execute(&pool)
        .await
        .expect("give the source a belief");
    let target_before = ds_state_of(&pool, w.claim2).await;
    link_epistemic(
        &w.server,
        &v,
        LinkEpistemicParams {
            source_claim_id: w.claim.to_string(),
            target_claim_id: w.claim2.to_string(),
            relationship: "supports".to_string(),
            properties: None,
        },
        None,
    )
    .await
    .expect("edge_write links two team claims");
    let edge_bbas: Vec<Option<Uuid>> = sqlx::query_scalar(
        "SELECT source_agent_id FROM mass_functions \
          WHERE claim_id = $1 AND slot_kind = 'edge'",
    )
    .bind(w.claim2)
    .fetch_all(&pool)
    .await
    .expect("edge bbas");
    assert_eq!(
        edge_bbas,
        vec![Some(w.human)],
        "the edge's factor BBA, filed under the source claim's author (link_epistemic's \
         convention for every writer)"
    );
    let target_after = ds_state_of(&pool, w.claim2).await;
    assert_ne!(
        target_after, target_before,
        "the target's belief was recomputed through the DS arm"
    );

    declare_scope(&pool, w.agent, w.team, "evidence_write").await;
    update_with_evidence(&w.server, &v, evidence_params(w.claim, &[]), None)
        .await
        .expect("evidence_write attaches evidence");
    let (_, truth, _, evidence, _) = state_of(&pool, w.claim).await;
    assert_eq!(evidence, 1, "the evidence landed");
    assert!(
        (truth - SEED_TRUTH).abs() > f64::EPSILON,
        "and moved the truth: {truth}"
    );
}

/// The arm is labels and belief, not every column: a properties patch of the
/// same claim by the same agent is still refused, nothing changed.
#[sqlx::test(migrations = "../../migrations")]
async fn an_operated_agent_cannot_patch_other_columns_of_its_operators_team_claim(pool: PgPool) {
    let w = world(&pool).await;
    let v = viewer(&pool, w.agent).await;
    let before = state_of(&pool, w.claim).await;

    patch_claim(
        &w.server,
        &v,
        PatchClaimParams {
            claim_id: w.claim.to_string(),
            trace_id: None,
            properties: Some(serde_json::json!({"bc68d4f8": "patched"})),
            add_labels: vec![],
            remove_labels: vec![],
        },
        None,
    )
    .await
    .expect_err("a properties patch is not a label or belief write");
    assert_eq!(state_of(&pool, w.claim).await, before, "nothing changed");
}

/// The operator demoted to a READER of the team: the claim is still readable
/// (234), and the write is refused `not_writer`, nothing written.
#[sqlx::test(migrations = "../../migrations")]
async fn refused_once_the_operator_only_reads_the_team(pool: PgPool) {
    let w = world(&pool).await;
    sqlx::query(
        "UPDATE group_memberships SET role = 'reader' WHERE group_id = $1 AND agent_id = $2",
    )
    .bind(w.team)
    .bind(w.human)
    .execute(&pool)
    .await
    .expect("demote the operator");
    let v = viewer(&pool, w.agent).await;
    let before = state_of(&pool, w.claim).await;

    let e = update_with_evidence(&w.server, &v, evidence_params(w.claim, &[]), None)
        .await
        .expect_err("the operator no longer writes the team");
    assert_not_writer(&e, "operator demoted to reader");
    assert_eq!(state_of(&pool, w.claim).await, before, "nothing written");
}

/// The link retired: nothing is inherited (and the team is no longer read).
#[sqlx::test(migrations = "../../migrations")]
async fn refused_once_the_link_is_retired(pool: PgPool) {
    let w = world(&pool).await;
    sqlx::query("UPDATE operator_links SET retired = true WHERE agent_id = $1")
        .bind(w.agent)
        .execute(&pool)
        .await
        .expect("retire the link");
    let v = viewer(&pool, w.agent).await;
    let before = state_of(&pool, w.claim).await;

    update_with_evidence(&w.server, &v, evidence_params(w.claim, &[]), None)
        .await
        .expect_err("a retired link inherits nothing");
    assert_eq!(state_of(&pool, w.claim).await, before, "nothing written");
}

/// Share and publicize stay the human's own acts (migration 455): the
/// operated agent is refused both on a claim it can now write, by the database
/// itself, on a token that claims to be a person's.
#[sqlx::test(migrations = "../../migrations")]
async fn share_and_publicize_stay_refused_to_the_operated_agent(pool: PgPool) {
    let w = world(&pool).await;
    let v = viewer(&pool, w.agent).await;
    let as_a_person = epigraph_auth::AuthContext {
        client_id: Uuid::new_v4(),
        agent_id: Some(w.agent),
        owner_id: None,
        client_type: epigraph_auth::ClientType::Human,
        scopes: vec!["claims:read".to_string(), "claims:write".to_string()],
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    };

    let out = publicize_claims(
        &w.server,
        &v,
        PublicizeClaimsParams {
            claim_ids: vec![w.claim.to_string()],
            reason: "bc68d4f8 publicize probe".to_string(),
            dry_run: Some(false),
            ..Default::default()
        },
        Some(&as_a_person),
    )
    .await;
    assert_refused_not_human(&out, "publicize");

    let mine = team_claim(
        &pool,
        w.agent,
        personal_group_of(&pool, w.agent).await,
        "own",
    )
    .await;
    let out = share_claims_with_team(
        &w.server,
        &v,
        ShareClaimsWithTeamParams {
            claim_ids: vec![mine.to_string()],
            group_id: w.team.to_string(),
            reason: "bc68d4f8 share probe".to_string(),
            dry_run: Some(false),
            ..Default::default()
        },
        Some(&as_a_person),
    )
    .await;
    assert_refused_not_human(&out, "share");
    let (_, mine_owner): (String, Uuid) =
        sqlx::query_as("SELECT visibility::text, owner_group_id FROM claims WHERE id = $1")
            .bind(mine)
            .fetch_one(&pool)
            .await
            .expect("own claim");
    assert_ne!(
        mine_owner, w.team,
        "the agent's own claim did not move into the team"
    );
    let (vis, owner): (String, Uuid) =
        sqlx::query_as("SELECT visibility::text, owner_group_id FROM claims WHERE id = $1")
            .bind(w.claim)
            .fetch_one(&pool)
            .await
            .expect("claim");
    assert_eq!((vis.as_str(), owner), ("group", w.team), "nothing widened");
}

/// `(owner, writer_owned)` of every evidence row and BBA on `claim`.
async fn attached_owners(pool: &PgPool, claim: Uuid) -> Vec<(Uuid, bool)> {
    sqlx::query_as(
        "SELECT owner_group_id, writer_owned FROM evidence WHERE claim_id = $1 \
         UNION ALL \
         SELECT owner_group_id, writer_owned FROM mass_functions WHERE claim_id = $1",
    )
    .bind(claim)
    .fetch_all(pool)
    .await
    .expect("attached rows")
}

/// `A` attaches to a public `claim` as a non-owner: labels refused with nothing
/// written; without labels the evidence lands as the caller's own, and the
/// claim's truth and labels stay.
async fn assert_attaches_as_a_non_owner(pool: &PgPool, w: &World, claim: Uuid, why: &str) {
    let v = viewer(pool, w.agent).await;
    let before = state_of(pool, claim).await;
    let e = update_with_evidence(&w.server, &v, evidence_params(claim, &["run-x"]), None)
        .await
        .expect_err("labels on a public claim the caller does not own");
    assert!(
        e.message.contains("cannot relabel claim"),
        "{why}: the labels refusal: {e:?}"
    );
    assert_eq!(
        state_of(pool, claim).await,
        before,
        "{why}: nothing written"
    );

    update_with_evidence(&w.server, &v, evidence_params(claim, &[]), None)
        .await
        .unwrap_or_else(|e| panic!("{why}: a non-owner may attach evidence: {e:?}"));
    let after = state_of(pool, claim).await;
    assert_eq!(
        (&after.0, after.1, after.3),
        (&before.0, before.1, before.3 + 1),
        "{why}: labels and truth are the owner's; one evidence row landed"
    );
    let owners = attached_owners(pool, claim).await;
    assert!(
        !owners.is_empty() && owners.iter().all(|(o, own)| *own && *o != w.team),
        "{why}: the attached rows are the caller's: {owners:?}"
    );
}

/// The public half of the reported case: a team's public claim takes the
/// operated agent's evidence, label and truth move like its group-visible one,
/// and what is stored is the team's.
#[sqlx::test(migrations = "../../migrations")]
async fn an_operated_agent_attaches_to_its_operators_public_team_claim_as_the_team(pool: PgPool) {
    let w = world(&pool).await;
    let v = viewer(&pool, w.agent).await;
    let claim = public_team_claim(&pool, w.human, w.team, "attach").await;
    let (_, before, ..) = state_of(&pool, claim).await;

    update_with_evidence(&w.server, &v, evidence_params(claim, &["run-x"]), None)
        .await
        .expect("evidence and a label on the operator's public team claim");

    let (labels, truth, _, evidence, bbas) = state_of(&pool, claim).await;
    assert_eq!(evidence, 1, "the evidence landed");
    assert_eq!(bbas, 2, "the agent's BBA and the author's seed");
    assert_eq!(labels, vec!["run-x".to_string()], "the label merged");
    assert!(truth > before, "the truth moved: {before} -> {truth}");
    let owners = attached_owners(&pool, claim).await;
    assert_eq!(
        owners,
        vec![(w.team, false); 3],
        "every attached row is the team's"
    );
    let source: Option<Uuid> = sqlx::query_scalar(
        "SELECT source_agent_id FROM mass_functions WHERE claim_id = $1 \
            AND evidence_id IS NOT NULL",
    )
    .bind(claim)
    .fetch_one(&pool)
    .await
    .expect("the evidence BBA");
    assert_eq!(source, Some(w.agent), "filed by the acting agent");
}

#[sqlx::test(migrations = "../../migrations")]
async fn without_the_grant_a_public_team_claim_is_attached_to_as_a_non_owner(pool: PgPool) {
    let w = world(&pool).await;

    let other_team = team(&pool).await;
    let (stranger, _) = fixture::seed_human_operator(&pool, "bc68d4f8-stranger").await;
    add_member(&pool, other_team, stranger, "admin").await;
    let theirs = public_team_claim(&pool, stranger, other_team, "theirs").await;
    assert_attaches_as_a_non_owner(&pool, &w, theirs, "a team the operator is not in").await;

    let read_only = public_team_claim(&pool, w.human, w.team, "reader").await;
    for (role, claim) in [("reader", Some(read_only)), ("admin", None)] {
        sqlx::query("UPDATE group_memberships SET role = $3 WHERE group_id = $1 AND agent_id = $2")
            .bind(w.team)
            .bind(w.human)
            .bind(role)
            .execute(&pool)
            .await
            .expect("set the operator's role");
        if let Some(claim) = claim {
            assert_attaches_as_a_non_owner(&pool, &w, claim, "an operator who only reads").await;
        }
    }

    let unlinked = public_team_claim(&pool, w.human, w.team, "retired").await;
    sqlx::query("UPDATE operator_links SET retired = true WHERE agent_id = $1")
        .bind(w.agent)
        .execute(&pool)
        .await
        .expect("retire the link");
    assert_attaches_as_a_non_owner(&pool, &w, unlinked, "a retired link").await;
}

fn repo_text(rel: &str) -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

async fn set_operator_role(pool: &PgPool, w: &World, role: &str) {
    sqlx::query("UPDATE group_memberships SET role = $3 WHERE group_id = $1 AND agent_id = $2")
        .bind(w.team)
        .bind(w.human)
        .bind(role)
        .execute(pool)
        .await
        .expect("set the operator's role");
}

/// A body the agent attached as a non-owner before migration 469 and attaches
/// again after it is one piece of evidence: refused like any same-party
/// duplicate, the truth and the rows as they were.
#[sqlx::test(migrations = "../../migrations")]
async fn a_body_attached_before_469_is_not_counted_again_after_it(pool: PgPool) {
    use sqlx::Executor;
    let w = world(&pool).await;
    let v = viewer(&pool, w.agent).await;
    let claim = public_team_claim(&pool, w.human, w.team, "across").await;
    let body = format!("bc68d4f8 one body {}", Uuid::new_v4());
    let params = || UpdateWithEvidenceParams {
        submission_id: None,
        evidence_data: body.clone(),
        ..evidence_params(claim, &[])
    };

    pool.execute(repo_text("docs/runbooks/570-undo.sql").as_str())
        .await
        .expect("570 edits a body of 569, so its undo runs first");
    pool.execute(repo_text("docs/runbooks/569-undo.sql").as_str())
        .await
        .expect("569 edits a body of 545, so its undo runs first");
    pool.execute(repo_text("docs/runbooks/545-undo.sql").as_str())
        .await
        .expect("545 edits a function 479's undo drops, so its undo runs first");
    pool.execute(repo_text("docs/runbooks/554-undo.sql").as_str())
        .await
        .expect("554 re-states 484's body, so its undo runs first");
    pool.execute(repo_text("docs/runbooks/484-undo.sql").as_str())
        .await
        .expect("484 re-states 479's body, so its undo runs next");
    pool.execute(repo_text("docs/runbooks/479-undo.sql").as_str())
        .await
        .expect("479 re-states 469's body, so its undo runs next");
    pool.execute(repo_text("docs/runbooks/469-undo.sql").as_str())
        .await
        .expect("the database before 469");
    update_with_evidence(&w.server, &v, params(), None)
        .await
        .expect("the attach before 469");
    let owners = attached_owners(&pool, claim).await;
    assert!(
        !owners.is_empty() && owners.iter().all(|(o, own)| *own && *o != w.team),
        "PREMISE: attached as the writer's own: {owners:?}"
    );
    let before = (
        state_of(&pool, claim).await,
        ds_state_of(&pool, claim).await,
    );

    let migration = repo_text("migrations/469_operator_team_public_attach_inherits.sql");
    pool.execute(format!("BEGIN;\n{migration}\nCOMMIT;").as_str())
        .await
        .expect("469 applies");
    let again = update_with_evidence(&w.server, &v, params(), None).await;
    assert!(again.is_err(), "the same body again: {again:?}");
    assert_eq!(
        (
            state_of(&pool, claim).await,
            ds_state_of(&pool, claim).await
        ),
        before,
        "nothing counted twice"
    );

    // A new body lands, as the team's.
    update_with_evidence(&w.server, &v, evidence_params(claim, &[]), None)
        .await
        .expect("another body after 469");
    let (.., evidence, _) = state_of(&pool, claim).await;
    assert_eq!(evidence, 2, "the new body landed");
    assert!(
        attached_owners(&pool, claim)
            .await
            .contains(&(w.team, false)),
        "as the team's"
    );
}

/// Give `source` a belief interval, so an edge out of it carries a factor.
async fn give_belief(pool: &PgPool, source: Uuid) {
    sqlx::query(
        "UPDATE claims SET belief = 0.8, plausibility = 0.9, pignistic_prob = 0.85 WHERE id = $1",
    )
    .bind(source)
    .execute(pool)
    .await
    .expect("give the source a belief");
}

/// `A` links a public claim of `source_group` to a public claim of `T`: the
/// edge and its target.
async fn link_public(
    pool: &PgPool,
    w: &World,
    v: &Viewer,
    source_group: Uuid,
) -> Result<(Uuid, Uuid), rmcp::ErrorData> {
    let source = public_team_claim(pool, w.human, source_group, "link-source").await;
    let target = public_team_claim(pool, w.human, w.team, "link-target").await;
    give_belief(pool, source).await;
    link_epistemic(
        &w.server,
        v,
        LinkEpistemicParams {
            source_claim_id: source.to_string(),
            target_claim_id: target.to_string(),
            relationship: "supports".to_string(),
            properties: None,
        },
        None,
    )
    .await?;
    let edge = sqlx::query_scalar("SELECT id FROM edges WHERE source_id = $1 AND target_id = $2")
        .bind(source)
        .bind(target)
        .fetch_one(pool)
        .await
        .expect("the edge");
    Ok((edge, target))
}

/// `(owner, writer_owned)` of the factor BBAs keyed on `edge`.
async fn factors_of(pool: &PgPool, edge: Uuid) -> Vec<(Uuid, bool)> {
    sqlx::query_as(
        "SELECT owner_group_id, writer_owned FROM mass_functions \
          WHERE slot_kind = 'edge' AND slot_id = $1",
    )
    .bind(edge)
    .fetch_all(pool)
    .await
    .expect("edge factors")
}

/// On public team claims, with 370's scopes armed, a declared class in the
/// team decides its own half and only that: the tools' answers agree with what
/// the trigger stored.
#[sqlx::test(migrations = "../../migrations")]
async fn armed_scopes_split_a_public_team_claims_halves_by_class(pool: PgPool) {
    let w = world(&pool).await;
    let v = viewer(&pool, w.agent).await;
    arm_scopes(&pool).await;
    let own: Vec<Uuid> = sqlx::query_scalar(
        "SELECT group_id FROM group_memberships WHERE agent_id = $1 AND revoked_at IS NULL",
    )
    .bind(w.agent)
    .fetch_all(&pool)
    .await
    .expect("the agent's own groups");
    for g in own {
        for class in ["evidence_write", "edge_write"] {
            declare_scope(&pool, w.agent, g, class).await;
        }
    }
    // Each class declared alone in the team, in turn.
    for class in ["edge_write", "evidence_write"] {
        revoke_scopes(&pool, w.agent, w.team).await;
        declare_scope(&pool, w.agent, w.team, class).await;
        let evidence_is_teams = class == "evidence_write";

        let claim = public_team_claim(&pool, w.human, w.team, class).await;
        let (_, before, ..) = state_of(&pool, claim).await;
        update_with_evidence(&w.server, &v, evidence_params(claim, &[]), None)
            .await
            .unwrap_or_else(|e| panic!("{class}: the attach lands: {e:?}"));
        let (_, truth, ..) = state_of(&pool, claim).await;
        let owners = attached_owners(&pool, claim).await;
        assert!(!owners.is_empty(), "{class}: rows were attached");
        if evidence_is_teams {
            assert!(
                owners.iter().all(|row| *row == (w.team, false)),
                "{class}: the team's: {owners:?}"
            );
            assert!(truth > before, "{class}: the truth moved");
        } else {
            assert!(
                owners.iter().all(|(o, own)| *own && *o != w.team),
                "{class}: the writer's own: {owners:?}"
            );
            assert!(
                (truth - before).abs() < f64::EPSILON,
                "{class}: a non-owner does not move the truth"
            );
        }

        let linked = link_public(&pool, &w, &v, w.team).await;
        if evidence_is_teams {
            // The link itself is the team's (482), so 370's edges door asks for
            // edge_write there.
            let e = linked.expect_err("no edge_write in the team");
            assert!(e.message.contains("AGS01"), "{class}: {e:?}");
        } else {
            let (edge, _) = linked.expect("edge_write in the team links");
            assert_eq!(
                factors_of(&pool, edge).await,
                vec![(w.team, false)],
                "{class}: the factor follows edge_write"
            );
        }
    }
}

/// `A`'s own BBA on a team claim is the team's row, on a group-visible claim
/// (392) and on a public one (469) alike: `A` cannot retract it and is told so,
/// it can re-file it at its key, and a writer of the team can retract it.
#[sqlx::test(migrations = "../../migrations")]
async fn the_agents_bba_on_a_team_claim_is_retracted_by_a_team_writer(pool: PgPool) {
    let w = world(&pool).await;
    let v = viewer(&pool, w.agent).await;
    let frame = ensure_binary_frame(&mut pool.acquire().await.expect("acquire"), &v)
        .await
        .expect("binary frame");
    let url = fixture::database_url_for(&pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let public = public_team_claim(&pool, w.human, w.team, "retract").await;
    for (what, claim) in [("private", w.claim), ("public", public)] {
        submit_ds_evidence(&w.server, &v, ds_params(claim, frame), None)
            .await
            .unwrap_or_else(|e| panic!("{what}: file: {e:?}"));
        let (bba, owner): (Uuid, Uuid) = sqlx::query_as(
            "SELECT id, owner_group_id FROM mass_functions \
              WHERE claim_id = $1 AND source_agent_id = $2",
        )
        .bind(claim)
        .bind(w.agent)
        .fetch_one(&pool)
        .await
        .expect("the agent's BBA");
        assert_eq!(owner, w.team, "{what}: the team's row");
        let before = ds_state_of(&pool, claim).await;
        let retract = || RetractBbaParams {
            mass_function_id: bba.to_string(),
            reason: "filed in error".to_string(),
        };
        let e = retract_bba(&w.server, &v, retract(), None)
            .await
            .expect_err("the agent does not write the team");
        assert_eq!(e.code, ErrorCode::INVALID_PARAMS, "{what}: {e:?}");
        assert!(
            e.message
                .contains("only a writer of the mass function's owning group"),
            "{what}: {e:?}"
        );
        assert_eq!(ds_state_of(&pool, claim).await, before, "{what}: unchanged");

        let mut corrected = ds_params(claim, frame);
        corrected.masses = serde_json::json!({"0": 0.4, "~": 0.6});
        submit_ds_evidence(&w.server, &v, corrected, None)
            .await
            .unwrap_or_else(|e| panic!("{what}: the agent corrects its own BBA: {e:?}"));
        let after = ds_state_of(&pool, claim).await;
        assert_eq!(after.0, before.0, "{what}: replaced, not added");
        assert_ne!(after, before, "{what}: the belief follows the correction");

        // The team's own writer: the same row, through the repository the tool
        // calls, on a session stamped as the operator.
        let hv = viewer(&pool, w.human).await;
        let mut tx = scoped.begin_as(&hv).await.expect("begin as the operator");
        epigraph_db::MassFunctionRepository::retract_conn(&mut tx, bba, "filed in error", None)
            .await
            .unwrap_or_else(|e| panic!("{what}: a team writer retracts it: {e:?}"));
        tx.rollback().await.expect("rollback");
    }
}

/// Between two public `T` claims `A`'s link is `T`'s (migration 482), as it is
/// between two private ones: `A` is admitted to write it (392's INSERT arm) and
/// refused its delete by name; a writer of `T` deletes it.
#[sqlx::test(migrations = "../../migrations")]
async fn the_agents_link_between_public_team_claims_is_the_teams(pool: PgPool) {
    let w = world(&pool).await;
    let v = viewer(&pool, w.agent).await;
    let (edge, _) = link_public(&pool, &w, &v, w.team)
        .await
        .expect("the agent links from its operator's team's public claim");
    let owner: Uuid = sqlx::query_scalar("SELECT owner_group_id FROM edges WHERE id = $1")
        .bind(edge)
        .fetch_one(&pool)
        .await
        .expect("the edge");
    assert_eq!(owner, w.team);
    let e = do_delete_edge(
        &w.server,
        &v,
        DeleteEdgeParams {
            edge_id: edge.to_string(),
        },
        None,
    )
    .await
    .expect_err("the link is the team's, and the agent does not write the team");
    assert_eq!(e.code, ErrorCode::INVALID_REQUEST, "{e:?}");
    assert_eq!(
        factors_of(&pool, edge).await,
        vec![(w.team, false)],
        "nothing was written"
    );

    let url = fixture::database_url_for(&pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let hv = viewer(&pool, w.human).await;
    let mut tx = scoped.begin_as(&hv).await.expect("begin as the operator");
    let gone = sqlx::query("DELETE FROM edges WHERE id = $1")
        .bind(edge)
        .execute(&mut *tx)
        .await
        .expect("a team writer deletes it");
    assert_eq!(gone.rows_affected(), 1);
    tx.rollback().await.expect("rollback");
}

/// `A` withdraws its own edge from a world-owned claim to a public team claim.
/// The edge is `A`'s and goes at once; its factor is the team's, handed to the maintenance
/// replay by the deferral recorded in the same act, which removes it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_deleted_edges_team_factor_is_removed_by_the_maintenance_replay(pool: PgPool) {
    let w = world(&pool).await;
    let v = viewer(&pool, w.agent).await;
    let (edge, target) = link_public(&pool, &w, &v, Uuid::nil())
        .await
        .expect("link from a world-owned claim");
    assert_eq!(
        factors_of(&pool, edge).await,
        vec![(w.team, false)],
        "PREMISE: the factor is the team's"
    );
    do_delete_edge(
        &w.server,
        &v,
        DeleteEdgeParams {
            edge_id: edge.to_string(),
        },
        None,
    )
    .await
    .expect("the agent deletes its own edge");
    let deferred: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM security_events WHERE event_type = 'cascade.deferred' \
            AND details->>'cause' = 'edge_retract' \
            AND details->'trigger'->>'subject_id' = $1",
    )
    .bind(edge.to_string())
    .fetch_one(&pool)
    .await
    .expect("deferrals");
    assert_eq!(deferred, 1, "the act handed the factor to the replay");
    assert_eq!(factors_of(&pool, edge).await.len(), 1, "until it runs");

    let mut conn = pool.acquire().await.expect("maintenance");
    let removed = epigraph_db::EdgeRepository::remove_withdrawn_edge_bbas_conn(&mut conn, edge)
        .await
        .expect("the replay's removal");
    assert!(removed.withdrawn);
    assert_eq!((removed.deleted, removed.claims), (1, vec![target]));
    assert!(factors_of(&pool, edge).await.is_empty());
}

/// `A` re-files at its own key once its operator only reads the team: refused
/// by name, nothing written, on a group-visible and on a public claim. A
/// public claim still takes a BBA of `A`'s own where it has none.
#[sqlx::test(migrations = "../../migrations")]
async fn a_refile_after_the_operator_is_demoted_is_refused_as_not_writer(pool: PgPool) {
    let w = world(&pool).await;
    let v = viewer(&pool, w.agent).await;
    let frame = ensure_binary_frame(&mut pool.acquire().await.expect("acquire"), &v)
        .await
        .expect("binary frame");
    let public = public_team_claim(&pool, w.human, w.team, "lapse").await;
    let fresh = public_team_claim(&pool, w.human, w.team, "fresh").await;
    for claim in [w.claim, public] {
        submit_ds_evidence(&w.server, &v, ds_params(claim, frame), None)
            .await
            .expect("file while the operator writes the team");
    }
    set_operator_role(&pool, &w, "reader").await;
    let v = viewer(&pool, w.agent).await;
    for (what, claim) in [("private", w.claim), ("public", public)] {
        let before = ds_state_of(&pool, claim).await;
        let mut p = ds_params(claim, frame);
        p.masses = serde_json::json!({"0": 0.4, "~": 0.6});
        let e = submit_ds_evidence(&w.server, &v, p, None)
            .await
            .expect_err("the operator no longer writes the team");
        assert_not_writer(&e, what);
        let data = e.data.clone().expect("data");
        assert_eq!(data["claim_id"], claim.to_string(), "{what}");
        assert_eq!(data["retryable"], false, "{what}");
        assert!(
            !format!("{e:?}").contains(&w.team.to_string()),
            "{what}: names no owning group"
        );
        assert_eq!(
            e.message.contains("already has a BBA"),
            what == "public",
            "{what}: {}",
            e.message
        );
        assert_eq!(ds_state_of(&pool, claim).await, before, "{what}: unchanged");
    }
    submit_ds_evidence(&w.server, &v, ds_params(fresh, frame), None)
        .await
        .expect("a non-owner's own BBA on a public claim");
    let owners = attached_owners(&pool, fresh).await;
    assert!(
        !owners.is_empty() && owners.iter().all(|(o, own)| *own && *o != w.team),
        "the caller's own: {owners:?}"
    );
}
