//! `update_with_evidence`'s label merge takes `update_labels`' gate (drain unit
//! U004, review finding I253). Since ownership P1 (backlog 2e2c3ec3, "teams
//! own, writers get credit") that gate is CONTROL OF THE CLAIM'S OWNER GROUP,
//! on every transport: a live writer of the group that owns the claim may
//! merge labels into it, `resolved` included (a backlog `resolved` needs a
//! WRITER), whoever authored it. Authorship, a declared or a generated stdio
//! signer, and a token's `sub` / `owner_id` admit nothing of their own.
//!
//! What is pinned:
//!
//! * a writer of the owning group that did NOT author the claim retires it and
//!   labels it: over HTTP, and over stdio with a declared and with a generated
//!   signer. Before P1 each of these was refused by the author rule (the old
//!   arms of this file pinned those refusals);
//! * a caller OUTSIDE the owning group is refused by the gate's coded
//!   `not_claim_writer` refusal, with nothing written, also when its token's
//!   `sub` or `owner_id` names the claim's author (backlog 8d878778);
//! * the same-team evidence rule (backlog a984d3ad, the operator's ruling to
//!   keep this behaviour; stated on `tools::claims::update_with_evidence`): a
//!   group writer's evidence WITHOUT labels lands and moves `truth_value`; a
//!   writer of ANOTHER team never moves it (refused as not found on a
//!   group-private claim; on a public one its evidence attaches and
//!   `truth_value` stays the owner's);
//! * `update_with_evidence` has no admin path: `claims:admin` does not lift
//!   the foreign-public label refusal.
//!
//! Both of the server's pools are downgraded to `epigraph_app` so
//! `is_foreign_public_claim`, the owner-group answer and RLS answer as in
//! production (see `writer_owned_attach_app_role.rs` for why a superuser pool
//! proves nothing). Seeding and `Viewer::resolve` run on the superuser pool.

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;
use common::*;

use epigraph_auth::{AuthContext, ClientType};
use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_mcp::server::EpiGraphMcpFull;
use epigraph_mcp::types::UpdateWithEvidenceParams;
use sqlx::PgPool;
use uuid::Uuid;

async fn app_role_server(pool: &PgPool) -> (EpiGraphMcpFull, Uuid) {
    let (plain, scoped) = app_role_pools(pool).await;
    let server = build_scoped_test_server(plain, scoped);
    let agent = server.server_agent_id().await.expect("server agent");
    (server, agent)
}

/// The same app-role server with a per-process GENERATED signer: no declared
/// signer identity (`--agent-key` / `--agent-model` absent), the configuration
/// `common::build_test_server_generated_signer` documents as the one epiclaw
/// agent containers run. Since ownership P1 the signer's provenance is no arm:
/// its agent's owner-group membership is what the gate asks.
async fn app_role_server_undeclared(pool: &PgPool) -> (EpiGraphMcpFull, Uuid) {
    let (plain, scoped) = app_role_pools(pool).await;
    let server = build_scoped_test_server_generated_signer(plain, scoped);
    let agent = server.server_agent_id().await.expect("server agent");
    (server, agent)
}

async fn app_role_pools(pool: &PgPool) -> (PgPool, ScopedPool) {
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
    (plain, scoped)
}

/// A human's OAuth token: its graph agent is `agent`; its `sub` and
/// `owner_id` are other (`oauth_clients`) ids, as `/oauth/token` mints them.
fn human(agent: Uuid, scopes: &[&str]) -> AuthContext {
    AuthContext {
        client_id: Uuid::new_v4(),
        agent_id: Some(agent),
        owner_id: Some(Uuid::new_v4()),
        client_type: ClientType::Human,
        scopes: scopes.iter().map(|s| (*s).to_string()).collect(),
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

/// A claim authored by `agent`, owned by `group`, with `visibility`, carrying
/// the `backlog` label and `truth_value = 0.5`.
async fn claim_of(
    pool: &PgPool,
    agent: Uuid,
    group: Uuid,
    visibility: &str,
    content: &str,
) -> Uuid {
    let id = Uuid::new_v4();
    let hash: Vec<u8> = id.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id, labels) \
         VALUES ($1, $2, $3, 0.5, $4, true, $5, $6, ARRAY['backlog'])",
    )
    .bind(id)
    .bind(content)
    .bind(&hash)
    .bind(agent)
    .bind(visibility)
    .bind(group)
    .execute(pool)
    .await
    .expect("seed claim");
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

async fn labels_of(pool: &PgPool, claim_id: Uuid) -> Vec<String> {
    sqlx::query_scalar("SELECT COALESCE(labels, ARRAY[]::text[]) FROM claims WHERE id = $1")
        .bind(claim_id)
        .fetch_one(pool)
        .await
        .expect("read labels")
}

async fn evidence_rows(pool: &PgPool, claim_id: Uuid) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM evidence WHERE claim_id = $1")
        .bind(claim_id)
        .fetch_one(pool)
        .await
        .expect("count evidence")
}

async fn truth_of(pool: &PgPool, claim_id: Uuid) -> f64 {
    sqlx::query_scalar("SELECT truth_value FROM claims WHERE id = $1")
        .bind(claim_id)
        .fetch_one(pool)
        .await
        .expect("read truth_value")
}

fn params(claim: Uuid, evidence: &str, labels: &[&str]) -> UpdateWithEvidenceParams {
    UpdateWithEvidenceParams {
        submission_id: None,
        claim_id: claim.to_string(),
        canonical_name: None,
        step_index: None,
        evidence_data: evidence.into(),
        evidence_type: "empirical".into(),
        supports: true,
        strength: 0.9,
        source_url: None,
        labels: labels.iter().map(|s| (*s).to_string()).collect(),
    }
}

/// The refusal leaves the claim exactly as seeded: no new label, `backlog`
/// kept, `truth_value` unmoved, and no evidence row (a refused call that kept
/// its evidence would also block the identical re-submission through
/// `evidence_content_hash_claim_unique`).
async fn assert_nothing_written(pool: &PgPool, claim: Uuid, refused_label: &str) {
    let labels = labels_of(pool, claim).await;
    assert!(
        !labels.contains(&refused_label.to_string()),
        "a refused call must not write `{refused_label}`: {labels:?}"
    );
    assert_eq!(labels, vec!["backlog".to_string()], "labels unchanged");
    assert_eq!(
        evidence_rows(pool, claim).await,
        0,
        "a refused call must write no evidence row"
    );
    assert_eq!(
        truth_of(pool, claim).await,
        0.5,
        "a refused call must not move truth_value"
    );
}

/// Author `h` owns claim `c` in its personal group `hg`; `w` is a `writer` of
/// `hg` and did not author `c`. Memberships are seeded BEFORE any viewer is
/// resolved.
struct TeamFixture {
    h: Uuid,
    w: Uuid,
    c: Uuid,
}

async fn team(pool: &PgPool) -> TeamFixture {
    let (h, hg) = fixture::seed_agent_with_group(pool, "uwe-author").await;
    let (w, _) = fixture::seed_agent_with_group(pool, "uwe-group-writer").await;
    add_member(pool, hg, w, "writer").await;
    let c = claim_of(pool, h, hg, "group", "a colleague's backlog item").await;
    TeamFixture { h, w, c }
}

/// The merge landed: `label` added, `backlog` kept (the merge is additive),
/// and exactly one evidence row.
async fn assert_merged(pool: &PgPool, claim: Uuid, label: &str, who: &str) {
    let labels = labels_of(pool, claim).await;
    assert!(labels.contains(&label.to_string()), "{who}: {labels:?}");
    assert!(labels.contains(&"backlog".to_string()), "{who}: {labels:?}");
    assert_eq!(
        evidence_rows(pool, claim).await,
        1,
        "{who}: one evidence row"
    );
}

/// `err` is the gate's coded `not_claim_writer` refusal for `claim`.
fn assert_not_claim_writer(err: &epigraph_mcp::errors::McpError, claim: Uuid, who: &str) {
    let data = err
        .data
        .as_ref()
        .unwrap_or_else(|| panic!("{who}: a coded refusal carries data: {err:?}"));
    assert_eq!(data["error"], "not_owner", "{who}: {err:?}");
    assert_eq!(data["rule"], "not_claim_writer", "{who}: {err:?}");
    assert_eq!(data["claim_id"], claim.to_string(), "{who}: {err:?}");
}

// ── a writer of the owning group: retirement label and free labels ─────────

/// Ownership P1 (a backlog `resolved` needs a WRITER of the owning group): `w`
/// writes `hg` and did not author `c`, and retires it. Before P1 this was
/// `a_group_writer_cannot_retire_a_colleagues_claim_through_update_with_evidence`,
/// refused by the author rule.
#[sqlx::test(migrations = "../../migrations")]
async fn a_group_writer_retires_a_colleagues_claim_through_update_with_evidence(pool: PgPool) {
    let (server, _) = app_role_server(&pool).await;
    let TeamFixture { w, c, .. } = team(&pool).await;

    epigraph_mcp::tools::claims::update_with_evidence(
        &server,
        &viewer(&pool, w).await,
        params(c, "closing this", &["resolved"]),
        Some(&human(w, &["claims:write"])),
    )
    .await
    .expect("a writer of the owning group may add `resolved` via update_with_evidence");
    assert_merged(&pool, c, "resolved", "HTTP group writer").await;
}

/// The same over stdio, with a declared signer and with a generated one: this
/// server's own agent writes the group that owns another agent's PUBLIC
/// claim. Before P1 both were refused (the declared-signer rule and the
/// generated-signer refusal); the signer's provenance is no arm now.
#[sqlx::test(migrations = "../../migrations")]
async fn a_stdio_signer_retires_another_agents_claim_in_its_own_group(pool: PgPool) {
    for (posture, (server, me)) in [
        ("declared signer", app_role_server(&pool).await),
        ("generated signer", app_role_server_undeclared(&pool).await),
    ] {
        let sg = personal_group_of(&pool, me).await;
        let (other, _) =
            fixture::seed_agent_with_group(&pool, &format!("uwe-other-author-{posture}")).await;
        let c = claim_of(
            &pool,
            other,
            sg,
            "public",
            &format!("another agent's item in my group ({posture})"),
        )
        .await;

        epigraph_mcp::tools::claims::update_with_evidence(
            &server,
            &viewer(&pool, me).await,
            params(
                c,
                &format!("closing this over stdio ({posture})"),
                &["resolved"],
            ),
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("{posture}: a writer of the owning group retires: {e:?}"));
        assert_merged(&pool, c, "resolved", posture).await;
    }
}

/// Any label over HTTP: the group writer run-tags a colleague's claim. Before
/// P1 this was `a_group_writer_cannot_label_a_colleagues_claim_over_http`.
#[sqlx::test(migrations = "../../migrations")]
async fn a_group_writer_labels_a_colleagues_claim_over_http(pool: PgPool) {
    let (server, _) = app_role_server(&pool).await;
    let TeamFixture { w, c, .. } = team(&pool).await;

    epigraph_mcp::tools::claims::update_with_evidence(
        &server,
        &viewer(&pool, w).await,
        params(c, "run-tagging a colleague's claim", &["topic-x"]),
        Some(&human(w, &["claims:write"])),
    )
    .await
    .expect("a writer of the owning group may merge a label");
    assert_merged(&pool, c, "topic-x", "HTTP group writer").await;
}

// ── a caller outside the owning group ───────────────────────────────────────

/// A writer of ANOTHER group adding `resolved` to a PUBLIC claim is refused
/// by the gate's coded refusal, before the foreign-public rule, with nothing
/// written.
#[sqlx::test(migrations = "../../migrations")]
async fn an_outsider_cannot_retire_a_public_claim_through_update_with_evidence(pool: PgPool) {
    let (server, _) = app_role_server(&pool).await;
    let (h, hg) = fixture::seed_agent_with_group(&pool, "uwe-outsider-author").await;
    let (o, _) = fixture::seed_agent_with_group(&pool, "uwe-outsider").await;
    let c = claim_of(&pool, h, hg, "public", "a team's public item").await;

    let err = epigraph_mcp::tools::claims::update_with_evidence(
        &server,
        &viewer(&pool, o).await,
        params(c, "closing someone else's item", &["resolved"]),
        Some(&human(o, &["claims:write"])),
    )
    .await
    .expect_err("a caller outside the owning group must not add `resolved`");
    assert_not_claim_writer(&err, c, "HTTP outsider");
    assert_nothing_written(&pool, c, "resolved").await;
}

// ── calibrations: the arms that stay allowed (green before AND after) ──────

/// The live role `agent` holds in the group that owns `claim` (a premise:
/// control is that membership, never authorship).
async fn owner_group_role(pool: &PgPool, claim: Uuid, agent: Uuid) -> Option<String> {
    sqlx::query_scalar(
        "SELECT m.role FROM group_memberships m JOIN claims c ON c.owner_group_id = m.group_id \
          WHERE c.id = $1 AND m.agent_id = $2",
    )
    .bind(claim)
    .bind(agent)
    .fetch_optional(pool)
    .await
    .expect("owner-group role")
}

/// A member of the claim's owner group (here its admin, who is also the
/// author) retires it over HTTP: proves the app-role DS wiring works on this
/// fixture, so the refusals above fail on `Ok`, not on an unrelated DS/RLS
/// error. The merge is additive: `backlog` survives.
#[sqlx::test(migrations = "../../migrations")]
async fn an_owner_group_admin_retires_a_claim_through_update_with_evidence(pool: PgPool) {
    let (server, _) = app_role_server(&pool).await;
    let TeamFixture { h, c, .. } = team(&pool).await;
    assert_eq!(
        owner_group_role(&pool, c, h).await.as_deref(),
        Some("admin"),
        "PREMISE: the membership, not the authorship, admits h"
    );

    epigraph_mcp::tools::claims::update_with_evidence(
        &server,
        &viewer(&pool, h).await,
        params(c, "closing my own item", &["resolved"]),
        Some(&human(h, &["claims:write"])),
    )
    .await
    .expect("an owner-group member may retire the claim");
    let labels = labels_of(&pool, c).await;
    assert!(labels.contains(&"resolved".to_string()), "{labels:?}");
    assert!(labels.contains(&"backlog".to_string()), "{labels:?}");
    assert_eq!(evidence_rows(&pool, c).await, 1);
}

/// The same-team evidence rule (backlog a984d3ad), its accepting half: the
/// group writer's evidence WITHOUT labels lands and moves `truth_value` on a
/// colleague's claim. Pins that the gates hang off labels, not off the call
/// or off authorship, and that DS wiring runs under the WRITER's stamp on
/// this fixture.
#[sqlx::test(migrations = "../../migrations")]
async fn a_group_writers_evidence_without_labels_still_lands(pool: PgPool) {
    let (server, _) = app_role_server(&pool).await;
    let TeamFixture { w, c, .. } = team(&pool).await;

    epigraph_mcp::tools::claims::update_with_evidence(
        &server,
        &viewer(&pool, w).await,
        params(c, "corroborating a colleague's claim", &[]),
        Some(&human(w, &["claims:write"])),
    )
    .await
    .expect("a group writer may attach evidence without labels");
    assert_eq!(evidence_rows(&pool, c).await, 1);
    assert_ne!(
        truth_of(&pool, c).await,
        0.5,
        "the same-team evidence rule: a non-author writer of the claim's owner group moves \
         truth_value (backlog a984d3ad)"
    );
    assert_eq!(labels_of(&pool, c).await, vec!["backlog".to_string()]);
}

/// The same-team evidence rule (backlog a984d3ad), its refusing half on a
/// GROUP-PRIVATE claim: a writer of ANOTHER team (it writes its own group,
/// not the claim's) is refused as not found and nothing is written: no
/// evidence row, `truth_value` unmoved, labels unchanged. CALIBRATION: the
/// same call from the claim's own team writer, above, is accepted.
#[sqlx::test(migrations = "../../migrations")]
async fn an_other_team_writers_evidence_on_a_group_claim_is_refused(pool: PgPool) {
    let (server, _) = app_role_server(&pool).await;
    let TeamFixture { c, .. } = team(&pool).await;
    let (o, _) = fixture::seed_agent_with_group(&pool, "uwe-other-team-writer").await;

    let err = epigraph_mcp::tools::claims::update_with_evidence(
        &server,
        &viewer(&pool, o).await,
        params(c, "another team's evidence on a private claim", &[]),
        Some(&human(o, &["claims:write"])),
    )
    .await
    .expect_err("a writer of another team may not move a group-private claim");
    assert_eq!(
        err.message,
        format!("claim {c} not found"),
        "{}",
        err.message
    );
    assert_nothing_written(&pool, c, "backlog-absent").await;
}

/// The same-team evidence rule, its refusing half on a PUBLIC claim: a writer
/// of another team may ATTACH evidence (migration 114: the evidence and its
/// BBA are its own), but the claim row stays its owner's: `truth_value` is
/// not written (`truth_written = false`) and the stored value is unmoved.
#[sqlx::test(migrations = "../../migrations")]
async fn an_other_team_writers_evidence_on_a_public_claim_leaves_truth_value_alone(pool: PgPool) {
    let (server, _) = app_role_server(&pool).await;
    let (h, hg) = fixture::seed_agent_with_group(&pool, "uwe-public-author").await;
    let (o, _) = fixture::seed_agent_with_group(&pool, "uwe-public-other-team").await;
    let c = claim_of(&pool, h, hg, "public", "a team's public claim").await;

    let out = epigraph_mcp::tools::claims::update_with_evidence(
        &server,
        &viewer(&pool, o).await,
        params(c, "another team's evidence on a public claim", &[]),
        Some(&human(o, &["claims:write"])),
    )
    .await
    .expect("a writer of another team may attach evidence to a public claim");
    let text = out
        .content
        .first()
        .and_then(|c| c.as_text())
        .map(|t| t.text.clone())
        .expect("a text block");
    let body: serde_json::Value = serde_json::from_str(&text).expect("json");
    assert_eq!(body["truth_written"], false, "{body}");
    assert_eq!(body["evidence_owner"], "writer", "{body}");
    assert_eq!(evidence_rows(&pool, c).await, 1, "CALIBRATION: attached");
    assert_eq!(
        truth_of(&pool, c).await,
        0.5,
        "another team's evidence must not move the claim's truth_value"
    );
    assert_eq!(labels_of(&pool, c).await, vec!["backlog".to_string()]);
}

/// `claims:admin` over HTTP does not get in the way of the owner-group arm: the
/// group writer `w`, holding the admin scope as well, retires its colleague's
/// claim on its own stamp. No `seed_admin_grant`: that record is re-checked
/// only by `update_labels`' audited admin path, which `update_with_evidence`
/// does not have, so seeding it would hide what this calibrates.
#[sqlx::test(migrations = "../../migrations")]
async fn claims_admin_retires_a_colleagues_claim_its_group_writes(pool: PgPool) {
    let (server, _) = app_role_server(&pool).await;
    let TeamFixture { w, c, .. } = team(&pool).await;

    epigraph_mcp::tools::claims::update_with_evidence(
        &server,
        &viewer(&pool, w).await,
        params(c, "closing a colleague's item as admin", &["resolved"]),
        Some(&human(w, &["claims:write", "claims:admin"])),
    )
    .await
    .expect("a writer of the owning group holding claims:admin passes the label gate");
    let labels = labels_of(&pool, c).await;
    assert!(labels.contains(&"resolved".to_string()), "{labels:?}");
    assert!(labels.contains(&"backlog".to_string()), "{labels:?}");
    assert_eq!(evidence_rows(&pool, c).await, 1);
}

/// `update_with_evidence` has NO admin path (CLAUDE.md, #374 note): a
/// `claims:admin` caller labelling a PUBLIC claim owned by a group it cannot
/// write is refused with nothing written, where `update_labels` would route the
/// same label through its audited admin path. The admin scope does not lift
/// the foreign-public label refusal.
#[sqlx::test(migrations = "../../migrations")]
async fn claims_admin_cannot_label_a_public_claim_its_group_cannot_write(pool: PgPool) {
    let (server, _) = app_role_server(&pool).await;
    let (h, hg) = fixture::seed_agent_with_group(&pool, "uwe-foreign-author").await;
    let (a, _) = fixture::seed_agent_with_group(&pool, "uwe-outside-admin").await;
    let c = claim_of(
        &pool,
        h,
        hg,
        "public",
        "a public claim outside the admin's groups",
    )
    .await;

    let err = epigraph_mcp::tools::claims::update_with_evidence(
        &server,
        &viewer(&pool, a).await,
        params(c, "admin labelling a foreign public claim", &["topic-x"]),
        Some(&human(a, &["claims:write", "claims:admin"])),
    )
    .await
    .expect_err("update_with_evidence has no admin path for a label merge");
    assert!(
        err.message
            .contains("its labels belong to the claim's owner"),
        "the refusal must be the foreign-public label rule's: {}",
        err.message
    );
    assert_nothing_written(&pool, c, "topic-x").await;
}

/// On stdio the label merge is gated like any transport: free labels on a
/// claim whose owning group this server's agent writes are admitted, whoever
/// authored it (ownership P1, as on `update_labels`).
#[sqlx::test(migrations = "../../migrations")]
async fn stdio_free_labels_are_admitted_for_an_owner_group_writer(pool: PgPool) {
    let (server, me) = app_role_server(&pool).await;
    let sg = personal_group_of(&pool, me).await;
    let (other, _) = fixture::seed_agent_with_group(&pool, "uwe-other-author").await;
    let c = claim_of(
        &pool,
        other,
        sg,
        "public",
        "another agent's item in my group",
    )
    .await;
    assert!(
        matches!(
            owner_group_role(&pool, c, me).await.as_deref(),
            Some("admin" | "writer")
        ),
        "PREMISE: the server agent writes the claim's owner group"
    );
    assert_ne!(other, me, "PREMISE: someone else authored it");

    epigraph_mcp::tools::claims::update_with_evidence(
        &server,
        &viewer(&pool, me).await,
        params(c, "run-tagging over stdio", &["topic-x"]),
        None,
    )
    .await
    .expect("a writer of the owning group merges a free label over stdio");
    let labels = labels_of(&pool, c).await;
    assert!(labels.contains(&"topic-x".to_string()), "{labels:?}");
    assert!(labels.contains(&"backlog".to_string()), "{labels:?}");
    assert_eq!(evidence_rows(&pool, c).await, 1);
}

// ── the token's `sub` / `owner_id` is not an ownership arm (backlog 8d878778) ──

/// A token shaped the way the `scripts/e2e` probes hand-mint one: `sub`
/// (`client_id`), `owner_id` and `agent_id` are all the SAME `agents.id`, a
/// `service` client. Green before and after 8d878778 and P1: such a token's
/// write identity is `auth.agent_id`, which writes the claim's owning group
/// (its personal group), so it never needed the `owner_id`/`client_id`
/// comparison the old author arm kept "for the e2e probes".
#[sqlx::test(migrations = "../../migrations")]
async fn a_probe_shaped_token_labels_a_claim_its_agents_group_owns(pool: PgPool) {
    let (server, _) = app_role_server(&pool).await;
    let TeamFixture { h, c, .. } = team(&pool).await;

    let probe_token = AuthContext {
        client_id: h,
        agent_id: Some(h),
        owner_id: Some(h),
        client_type: ClientType::Service,
        ..human(h, &["claims:write"])
    };
    epigraph_mcp::tools::claims::update_with_evidence(
        &server,
        &viewer(&pool, h).await,
        params(c, "the probe labels its own claim", &["topic-x"]),
        Some(&probe_token),
    )
    .await
    .expect("a probe-shaped token writes the owning group through `auth.agent_id`");
    let labels = labels_of(&pool, c).await;
    assert!(labels.contains(&"topic-x".to_string()), "{labels:?}");
    assert!(labels.contains(&"backlog".to_string()), "{labels:?}");
    assert_eq!(evidence_rows(&pool, c).await, 1);
}

/// The outsider `o` (it writes its own group, not `hg`) presents a token whose
/// `owner_id` (an `oauth_clients.id` on every token `/oauth/token` issues)
/// happens to equal the AUTHOR's `agents.id`, on the author's PUBLIC claim.
/// An arm comparing `owner_id.unwrap_or(client_id)` with the claim's author
/// (removed by 8d878778) would admit it; authorship is no arm at all since
/// ownership P1, so the gate refuses it by code. Before P1 this test used the
/// group writer `w`, which P1 admits as a writer of the owning group.
#[sqlx::test(migrations = "../../migrations")]
async fn a_token_whose_owner_id_names_the_author_does_not_make_an_outsider_its_owner(pool: PgPool) {
    let (server, _) = app_role_server(&pool).await;
    let (h, hg) = fixture::seed_agent_with_group(&pool, "uwe-token-author").await;
    let (o, _) = fixture::seed_agent_with_group(&pool, "uwe-token-outsider").await;
    let c = claim_of(&pool, h, hg, "public", "the author's public item").await;

    let token = AuthContext {
        owner_id: Some(h),
        ..human(o, &["claims:write"])
    };
    let err = epigraph_mcp::tools::claims::update_with_evidence(
        &server,
        &viewer(&pool, o).await,
        params(c, "labelling through the token's owner_id", &["topic-x"]),
        Some(&token),
    )
    .await
    .expect_err("a token's owner_id is not an ownership arm");
    assert_not_claim_writer(&err, c, "owner_id names the author");
    assert_nothing_written(&pool, c, "topic-x").await;
}

/// The same, through the `client_id` (`sub`) the removed arm fell back to
/// when the token carried no `owner_id`.
#[sqlx::test(migrations = "../../migrations")]
async fn a_token_whose_sub_names_the_author_does_not_make_an_outsider_its_owner(pool: PgPool) {
    let (server, _) = app_role_server(&pool).await;
    let (h, hg) = fixture::seed_agent_with_group(&pool, "uwe-sub-author").await;
    let (o, _) = fixture::seed_agent_with_group(&pool, "uwe-sub-outsider").await;
    let c = claim_of(&pool, h, hg, "public", "the author's public item").await;

    let token = AuthContext {
        client_id: h,
        owner_id: None,
        ..human(o, &["claims:write"])
    };
    let err = epigraph_mcp::tools::claims::update_with_evidence(
        &server,
        &viewer(&pool, o).await,
        params(c, "labelling through the token's sub", &["topic-x"]),
        Some(&token),
    )
    .await
    .expect_err("a token's sub is not an ownership arm");
    assert_not_claim_writer(&err, c, "sub names the author");
    assert_nothing_written(&pool, c, "topic-x").await;
}

// ── the contract an agent reads ─────────────────────────────────────────────

/// The tool description is what a calling agent plans from, and before this
/// change it said only "On a claim you can write, … truth_written=true", which
/// a team writer could read as licence to label a colleague's claim. Pins the
/// label-ownership sentence positively: since ownership P1 it is the owner
/// group's rule on every transport (a group writer labels a colleague's
/// claim; an author outside the group is refused).
#[test]
fn the_tool_description_states_the_label_ownership_rule() {
    let tools = epigraph_mcp::EpiGraphMcpFull::all_tools_json();
    let description = tools
        .as_array()
        .expect("all_tools_json returns an array")
        .iter()
        .find(|t| t["name"] == "update_with_evidence")
        .and_then(|t| t["description"].as_str())
        .expect("update_with_evidence is registered with a description")
        .to_string();
    for needle in [
        "LABELS take update_labels' ownership rule on every transport",
        "a writer of the owning group labels a colleague's claim",
        "an author outside that group is refused",
    ] {
        assert!(
            description.contains(needle),
            "update_with_evidence's description must say {needle:?}; got: {description}"
        );
    }
}
