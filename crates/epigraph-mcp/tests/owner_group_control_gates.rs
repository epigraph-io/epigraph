//! Ownership P1 (backlog 2e2c3ec3, "teams own, writers get credit"): every MCP
//! claim-control gate admits exactly the live writers of the claim's OWNER
//! GROUP (label verbs also the operator-team grant of migration 392), and
//! `retract_claim` needs an ADMIN of it. Authorship, and an operator or
//! delegate link to the author, admit nothing of their own.
//!
//! On the APPLICATION ROLE, over HTTP (an OAuth caller) and stdio (the server's
//! own agent), with the operator binding unarmed and then armed:
//!
//! * (b) a live owner-group writer that did NOT author the claim is admitted to
//!   `patch_claim` (properties and labels), `update_labels`, the `resolved`
//!   label, `update_with_evidence`'s label merge and `resolve_backlog_item`;
//! * (c) an ex-author that no longer writes the group, the author's operator
//!   with no membership there, and the author's delegate with no membership
//!   there (for content) are refused by the gate's coded refusal
//!   (`not_claim_writer`), not by row security, and nothing is written. The
//!   delegate's LABEL verbs (but `update_with_evidence`'s merge, refused by
//!   that tool's foreign-public rule on a public claim) are admitted: its
//!   operator writes the group, which is migration 392's grant;
//! * (e) `retract_claim` refuses a plain writer of the owner group by the coded
//!   `not_claim_admin` refusal, and admits an admin of it and a `claims:admin`
//!   caller (on the audited borrow of the server agent's stamp);
//! * a world-owned claim is no one's to control (the world group is
//!   memberless), its author included; `claims:admin` still retires it.
//!
//! # Verified to fail
//!
//! Run on the tree before the gates were re-keyed (the predicate existed, no
//! gate asked it), each test failed: (b) over HTTP the writer was refused by
//! the author rule ("requires claims:admin scope or ownership") and over stdio
//! `resolved` and `resolve_backlog_item` by the declared-signer rule; (c) the
//! ex-author and the operator were admitted by the author and operator arms and
//! refused, if at all, by the database, and the stdio delegate by the delegate
//! arm; (e) the plain writer's retraction landed.

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;
use common::*;

use epigraph_auth::{AuthContext, ClientType};
use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_mcp::errors::McpError;
use epigraph_mcp::server::EpiGraphMcpFull;
use epigraph_mcp::tools::claims::{
    patch_claim, resolve_backlog_item, update_labels, update_with_evidence,
};
use epigraph_mcp::tools::supersede::retract_claim;
use epigraph_mcp::types::{
    PatchClaimParams, ResolveBacklogItemParams, RetractClaimParams, UpdateLabelsParams,
    UpdateWithEvidenceParams,
};
use sqlx::PgPool;
use uuid::Uuid;

// ─────────────────────────────────────────────────────────────────────────────
// Harness
// ─────────────────────────────────────────────────────────────────────────────

async fn app_role_server(pool: &PgPool) -> (EpiGraphMcpFull, Uuid) {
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
    // Every `claims:admin` borrow records itself on this agent's stamp, which
    // migration 439's recorder admits only for the registered server agent.
    register_mcp_server_agent(pool, agent).await;
    (server, agent)
}

/// A human's OAuth token: its graph agent is `agent`; `client_id` and
/// `owner_id` are other ids, as `/oauth/token` mints them.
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

/// A PUBLIC claim authored by `agent`, owned by `group`, labelled `backlog`:
/// public so every caller here can read it, and a refusal is the gate's, never
/// the not-found answer.
async fn claim_of(pool: &PgPool, agent: Uuid, group: Uuid, content: &str) -> Uuid {
    let id = Uuid::new_v4();
    let hash: Vec<u8> = id.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id, labels) \
         VALUES ($1, $2, $3, 0.5, $4, true, 'public', $5, ARRAY['backlog'])",
    )
    .bind(id)
    .bind(format!("{content} {id}"))
    .bind(&hash)
    .bind(agent)
    .bind(group)
    .execute(pool)
    .await
    .expect("seed claim");
    id
}

async fn link(pool: &PgPool, agent: Uuid, human: Uuid) {
    let mut conn = pool.acquire().await.expect("acquire");
    epigraph_db::AgentRepository::link_operator(&mut conn, agent, human)
        .await
        .expect("live operator link");
}

/// A raw membership row for an AGENT (the team verb admits an agent only
/// where its human writes; these fixtures need agents outside that shape, as
/// a revoked operator membership leaves them).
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

async fn revoke(pool: &PgPool, group: Uuid, agent: Uuid) {
    let n = sqlx::query(
        "UPDATE group_memberships SET revoked_at = now() \
          WHERE group_id = $1 AND agent_id = $2 AND revoked_at IS NULL",
    )
    .bind(group)
    .bind(agent)
    .execute(pool)
    .await
    .expect("revoke")
    .rows_affected();
    assert_eq!(n, 1, "PREMISE: exactly one live membership revoked");
}

async fn arm(pool: &PgPool) {
    sqlx::query("INSERT INTO operator_binding_arming DEFAULT VALUES")
        .execute(pool)
        .await
        .expect("arm the operator binding");
}

/// `(labels, properties, evidence rows)` of a claim, read privileged.
async fn state(pool: &PgPool, claim: Uuid) -> (Vec<String>, serde_json::Value, i64) {
    let (labels, props): (Vec<String>, serde_json::Value) = sqlx::query_as(
        "SELECT labels, COALESCE(properties, '{}'::jsonb) FROM claims WHERE id = $1",
    )
    .bind(claim)
    .fetch_one(pool)
    .await
    .expect("claim state");
    let evidence: i64 = sqlx::query_scalar("SELECT count(*) FROM evidence WHERE claim_id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("evidence rows");
    (labels, props, evidence)
}

/// `(is_current, retired_kind)`.
async fn retirement(pool: &PgPool, claim: Uuid) -> (bool, Option<String>) {
    sqlx::query_as("SELECT is_current, retired_kind FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("retirement")
}

fn assert_refused(err: &McpError, rule: &str, claim: Uuid, who: &str) {
    let data = err
        .data
        .as_ref()
        .unwrap_or_else(|| panic!("{who}: a coded refusal carries data: {err:?}"));
    assert_eq!(data["error"], "not_owner", "{who}: {err:?}");
    assert_eq!(data["rule"], rule, "{who}: {err:?}");
    assert_eq!(data["claim_id"], claim.to_string(), "{who}: {err:?}");
}

// ─────────────────────────────────────────────────────────────────────────────
// The verbs, each on its own fresh claim
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Clone, Copy, Debug)]
enum Verb {
    PatchProperties,
    PatchLabel,
    UpdateLabels,
    UpdateLabelsResolved,
    EvidenceResolved,
    ResolveBacklog,
}

/// The label verbs migration 392's operator-team grant admits through the
/// gate (every label verb but `update_with_evidence`'s, see the delegate
/// test).
const OPERATOR_TEAM_LABEL_VERBS: [Verb; 4] = [
    Verb::PatchLabel,
    Verb::UpdateLabels,
    Verb::UpdateLabelsResolved,
    Verb::ResolveBacklog,
];

const ALL_VERBS: [Verb; 6] = [
    Verb::PatchProperties,
    Verb::PatchLabel,
    Verb::UpdateLabels,
    Verb::UpdateLabelsResolved,
    Verb::EvidenceResolved,
    Verb::ResolveBacklog,
];

async fn call(
    server: &EpiGraphMcpFull,
    v: &Viewer,
    auth: Option<&AuthContext>,
    verb: Verb,
    c: Uuid,
) -> Result<(), McpError> {
    let id = c.to_string();
    match verb {
        Verb::PatchProperties => patch_claim(
            server,
            v,
            PatchClaimParams {
                claim_id: id,
                trace_id: None,
                properties: Some(serde_json::json!({"ogg_edit": true})),
                add_labels: vec![],
                remove_labels: vec![],
            },
            auth,
        )
        .await
        .map(drop),
        Verb::PatchLabel => patch_claim(
            server,
            v,
            PatchClaimParams {
                claim_id: id,
                trace_id: None,
                properties: None,
                add_labels: vec!["ogg-tag".into()],
                remove_labels: vec![],
            },
            auth,
        )
        .await
        .map(drop),
        Verb::UpdateLabels => update_labels(
            server,
            v,
            UpdateLabelsParams {
                claim_id: id,
                add: vec!["ogg-tag".into()],
                remove: vec![],
            },
            auth,
        )
        .await
        .map(drop),
        Verb::UpdateLabelsResolved => update_labels(
            server,
            v,
            UpdateLabelsParams {
                claim_id: id,
                add: vec!["resolved".into()],
                remove: vec![],
            },
            auth,
        )
        .await
        .map(drop),
        Verb::EvidenceResolved => update_with_evidence(
            server,
            v,
            UpdateWithEvidenceParams {
                submission_id: None,
                claim_id: id,
                canonical_name: None,
                step_index: None,
                evidence_data: format!("closing {c}"),
                evidence_type: "empirical".into(),
                supports: true,
                strength: 0.9,
                source_url: None,
                labels: vec!["resolved".into()],
            },
            auth,
        )
        .await
        .map(drop),
        Verb::ResolveBacklog => resolve_backlog_item(
            server,
            v,
            ResolveBacklogItemParams {
                original_id: id,
                resolution_content: format!("fixed {c}"),
                methodology: None,
                basis_claim_ids: Vec::new(),
            },
            auth,
        )
        .await
        .map(drop),
    }
}

/// The verb's effect is on the claim.
async fn assert_landed(pool: &PgPool, verb: Verb, c: Uuid, who: &str) {
    let (labels, props, evidence) = state(pool, c).await;
    let has = |l: &str| labels.iter().any(|x| x == l);
    match verb {
        Verb::PatchProperties => assert_eq!(props["ogg_edit"], true, "{who}: {verb:?}: {props}"),
        Verb::PatchLabel | Verb::UpdateLabels => {
            assert!(has("ogg-tag"), "{who}: {verb:?}: {labels:?}");
        }
        Verb::UpdateLabelsResolved | Verb::ResolveBacklog => {
            assert!(has("resolved"), "{who}: {verb:?}: {labels:?}");
        }
        Verb::EvidenceResolved => {
            assert!(has("resolved"), "{who}: {verb:?}: {labels:?}");
            assert_eq!(evidence, 1, "{who}: {verb:?}: the evidence row");
        }
    }
}

/// Nothing the verb writes is on the claim.
async fn assert_untouched(pool: &PgPool, c: Uuid, who: &str) {
    let (labels, props, evidence) = state(pool, c).await;
    assert_eq!(
        labels,
        vec!["backlog".to_string()],
        "{who}: labels unchanged"
    );
    assert!(
        props.get("ogg_edit").is_none(),
        "{who}: properties unchanged: {props}"
    );
    assert_eq!(evidence, 0, "{who}: no evidence row");
}

/// `caller` (with `auth`, or stdio) is admitted to every verb in `verbs`, on
/// fresh claims `author` wrote into `group`.
#[allow(clippy::too_many_arguments)]
async fn assert_admitted(
    pool: &PgPool,
    server: &EpiGraphMcpFull,
    caller: Uuid,
    auth: Option<&AuthContext>,
    author: Uuid,
    group: Uuid,
    verbs: &[Verb],
    who: &str,
) {
    for &verb in verbs {
        let c = claim_of(pool, author, group, "a teammate's item").await;
        call(server, &viewer(pool, caller).await, auth, verb, c)
            .await
            .unwrap_or_else(|e| panic!("{who}: {verb:?} must be admitted: {e:?}"));
        assert_landed(pool, verb, c, who).await;
    }
}

/// `caller` is refused every verb in `verbs` by the coded `not_claim_writer`
/// refusal, with nothing written, on fresh claims `author` wrote into `group`.
#[allow(clippy::too_many_arguments)]
async fn assert_gate_refuses(
    pool: &PgPool,
    server: &EpiGraphMcpFull,
    caller: Uuid,
    auth: Option<&AuthContext>,
    author: Uuid,
    group: Uuid,
    verbs: &[Verb],
    who: &str,
) {
    for &verb in verbs {
        let c = claim_of(pool, author, group, "an item").await;
        assert_gate_refuses_on(pool, server, caller, auth, verb, c, who).await;
    }
}

/// `caller` is refused `verb` on the existing claim `c` by the coded
/// `not_claim_writer` refusal, with nothing written.
async fn assert_gate_refuses_on(
    pool: &PgPool,
    server: &EpiGraphMcpFull,
    caller: Uuid,
    auth: Option<&AuthContext>,
    verb: Verb,
    c: Uuid,
    who: &str,
) {
    let err = call(server, &viewer(pool, caller).await, auth, verb, c)
        .await
        .expect_err(&format!("{who}: {verb:?} must be refused"));
    assert_refused(&err, "not_claim_writer", c, &format!("{who}: {verb:?}"));
    assert_untouched(pool, c, &format!("{who}: {verb:?}")).await;
}

/// Team `team` (admin `adm`) with the author `a` and the writer `w`, both
/// direct writers and both humans (so bound once the binding is armed).
struct Team {
    team: Uuid,
    adm: Uuid,
    a: Uuid,
    w: Uuid,
}

async fn team(pool: &PgPool, tag: &str) -> Team {
    let (adm, _) = fixture::seed_human_operator(pool, &format!("{tag}-admin")).await;
    let (a, _) = fixture::seed_human_operator(pool, &format!("{tag}-author")).await;
    let (w, _) = fixture::seed_human_operator(pool, &format!("{tag}-writer")).await;
    let team = fixture::verb_team_group(pool, "Synthetic gate team", adm).await;
    fixture::verb_team_group_add(pool, team, a, "writer").await;
    fixture::verb_team_group_add(pool, team, w, "writer").await;
    Team { team, adm, a, w }
}

const POSTURES: [&str; 2] = ["unarmed", "armed"];

// ─────────────────────────────────────────────────────────────────────────────
// (b) a live owner-group writer who is not the author is admitted
// ─────────────────────────────────────────────────────────────────────────────

#[sqlx::test(migrations = "../../migrations")]
async fn an_owner_group_writer_who_is_not_the_author_is_admitted_over_http(pool: PgPool) {
    let (server, _) = app_role_server(&pool).await;
    let t = team(&pool, "ogg-b-http").await;
    let auth = human(t.w, &["claims:read", "claims:write"]);
    for posture in POSTURES {
        if posture == "armed" {
            arm(&pool).await;
        }
        let who = format!("{posture}: HTTP writer");
        assert_admitted(
            &pool,
            &server,
            t.w,
            Some(&auth),
            t.a,
            t.team,
            &ALL_VERBS,
            &who,
        )
        .await;
    }
}

/// The stdio principal is the server's own agent: a direct writer of the team
/// (linked to the team's writer `w`, so bound once armed) on the author's
/// claims.
#[sqlx::test(migrations = "../../migrations")]
async fn an_owner_group_writer_who_is_not_the_author_is_admitted_over_stdio(pool: PgPool) {
    let (server, me) = app_role_server(&pool).await;
    let t = team(&pool, "ogg-b-stdio").await;
    add_member(&pool, t.team, me, "writer").await;
    link(&pool, me, t.w).await;
    for posture in POSTURES {
        if posture == "armed" {
            arm(&pool).await;
        }
        let who = format!("{posture}: stdio writer");
        assert_admitted(&pool, &server, me, None, t.a, t.team, &ALL_VERBS, &who).await;
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// (c) authorship and links to the author admit nothing of their own
// ─────────────────────────────────────────────────────────────────────────────

/// The ex-author: `a` wrote the claims, then its team membership was revoked.
#[sqlx::test(migrations = "../../migrations")]
async fn an_ex_author_who_no_longer_writes_the_group_is_refused_over_http(pool: PgPool) {
    let (server, _) = app_role_server(&pool).await;
    let t = team(&pool, "ogg-c-ex-http").await;
    revoke(&pool, t.team, t.a).await;
    let auth = human(t.a, &["claims:read", "claims:write"]);
    for posture in POSTURES {
        if posture == "armed" {
            arm(&pool).await;
        }
        let who = format!("{posture}: HTTP ex-author");
        assert_gate_refuses(
            &pool,
            &server,
            t.a,
            Some(&auth),
            t.a,
            t.team,
            &ALL_VERBS,
            &who,
        )
        .await;
    }
    // POSITIVE CONTROL: the same verbs by the live writer land.
    let w = human(t.w, &["claims:read", "claims:write"]);
    assert_admitted(
        &pool,
        &server,
        t.w,
        Some(&w),
        t.a,
        t.team,
        &ALL_VERBS,
        "control",
    )
    .await;
}

/// The stdio ex-author: the server's agent wrote the claims into the team
/// while it was a writer there and before the binding was armed, then its
/// membership was revoked. It is linked to no human, so no operator-team grant
/// reaches the team either. (Unbound, it could not author a claim once the
/// binding is armed, `OPL01`, so every claim is seeded up front.)
#[sqlx::test(migrations = "../../migrations")]
async fn an_ex_author_who_no_longer_writes_the_group_is_refused_over_stdio(pool: PgPool) {
    let (server, me) = app_role_server(&pool).await;
    let t = team(&pool, "ogg-c-ex-stdio").await;
    add_member(&pool, t.team, me, "writer").await;
    let mut seeded = Vec::new();
    for posture in POSTURES {
        for verb in ALL_VERBS {
            seeded.push((posture, verb, claim_of(&pool, me, t.team, "my item").await));
        }
    }
    revoke(&pool, t.team, me).await;
    for posture in POSTURES {
        if posture == "armed" {
            arm(&pool).await;
        }
        let who = format!("{posture}: stdio ex-author");
        for &(_, verb, c) in seeded.iter().filter(|(p, _, _)| *p == posture) {
            assert_gate_refuses_on(&pool, &server, me, None, verb, c, &who).await;
        }
    }
}

/// The author's operator: agent `x` (a writer of the team) is linked to human
/// `op`, who holds no membership of the team. `op` is refused every verb.
#[sqlx::test(migrations = "../../migrations")]
async fn the_authors_operator_without_membership_is_refused_over_http(pool: PgPool) {
    let (server, _) = app_role_server(&pool).await;
    let t = team(&pool, "ogg-c-op").await;
    let (op, _) = fixture::seed_human_operator(&pool, "ogg-c-op-human").await;
    let (x, _) = fixture::seed_agent_with_group(&pool, "ogg-c-op-agent").await;
    link(&pool, x, op).await;
    add_member(&pool, t.team, x, "writer").await;
    let auth = human(op, &["claims:read", "claims:write"]);
    for posture in POSTURES {
        if posture == "armed" {
            arm(&pool).await;
        }
        let who = format!("{posture}: HTTP operator of the author");
        assert_gate_refuses(&pool, &server, op, Some(&auth), x, t.team, &ALL_VERBS, &who).await;
    }
}

/// The author's delegate: the server's agent is live-linked to the author `a`
/// and holds no membership of the team. Content is refused by the gate. Its
/// label verbs are admitted: its operator `a` writes the team, which is
/// migration 392's operator-team grant (label verbs only). Not
/// `update_with_evidence`'s label merge: the gate admits it too, and then
/// that tool's foreign-public rule refuses labels on a PUBLIC claim whose
/// group the stamp does not write (392's grant does not change that rule).
#[sqlx::test(migrations = "../../migrations")]
async fn the_authors_delegate_without_membership_is_refused_content_over_stdio(pool: PgPool) {
    let (server, me) = app_role_server(&pool).await;
    let t = team(&pool, "ogg-c-dlg").await;
    link(&pool, me, t.a).await;
    assert!(
        !fixture::has_unrevoked_row(&pool, t.team, me).await,
        "PREMISE: the delegate holds no team row"
    );
    for posture in POSTURES {
        if posture == "armed" {
            arm(&pool).await;
        }
        let who = format!("{posture}: stdio delegate of the author");
        assert_gate_refuses(
            &pool,
            &server,
            me,
            None,
            t.a,
            t.team,
            &[Verb::PatchProperties],
            &who,
        )
        .await;
        assert_admitted(
            &pool,
            &server,
            me,
            None,
            t.a,
            t.team,
            &OPERATOR_TEAM_LABEL_VERBS,
            &who,
        )
        .await;
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// (e) retract_claim needs an admin of the owner group
// ─────────────────────────────────────────────────────────────────────────────

fn retract(claim: Uuid, by: Uuid) -> RetractClaimParams {
    RetractClaimParams {
        claim_id: claim.to_string(),
        retracted_by: by.to_string(),
        reason: "retracted by a later finding".to_string(),
    }
}

/// Over HTTP: the plain writer `w` is refused (`not_claim_admin`, nothing
/// retired); the team's admin retracts the same claim.
#[sqlx::test(migrations = "../../migrations")]
async fn retract_needs_an_owner_group_admin_over_http(pool: PgPool) {
    let (server, _) = app_role_server(&pool).await;
    let t = team(&pool, "ogg-e-http").await;
    let by = claim_of(&pool, t.adm, t.team, "the retracting finding").await;
    for posture in POSTURES {
        if posture == "armed" {
            arm(&pool).await;
        }
        let c = claim_of(&pool, t.a, t.team, "a finding").await;
        let err = retract_claim(
            &server,
            &viewer(&pool, t.w).await,
            retract(c, by),
            Some(&human(t.w, &["claims:read", "claims:write"])),
        )
        .await
        .expect_err("a plain writer may not retract");
        assert_refused(
            &err,
            "not_claim_admin",
            c,
            &format!("{posture}: HTTP writer"),
        );
        assert_eq!(
            retirement(&pool, c).await,
            (true, None),
            "{posture}: nothing retired"
        );

        retract_claim(
            &server,
            &viewer(&pool, t.adm).await,
            retract(c, by),
            Some(&human(t.adm, &["claims:read", "claims:write"])),
        )
        .await
        .unwrap_or_else(|e| panic!("{posture}: the team's admin retracts: {e:?}"));
        assert_eq!(
            retirement(&pool, c).await,
            (false, Some("retraction".to_string())),
            "{posture}: the admin's retraction landed"
        );
    }
}

/// Over stdio: the server's agent as a plain writer of the team is refused;
/// as an admin of it, it retracts.
#[sqlx::test(migrations = "../../migrations")]
async fn retract_needs_an_owner_group_admin_over_stdio(pool: PgPool) {
    let (server, me) = app_role_server(&pool).await;
    let t = team(&pool, "ogg-e-stdio").await;
    add_member(&pool, t.team, me, "writer").await;
    link(&pool, me, t.adm).await;
    let by = claim_of(&pool, t.adm, t.team, "the retracting finding").await;
    let c = claim_of(&pool, t.a, t.team, "a finding").await;
    let err = retract_claim(&server, &viewer(&pool, me).await, retract(c, by), None)
        .await
        .expect_err("a plain writer may not retract over stdio");
    assert_refused(&err, "not_claim_admin", c, "stdio writer");
    assert_eq!(retirement(&pool, c).await, (true, None), "nothing retired");

    sqlx::query(
        "UPDATE group_memberships SET role = 'admin' WHERE group_id = $1 AND agent_id = $2",
    )
    .bind(t.team)
    .bind(me)
    .execute(&pool)
    .await
    .expect("promote the server's agent to admin of the team");
    for posture in POSTURES {
        if posture == "armed" {
            arm(&pool).await;
        }
        let c = claim_of(&pool, t.a, t.team, "a finding").await;
        retract_claim(&server, &viewer(&pool, me).await, retract(c, by), None)
            .await
            .unwrap_or_else(|e| panic!("{posture}: the stdio admin retracts: {e:?}"));
        assert_eq!(
            retirement(&pool, c).await,
            (false, Some("retraction".to_string())),
            "{posture}: the stdio admin's retraction landed"
        );
    }
}

/// `claims:admin` retracts a claim in a team the caller does not write, on the
/// audited borrow of the server agent's stamp (the server's agent, bound to the
/// team's admin, writes the team); without the scope the same caller is
/// refused by name.
#[sqlx::test(migrations = "../../migrations")]
async fn claims_admin_retracts_through_the_audited_borrow(pool: PgPool) {
    let (server, me) = app_role_server(&pool).await;
    let t = team(&pool, "ogg-e-admin").await;
    add_member(&pool, t.team, me, "writer").await;
    link(&pool, me, t.adm).await;
    let (ca, _) = fixture::seed_human_operator(&pool, "ogg-e-claims-admin").await;
    let by = claim_of(&pool, t.adm, t.team, "the retracting finding").await;
    let c = claim_of(&pool, t.a, t.team, "a finding").await;
    let v = viewer(&pool, ca).await;

    let err = retract_claim(
        &server,
        &v,
        retract(c, by),
        Some(&human(ca, &["claims:read", "claims:write"])),
    )
    .await
    .expect_err("without claims:admin the caller is a bystander");
    assert_refused(&err, "not_claim_writer", c, "bystander");

    let token = human(ca, &["claims:read", "claims:write", "claims:admin"]);
    seed_admin_grant(&pool, &token).await;
    retract_claim(&server, &v, retract(c, by), Some(&token))
        .await
        .unwrap_or_else(|e| panic!("claims:admin retracts on the borrow: {e:?}"));
    assert_eq!(
        retirement(&pool, c).await,
        (false, Some("retraction".to_string())),
        "the claims:admin retraction landed"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// World-owned claims
// ─────────────────────────────────────────────────────────────────────────────

/// The world group is memberless, so an owner-group gate does not make every
/// agent the owner of a world-owned claim (most pre-tenancy claims are): no
/// one controls one, its AUTHOR included, over HTTP and over stdio, and each
/// verb is refused by the coded refusal with nothing written. CALIBRATION:
/// `claims:admin` retires one on the audited admin path, so the refusals are
/// the gate's and not the fixture's. Before P1 the author arm passed the
/// author through the gate here, and the database's row security, not a
/// coded gate refusal, was what turned the act away.
#[sqlx::test(migrations = "../../migrations")]
async fn world_owned_claims_are_no_ones_to_control(pool: PgPool) {
    let (server, me) = app_role_server(&pool).await;
    let world = fixture::world_group(&pool).await;
    let (a, _) = fixture::seed_human_operator(&pool, "ogg-world-author").await;
    let auth = human(a, &["claims:read", "claims:write"]);
    assert_gate_refuses(
        &pool,
        &server,
        a,
        Some(&auth),
        a,
        world,
        &ALL_VERBS,
        "HTTP author of a world-owned claim",
    )
    .await;
    assert_gate_refuses(
        &pool,
        &server,
        me,
        None,
        me,
        world,
        &ALL_VERBS,
        "stdio author of a world-owned claim",
    )
    .await;

    let (ca, _) = fixture::seed_human_operator(&pool, "ogg-world-claims-admin").await;
    let token = human(ca, &["claims:read", "claims:write", "claims:admin"]);
    seed_admin_grant(&pool, &token).await;
    let c = claim_of(&pool, a, world, "a world-owned item").await;
    call(
        &server,
        &viewer(&pool, ca).await,
        Some(&token),
        Verb::UpdateLabelsResolved,
        c,
    )
    .await
    .unwrap_or_else(|e| panic!("CALIBRATION: claims:admin retires a world-owned claim: {e:?}"));
    assert!(
        state(&pool, c).await.0.contains(&"resolved".to_string()),
        "the claims:admin retirement landed"
    );
}
