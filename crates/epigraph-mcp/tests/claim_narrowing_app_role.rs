//! A person narrows the visibility of their OWN claims (migration 396,
//! backlog c83619e4) on the APPLICATION ROLE.
//!
//! Every server here is built from ONE `ScopedPool` downgraded to `epigraph_app`
//! (NOSUPERUSER, NOBYPASSRLS), and every "who can read it" question is asked on
//! a connection of that pool stamped as the reader. Seeding runs on the
//! superuser pool.
//!
//! What is pinned (the backlog item's DONE list, then the guards around it):
//! * a person's narrowing of their own claim that removes no reader
//!   (`readers_losing = 0`) is admitted;
//! * a narrowing that removes a reader, outside any undo window, is refused
//!   with SHR11 and changes nothing (no window at all, and a window the
//!   settings row closed);
//! * inside the undo window of the caller's OWN share or publicize, the same
//!   narrowing is admitted, and the reader it removes no longer reads the
//!   claim, its evidence or an edge on that evidence;
//! * another agent's claim is refused, and so is an operated agent narrowing
//!   its human's claim;
//! * a claim someone else wrote is taken back by whoever shared or published
//!   it, inside the window, and by nobody else: not its author, not another
//!   admin, not once built on, and not once a later act has replaced theirs
//!   (share-with-team ruling R12, migration 455);
//! * taking back a share or a publicize asks for the caller the act asked
//!   for, a registered person's own sign-in; a claim never shared does not;
//! * the window cannot be forged: an application session may not write the
//!   acts' audit rows itself;
//! * inside the window, a claim someone outside the narrower audience has
//!   built on since the act is refused with SHR13 (ruling R8);
//! * `readers_losing` counts every arm of the source audience, not only its
//!   direct members: a teammate's operated agents (operator link and 149
//!   client allowance) and a live role binding on the source team;
//! * leaving public is counted over the agents every reader can read: a
//!   group's author node is not among them (migration 474).

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;
use common::*;

use epigraph_auth::{AuthContext, ClientType};
use epigraph_core::ClaimId;
use epigraph_db::visibility::Viewer;
use epigraph_db::{ClaimRepository, ScopedPool, SessionGucMode};
use epigraph_mcp::server::EpiGraphMcpFull;
use epigraph_mcp::tools::claims::submit_claim;
use epigraph_mcp::tools::visibility::{narrow_claims, publicize_claims, share_claims_with_team};
use epigraph_mcp::types::{
    NarrowClaimsParams, PublicizeClaimsParams, ShareClaimsWithTeamParams, SubmitClaimParams,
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

/// `agent` submits; the new claim's id.
async fn write_as(pool: &PgPool, s: &AppRole, agent: Uuid, params: SubmitClaimParams) -> Uuid {
    let body = submit_claim(
        &s.server,
        &viewer(pool, agent).await,
        params,
        Some(&token(agent)),
    )
    .await
    .map(|r| first_text(&r))
    .expect("submit");
    parse_uuid_field(&body, "claim_id")
}

/// `(visibility, owner_group_id)` as stored.
async fn tenancy(pool: &PgPool, table: &str, id: Uuid) -> (String, Uuid) {
    sqlx::query_as(&format!(
        "SELECT visibility::text, owner_group_id FROM {table} WHERE id = $1"
    ))
    .bind(id)
    .fetch_one(pool)
    .await
    .expect("tenancy")
}

/// Every evidence and trace row of `claim`: `(visibility, owner)`.
async fn derived_tenancy(pool: &PgPool, claim: Uuid) -> Vec<(String, Uuid)> {
    sqlx::query_as(
        "SELECT visibility::text, owner_group_id FROM evidence WHERE claim_id = $1 \
         UNION ALL \
         SELECT visibility::text, owner_group_id FROM reasoning_traces WHERE claim_id = $1",
    )
    .bind(claim)
    .fetch_all(pool)
    .await
    .expect("derived rows")
}

/// Can `agent` read `claim` on an app-role connection stamped as `agent`?
async fn reads(pool: &PgPool, s: &AppRole, agent: Uuid, claim: Uuid) -> bool {
    let v = viewer(pool, agent).await;
    let mut conn = s.scoped.acquire_as(&v).await.expect("stamped connection");
    ClaimRepository::get_by_id(&mut *conn, &v, ClaimId::from_uuid(claim))
        .await
        .expect("read")
        .is_some()
}

async fn narrow(
    pool: &PgPool,
    s: &AppRole,
    agent: Uuid,
    ids: &[Uuid],
    to: &str,
) -> Result<serde_json::Value, epigraph_mcp::errors::McpError> {
    narrow_with(pool, s, agent, ids, to, Some(&token(agent))).await
}

/// [`narrow`] with the given request context: `None` is a stdio session.
async fn narrow_with(
    pool: &PgPool,
    s: &AppRole,
    agent: Uuid,
    ids: &[Uuid],
    to: &str,
    auth: Option<&AuthContext>,
) -> Result<serde_json::Value, epigraph_mcp::errors::McpError> {
    narrow_claims(
        &s.server,
        &viewer(pool, agent).await,
        NarrowClaimsParams {
            workflow_ids: Vec::new(),
            claim_ids: ids.iter().map(Uuid::to_string).collect(),
            to: to.to_string(),
            reason: Some("pulled back: not ready".to_string()),
            dry_run: None,
        },
        auth,
    )
    .await
    .map(|r| first_text(&r))
}

async fn share(pool: &PgPool, s: &AppRole, agent: Uuid, ids: &[Uuid], team: Uuid) {
    share_claims_with_team(
        &s.server,
        &viewer(pool, agent).await,
        ShareClaimsWithTeamParams {
            claim_ids: ids.iter().map(Uuid::to_string).collect(),
            group_id: team.to_string(),
            reason: "share the draft".to_string(),
            dry_run: Some(false),
            ..Default::default()
        },
        Some(&token(agent)),
    )
    .await
    .expect("shared");
}

async fn publicize(pool: &PgPool, s: &AppRole, agent: Uuid, ids: &[Uuid]) {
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
    .expect("publicized");
}

async fn narrowed_events(pool: &PgPool) -> Vec<(Option<Uuid>, serde_json::Value)> {
    sqlx::query_as(
        "SELECT agent_id, details FROM security_events WHERE event_type = 'claim.narrowed'",
    )
    .fetch_all(pool)
    .await
    .expect("events")
}

/// The one result row of a single-claim narrowing.
fn only_result(body: &serde_json::Value) -> &serde_json::Value {
    let results = body["results"].as_array().expect("results");
    assert_eq!(results.len(), 1, "{body}");
    &results[0]
}

/// DONE (1): a person narrows their own TEAM claim to private when the team's
/// only reader is the person: `readers_losing = 0`, no share act behind it,
/// admitted as `no_reader_loses`. The claim and its evidence land in the
/// person's home group, and one audit row names them.
#[sqlx::test(migrations = "../../migrations")]
async fn a_person_narrows_their_own_claim_when_no_reader_loses_it(pool: PgPool) {
    let s = app_role(&pool).await;
    let t = team(&pool, "solo team").await;
    let (h, home) = fixture::seed_human_operator(&pool, "narrow-solo").await;
    add_member(&pool, t, h, "admin").await;
    let c = write_as(&pool, &s, h, submit("a solo finding", "team", Some(t))).await;
    assert_eq!(tenancy(&pool, "claims", c).await, ("group".to_string(), t));

    let body = narrow(&pool, &s, h, &[c], "private")
        .await
        .expect("no reader loses it: admitted");
    let r = only_result(&body);
    assert_eq!(r["outcome"], "narrowed", "{body}");
    assert_eq!(r["admitted_by"], "no_reader_loses", "{body}");
    assert_eq!(r["readers_losing"], 0, "{body}");
    assert_eq!(
        tenancy(&pool, "claims", c).await,
        ("group".to_string(), home)
    );
    let derived = derived_tenancy(&pool, c).await;
    assert!(!derived.is_empty(), "the write made evidence to follow");
    assert!(
        derived.iter().all(|d| *d == ("group".to_string(), home)),
        "{derived:?}"
    );
    assert!(reads(&pool, &s, h, c).await, "the person still reads it");
    let events = narrowed_events(&pool).await;
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].0, Some(h));
    assert_eq!(events[0].1["to"], "private");
    assert_eq!(events[0].1["readers_losing"], 0);
    assert_eq!(events[0].1["admitted_no_reader_loses"], 1);
}

/// DONE (2): a narrowing that drops a reader outside any undo window is
/// refused with SHR11 and changes nothing. First with no act behind it (the
/// claim was written into the team), then with the person's own share behind
/// it but the window closed by the settings row.
#[sqlx::test(migrations = "../../migrations")]
async fn a_narrowing_that_drops_a_reader_outside_the_window_is_refused_shr11(pool: PgPool) {
    let s = app_role(&pool).await;
    let t = team(&pool, "team").await;
    let (h, home) = fixture::seed_human_operator(&pool, "narrow-h").await;
    let (bob, _) = fixture::seed_agent_with_group(&pool, "narrow-bob").await;
    add_member(&pool, t, h, "writer").await;
    add_member(&pool, t, bob, "reader").await;

    let written = write_as(
        &pool,
        &s,
        h,
        submit("written into the team", "team", Some(t)),
    )
    .await;
    let err = narrow(&pool, &s, h, &[written], "private")
        .await
        .expect_err("bob would lose it, and no act of h's opens a window");
    assert!(err.message.contains("SHR11"), "{err:?}");
    assert!(err.message.contains("1 reader(s) would lose it"), "{err:?}");
    assert_eq!(
        tenancy(&pool, "claims", written).await,
        ("group".to_string(), t)
    );
    assert!(reads(&pool, &s, bob, written).await, "bob still reads it");

    // h's own share, but a window of zero.
    let shared = write_as(
        &pool,
        &s,
        h,
        submit("shared, window closed", "private", None),
    )
    .await;
    share(&pool, &s, h, &[shared], t).await;
    sqlx::query("UPDATE share_settings SET undo_window = interval '0'")
        .execute(&pool)
        .await
        .expect("close the window");
    let err = narrow(&pool, &s, h, &[shared], "private")
        .await
        .expect_err("the window is closed");
    assert!(err.message.contains("SHR11"), "{err:?}");
    assert_eq!(
        tenancy(&pool, "claims", shared).await,
        ("group".to_string(), t)
    );
    assert_ne!(t, home);
    assert!(narrowed_events(&pool).await.is_empty(), "nothing audited");
}

/// DONE (3): inside the undo window of the person's OWN share, and of their
/// own publicize, the narrowing that drops a reader is admitted as
/// `undo_window`; the reader it drops no longer reads the claim, and no edge
/// on the claim or its evidence stays public.
#[sqlx::test(migrations = "../../migrations")]
async fn inside_the_undo_window_of_their_own_act_the_person_narrows(pool: PgPool) {
    let s = app_role(&pool).await;
    let t = team(&pool, "team").await;
    let (h, home) = fixture::seed_human_operator(&pool, "narrow-window").await;
    let (bob, _) = fixture::seed_agent_with_group(&pool, "narrow-window-bob").await;
    let (carol, _) = fixture::seed_agent_with_group(&pool, "narrow-window-carol").await;
    add_member(&pool, t, h, "admin").await;
    add_member(&pool, t, bob, "reader").await;

    // Undo a share: team back to home.
    let c = write_as(&pool, &s, h, submit("shared then pulled", "private", None)).await;
    share(&pool, &s, h, &[c], t).await;
    assert!(reads(&pool, &s, bob, c).await, "shared: bob reads it");
    let body = narrow(&pool, &s, h, &[c], "private")
        .await
        .expect("inside the window of h's own share");
    let r = only_result(&body);
    assert_eq!(r["admitted_by"], "undo_window", "{body}");
    assert_eq!(r["readers_losing"], 1, "{body}");
    assert_eq!(
        tenancy(&pool, "claims", c).await,
        ("group".to_string(), home)
    );
    assert!(!reads(&pool, &s, bob, c).await, "bob lost it");

    // Undo a publicize: public back to the team.
    let p = write_as(
        &pool,
        &s,
        h,
        submit("published then pulled", "team", Some(t)),
    )
    .await;
    let other = fixture::seed_public_claim(&pool, carol, "a public neighbour").await;
    fixture::seed_edge(&pool, other, p).await;
    publicize(&pool, &s, h, &[p]).await;
    assert!(reads(&pool, &s, carol, p).await, "public: carol reads it");
    // An edge from the published claim's EVIDENCE to the public neighbour:
    // stamped public by the edges trigger (both endpoints public). The claims
    // propagation does not reach it; the act's own evidence re-meet must.
    let ev: Uuid = sqlx::query_scalar("SELECT id FROM evidence WHERE claim_id = $1 LIMIT 1")
        .bind(p)
        .fetch_one(&pool)
        .await
        .expect("the claim's evidence");
    let ev_edge: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'evidence', $2, 'claim', 'supports') RETURNING id",
    )
    .bind(ev)
    .bind(other)
    .fetch_one(&pool)
    .await
    .expect("seed evidence edge");
    assert_eq!(tenancy(&pool, "edges", ev_edge).await.0, "public");
    let public_edges = |pool: PgPool| async move {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM edges e \
              WHERE e.visibility = 'public' \
                AND (e.source_id = $1 OR e.target_id = $1 \
                     OR e.source_id IN (SELECT id FROM evidence WHERE claim_id = $1) \
                     OR e.target_id IN (SELECT id FROM evidence WHERE claim_id = $1))",
        )
        .bind(p)
        .fetch_one(&pool)
        .await
        .expect("edges")
    };
    assert!(
        public_edges(pool.clone()).await > 0,
        "the publicize widened an edge: the narrowing has one to narrow"
    );
    let body = narrow(&pool, &s, h, &[p], "group")
        .await
        .expect("inside the window of h's own publicize");
    let r = only_result(&body);
    assert_eq!(r["admitted_by"], "undo_window", "{body}");
    assert_eq!(tenancy(&pool, "claims", p).await, ("group".to_string(), t));
    assert!(!reads(&pool, &s, carol, p).await, "carol lost it");
    assert!(reads(&pool, &s, bob, p).await, "the team still reads it");
    assert!(
        derived_tenancy(&pool, p)
            .await
            .iter()
            .all(|d| d.0 == "group"),
        "evidence and traces narrowed with it"
    );
    assert_eq!(
        public_edges(pool.clone()).await,
        0,
        "no edge on the claim or its evidence stays public"
    );
    assert_eq!(
        tenancy(&pool, "edges", ev_edge).await,
        ("group".to_string(), t),
        "the evidence edge is re-met to the narrowed evidence's group"
    );
    let events = narrowed_events(&pool).await;
    assert_eq!(events.len(), 2, "{events:?}");
    assert!(events.iter().all(|e| e.1["admitted_undo_window"] == 1));
}

/// DONE (4): another agent's claim is refused, even to a member of its team
/// and with no reader losing it; and an operated agent may not narrow its
/// human's claim (a person makes the call). Nothing changes.
#[sqlx::test(migrations = "../../migrations")]
async fn another_agents_claim_is_refused(pool: PgPool) {
    let s = app_role(&pool).await;
    let t = team(&pool, "team").await;
    let (h, _) = fixture::seed_human_operator(&pool, "narrow-owner").await;
    let (other, _) = fixture::seed_human_operator(&pool, "narrow-other").await;
    let (crew, _) = fixture::seed_agent_with_group(&pool, "narrow-crew").await;
    add_member(&pool, t, h, "admin").await;
    add_member(&pool, t, other, "writer").await;
    {
        let mut conn = pool.acquire().await.expect("acquire");
        epigraph_db::AgentRepository::link_operator(&mut conn, crew, h)
            .await
            .expect("live link");
    }

    let theirs = write_as(&pool, &s, other, submit("other's claim", "team", Some(t))).await;
    let err = narrow(&pool, &s, h, &[theirs], "private")
        .await
        .expect_err("not h's claim");
    assert!(err.message.contains("not yours"), "{err:?}");
    assert_eq!(
        tenancy(&pool, "claims", theirs).await,
        ("group".to_string(), t)
    );

    let mine = write_as(&pool, &s, h, submit("h's claim", "team", Some(t))).await;
    let err = narrow(&pool, &s, crew, &[mine], "private")
        .await
        .expect_err("an operated agent is not a person");
    assert!(err.message.contains("only a person"), "{err:?}");
    assert_eq!(
        tenancy(&pool, "claims", mine).await,
        ("group".to_string(), t)
    );
    assert!(narrowed_events(&pool).await.is_empty(), "nothing audited");
}

/// Whoever published or shared a claim someone else wrote takes it back,
/// inside the window: each undo restores the audience the claim had before
/// that act, in turn. The author has no window (it is the actor's).
#[sqlx::test(migrations = "../../migrations")]
async fn a_person_takes_back_their_own_act_on_a_claim_someone_else_wrote(pool: PgPool) {
    let s = app_role(&pool).await;
    let t = team(&pool, "team").await;
    let (h, home) = fixture::seed_human_operator(&pool, "undo-actor").await;
    let (author, _) = fixture::seed_human_operator(&pool, "undo-author").await;
    let (bob, _) = fixture::seed_agent_with_group(&pool, "undo-bob").await;
    add_member(&pool, t, h, "admin").await;
    add_member(&pool, t, author, "writer").await;
    add_member(&pool, t, bob, "reader").await;
    add_member(&pool, home, author, "writer").await;

    let c = fixture::seed_group_claim(&pool, author, home, "the author's, in h's space").await;
    share(&pool, &s, h, &[c], t).await;
    publicize(&pool, &s, h, &[c]).await;

    let err = narrow(&pool, &s, author, &[c], "group")
        .await
        .expect_err("the window is the actor's, not the author's");
    assert!(err.message.contains("SHR11"), "{err:?}");
    assert_eq!(
        tenancy(&pool, "claims", c).await,
        ("public".to_string(), t),
        "nothing changed"
    );

    for (to, owner) in [("group", t), ("private", home)] {
        let body = narrow(&pool, &s, h, &[c], to)
            .await
            .expect("h takes back h's own act");
        assert_eq!(
            only_result(&body)["admitted_by"],
            "undo_window",
            "{to}: {body}"
        );
        assert_eq!(
            tenancy(&pool, "claims", c).await,
            ("group".to_string(), owner),
            "{to}"
        );
    }
    assert!(!reads(&pool, &s, bob, c).await, "bob lost it");
    assert!(reads(&pool, &s, author, c).await, "its author reads it");
    let events = narrowed_events(&pool).await;
    assert_eq!(events.len(), 2, "{events:?}");
    assert!(events.iter().all(|e| e.0 == Some(h)
        && e.1["undo_event_ids"]
            .as_array()
            .is_some_and(|ids| ids.len() == 1)));
}

/// The exception reaches only the caller's own, live act: another admin's
/// publicize, a closed window (even when no reader would lose the claim), a
/// claim built on since, and an act a later one replaced are each refused
/// with nothing changed.
#[sqlx::test(migrations = "../../migrations")]
async fn someone_elses_claim_is_refused_without_a_live_act_of_the_callers(pool: PgPool) {
    let s = app_role(&pool).await;
    let t = team(&pool, "team").await;
    let (h, home) = fixture::seed_human_operator(&pool, "undo-limits").await;
    let (author, _) = fixture::seed_human_operator(&pool, "undo-limits-author").await;
    let (carol, _) = fixture::seed_agent_with_group(&pool, "undo-limits-carol").await;
    add_member(&pool, t, h, "admin").await;
    add_member(&pool, t, author, "admin").await;
    add_member(&pool, home, author, "writer").await;
    let seed = |label: &'static str, group: Uuid| {
        let pool = pool.clone();
        async move { fixture::seed_group_claim(&pool, author, group, label).await }
    };
    let refused =
        |claim: Uuid, to: &'static str, why: &'static str, state: (&'static str, Uuid)| {
            let (pool, s) = (&pool, &s);
            async move {
                let err = narrow(pool, s, h, &[claim], to).await.expect_err(why);
                let want = if why == "built on" {
                    "SHR13"
                } else {
                    "not yours"
                };
                assert!(err.message.contains(want), "{why}: {err:?}");
                assert_eq!(
                    tenancy(pool, "claims", claim).await,
                    (state.0.to_string(), state.1),
                    "{why}: nothing changed"
                );
            }
        };

    // The author published it, not h.
    let c = seed("published by its author", t).await;
    publicize(&pool, &s, author, &[c]).await;
    refused(c, "group", "another person's act", ("public", t)).await;

    // h published it and took it back; its author then published it. h's
    // first act is still in the window, and is not what made it public now.
    let c = seed("published twice", t).await;
    publicize(&pool, &s, h, &[c]).await;
    narrow(&pool, &s, h, &[c], "group")
        .await
        .expect("h takes back h's act");
    publicize(&pool, &s, author, &[c]).await;
    refused(c, "group", "a later act replaced it", ("public", t)).await;

    // Someone outside the team built on it.
    let c = seed("published, then challenged", t).await;
    publicize(&pool, &s, h, &[c]).await;
    sqlx::query(
        "INSERT INTO challenges (claim_id, challenger_id, challenge_type, explanation) \
         VALUES ($1, $2, 'factual_error', 'carol disagrees')",
    )
    .bind(c)
    .bind(carol)
    .execute(&pool)
    .await
    .expect("seed challenge");
    refused(c, "group", "built on", ("public", t)).await;

    // The window closed. Everyone in the team reads h's space, so no reader
    // would lose the claim: that admits only a claim of the caller's own.
    let c = seed("shared, window closed", home).await;
    let own = fixture::seed_group_claim(&pool, h, home, "h's own, window closed").await;
    share(&pool, &s, h, &[c, own], t).await;
    sqlx::query("UPDATE share_settings SET undo_window = interval '0'")
        .execute(&pool)
        .await
        .expect("close the window");
    refused(c, "private", "outside the window", ("group", t)).await;
    let body = narrow(&pool, &s, h, &[own], "private")
        .await
        .expect("h's own claim: no reader loses it");
    assert_eq!(
        only_result(&body)["admitted_by"],
        "undo_no_reader_loses",
        "{body}"
    );
}

/// The claims of [`only_the_persons_own_sign_in_takes_back_an_act`], each
/// written by `p`, and what `p`'s own sign-in answers for each.
struct Undos {
    /// Shared into a team nobody else reads.
    alone: Uuid,
    /// Shared into a team a teammate reads, inside the window.
    read: Uuid,
    /// Published from that team, inside the window.
    public: Uuid,
    /// Written into the first team; no act moved it.
    written: Uuid,
}

async fn undos(pool: &PgPool, s: &AppRole, p: Uuid, home: Uuid) -> (Undos, Uuid, Uuid) {
    let solo = team(pool, "nobody else").await;
    let shared = team(pool, "with a teammate").await;
    let (bob, _) = fixture::seed_agent_with_group(pool, "a teammate").await;
    add_member(pool, solo, p, "admin").await;
    add_member(pool, shared, p, "admin").await;
    add_member(pool, shared, bob, "reader").await;
    let u = Undos {
        alone: fixture::seed_group_claim(pool, p, home, "shared, read by nobody else").await,
        read: fixture::seed_group_claim(pool, p, home, "shared, read by bob").await,
        public: fixture::seed_group_claim(pool, p, shared, "published").await,
        written: fixture::seed_group_claim(pool, p, solo, "written into the team").await,
    };
    share(pool, s, p, &[u.alone], solo).await;
    share(pool, s, p, &[u.read], shared).await;
    publicize(pool, s, p, &[u.public]).await;
    (u, solo, shared)
}

/// Every undo in `u`, and a batch holding one, is refused `p` on `auth`,
/// saying how to sign in, with nothing moved and nothing audited.
async fn assert_no_undo(
    pool: &PgPool,
    s: &AppRole,
    who: &str,
    p: Uuid,
    auth: Option<&AuthContext>,
    (u, solo, shared): &(Undos, Uuid, Uuid),
) {
    let audited = narrowed_events(pool).await.len();
    for (ids, to, refused) in [
        (vec![u.alone], "private", u.alone),
        (vec![u.read], "private", u.read),
        (vec![u.public], "group", u.public),
        (vec![u.written, u.alone], "private", u.alone),
    ] {
        let err = narrow_with(pool, s, p, &ids, to, auth)
            .await
            .expect_err(who);
        assert!(
            err.message.contains("Sign in as yourself")
                && err.message.contains(&refused.to_string()),
            "{who}, {to}: {err:?}"
        );
    }
    for (id, state) in [
        (u.alone, ("group", *solo)),
        (u.written, ("group", *solo)),
        (u.read, ("group", *shared)),
        (u.public, ("public", *shared)),
    ] {
        assert_eq!(
            tenancy(pool, "claims", id).await,
            (state.0.to_string(), state.1),
            "{who}: nothing moved"
        );
    }
    assert_eq!(narrowed_events(pool).await.len(), audited, "{who}: audited");
}

/// Taking back a share or a publicize needs the sign-in the act itself needs.
/// The registered person who made the acts is refused over stdio, on an agent
/// client's token naming them and on a delegated run token, whether or not a
/// reader would lose the claim; their own token then takes each back. The
/// person is this server's own agent, so the stdio call is made as them too.
/// Their claim that no act shared moves on any of these sign-ins.
#[sqlx::test(migrations = "../../migrations")]
async fn only_the_persons_own_sign_in_takes_back_an_act(pool: PgPool) {
    let s = app_role(&pool).await;
    let p = s.server.server_agent_id().await.expect("server agent");
    fixture::make_human_operator(&pool, p).await;
    let home = {
        let mut conn = pool.acquire().await.expect("acquire");
        epigraph_db::AgentRepository::ensure_personal_group(&mut conn, p)
            .await
            .expect("home group")
    };
    let agent_client = AuthContext {
        client_type: ClientType::Agent,
        ..token(p)
    };
    let delegated = AuthContext {
        delegated_by: Some(Uuid::new_v4()),
        ..token(p)
    };
    let made = undos(&pool, &s, p, home).await;
    for (who, auth) in [
        ("stdio", None),
        ("an agent client's token", Some(&agent_client)),
        ("a delegated run token", Some(&delegated)),
    ] {
        assert_no_undo(&pool, &s, who, p, auth, &made).await;
        let kept = fixture::seed_group_claim(&pool, p, made.1, &format!("written, {who}")).await;
        let body = narrow_with(&pool, &s, p, &[kept], "private", auth)
            .await
            .unwrap_or_else(|e| panic!("{who}: no act to take back: {e:?}"));
        assert_eq!(
            only_result(&body)["admitted_by"],
            "no_reader_loses",
            "{who}"
        );
    }
    let (u, _, shared) = made;
    for (id, to, by, state) in [
        (u.alone, "private", "undo_no_reader_loses", home),
        (u.read, "private", "undo_window", home),
        (u.public, "group", "undo_window", shared),
    ] {
        let body = narrow(&pool, &s, p, &[id], to)
            .await
            .expect("their own token takes it back");
        assert_eq!(only_result(&body)["admitted_by"], by, "{body}");
        assert_eq!(
            tenancy(&pool, "claims", id).await,
            ("group".to_string(), state)
        );
    }
}

/// The database holds the other half: a person whose sign-in is suspended,
/// and one no longer registered, take nothing back on their own token, though
/// both still count as a person. Neither does the share's age matter: with the
/// window closed the claim nobody else reads is refused the same way. What no
/// act shared they still take private.
#[sqlx::test(migrations = "../../migrations")]
async fn a_suspended_or_unregistered_person_takes_back_no_act(pool: PgPool) {
    let s = app_role(&pool).await;
    for (who, sql) in [
        (
            "suspended",
            "UPDATE oauth_clients SET status = 'suspended' WHERE agent_id = $1",
        ),
        (
            "unregistered",
            "UPDATE human_operators SET revoked_at = now(), revoked_by = session_user, \
                    revoked_reason = 'test' \
              WHERE agent_id = $1",
        ),
    ] {
        let (p, home) = fixture::seed_human_operator(&pool, who).await;
        let made = undos(&pool, &s, p, home).await;
        sqlx::query(sql)
            .bind(p)
            .execute(&pool)
            .await
            .expect("no longer a registered, active person");
        assert_no_undo(&pool, &s, who, p, Some(&token(p)), &made).await;
        let body = narrow(&pool, &s, p, &[made.0.written], "private")
            .await
            .expect("no act shared it");
        assert_eq!(
            only_result(&body)["admitted_by"],
            "no_reader_loses",
            "{who}"
        );
    }
}

/// The window cannot be forged: an application session stamped as the person
/// may not write a `claim.shared_with_team` (or `claim.publicized`, or
/// `claim.narrowed`) row itself, so the only rows that open a window are the
/// ones the acts wrote.
#[sqlx::test(migrations = "../../migrations")]
async fn an_application_session_cannot_write_the_acts_audit_rows(pool: PgPool) {
    let s = app_role(&pool).await;
    let (h, _) = fixture::seed_human_operator(&pool, "narrow-forger").await;
    let v = viewer(&pool, h).await;
    for event in [
        "claim.shared_with_team",
        "claim.publicized",
        " Claim.Narrowed ",
    ] {
        let mut conn = s.scoped.acquire_as(&v).await.expect("stamped connection");
        let r = sqlx::query(
            "INSERT INTO security_events (event_type, agent_id, success, details) \
             VALUES ($1, $2, true, '{}'::jsonb)",
        )
        .bind(event)
        .bind(h)
        .execute(&mut *conn)
        .await;
        let code = r
            .expect_err("the definers' event types are theirs")
            .as_database_error()
            .and_then(|d| d.code().map(|c| c.to_string()));
        assert_eq!(code.as_deref(), Some("42501"), "{event}");
    }
    // Any other attributed event of its own is still writable (077).
    let mut conn = s.scoped.acquire_as(&v).await.expect("stamped connection");
    sqlx::query(
        "INSERT INTO security_events (event_type, agent_id, success, details) \
         VALUES ('claim.viewed', $1, true, '{}'::jsonb)",
    )
    .bind(h)
    .execute(&mut *conn)
    .await
    .expect("an ordinary own event");
}

/// R8: inside the window, once someone outside the narrower audience has
/// built on the claim since the act (here a challenge by an outsider to a
/// claim h published), the narrowing is refused with SHR13 and changes
/// nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_built_on_since_the_act_is_refused_shr13(pool: PgPool) {
    let s = app_role(&pool).await;
    let t = team(&pool, "team").await;
    let (h, _) = fixture::seed_human_operator(&pool, "narrow-r8").await;
    let (carol, _) = fixture::seed_agent_with_group(&pool, "narrow-r8-carol").await;
    add_member(&pool, t, h, "admin").await;
    let p = write_as(
        &pool,
        &s,
        h,
        submit("published, then challenged", "team", Some(t)),
    )
    .await;
    publicize(&pool, &s, h, &[p]).await;
    sqlx::query(
        "INSERT INTO challenges (claim_id, challenger_id, challenge_type, explanation) \
         VALUES ($1, $2, 'factual_error', 'carol disagrees')",
    )
    .bind(p)
    .bind(carol)
    .execute(&pool)
    .await
    .expect("seed challenge");

    let err = narrow(&pool, &s, h, &[p], "group")
        .await
        .expect_err("carol built on it");
    assert!(err.message.contains("SHR13"), "{err:?}");
    assert_eq!(tenancy(&pool, "claims", p).await, ("public".to_string(), t));
    assert!(reads(&pool, &s, carol, p).await, "carol still reads it");
}

/// `docs/runbooks/396-undo.sql` removes the act, its helpers, the policy and
/// the settings row, leaves a narrowed claim narrowed, and is a no-op when run
/// again; after it the MCP tool answers a database error, not a narrowing.
#[sqlx::test(migrations = "../../migrations")]
async fn the_undo_runbook_removes_the_act_and_is_idempotent(pool: PgPool) {
    let s = app_role(&pool).await;
    let t = team(&pool, "solo team").await;
    let (h, home) = fixture::seed_human_operator(&pool, "narrow-undo").await;
    add_member(&pool, t, h, "admin").await;
    let c = write_as(
        &pool,
        &s,
        h,
        submit("narrowed before the undo", "team", Some(t)),
    )
    .await;
    narrow(&pool, &s, h, &[c], "private")
        .await
        .expect("narrowed");

    let undo = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/396-undo.sql"),
    )
    .expect("the runbook");
    for _ in 0..2 {
        sqlx::raw_sql(&undo)
            .execute(&pool)
            .await
            .expect("the undo applies, twice");
    }
    let left: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace \
                  WHERE n.nspname = 'public' AND p.proname IN ('epigraph_narrow_claims', \
                        'epigraph_narrowing_built_on', 'epigraph_narrowing_readers_losing', \
                        'epigraph_reads_group')) \
              + (SELECT count(*) FROM pg_policies \
                  WHERE policyname = 'security_events_visibility_act_privileged') \
              + (SELECT count(*) FROM pg_class WHERE oid = to_regclass('public.share_settings'))",
    )
    .fetch_one(&pool)
    .await
    .expect("catalog");
    assert_eq!(left, 0, "396's objects are gone");
    assert_eq!(
        tenancy(&pool, "claims", c).await,
        ("group".to_string(), home),
        "a narrowed claim stays narrowed"
    );
    let mine = write_as(&pool, &s, h, submit("after the undo", "team", Some(t))).await;
    narrow(&pool, &s, h, &[mine], "private")
        .await
        .expect_err("no act after the undo");
    assert_eq!(
        tenancy(&pool, "claims", mine).await,
        ("group".to_string(), t)
    );
}

/// Only an audit row the 396 policy could have vetted opens a window: one
/// dated before `share_settings.audit_trusted_from` (before 396, when an
/// application session could still append it) or after `now()` does not,
/// and the narrowing it would admit answers SHR11. Calibration: the same row
/// dated now (written here on a superuser session, as an operator could)
/// does open it, so the refusals come from the two dates alone.
#[sqlx::test(migrations = "../../migrations")]
async fn an_audit_row_from_before_396_or_from_the_future_opens_no_window(pool: PgPool) {
    let s = app_role(&pool).await;
    let t = team(&pool, "team").await;
    let (h, home) = fixture::seed_human_operator(&pool, "narrow-dates").await;
    let (bob, _) = fixture::seed_agent_with_group(&pool, "narrow-dates-bob").await;
    add_member(&pool, t, h, "admin").await;
    add_member(&pool, t, bob, "reader").await;
    let c = write_as(
        &pool,
        &s,
        h,
        submit("never shared by an act", "team", Some(t)),
    )
    .await;
    let plant = |offset: &'static str| {
        let pool = pool.clone();
        async move {
            sqlx::query(&format!(
                "INSERT INTO security_events (event_type, agent_id, success, details, created_at) \
                 VALUES ('claim.shared_with_team', $1, true, \
                         jsonb_build_object('claim_ids', jsonb_build_array($2::uuid), \
                                            'from_group_id', $3::uuid, 'to_group_id', $4::uuid), \
                         now() + interval '{offset}')"
            ))
            .bind(h)
            .bind(c)
            .bind(home)
            .bind(t)
            .execute(&pool)
            .await
            .expect("plant an audit row");
        }
    };

    // Before 396 vetted the writers.
    plant("-1 minute").await;
    sqlx::query("UPDATE share_settings SET audit_trusted_from = now()")
        .execute(&pool)
        .await
        .expect("move the trust line past the planted row");
    let err = narrow(&pool, &s, h, &[c], "private")
        .await
        .expect_err("a row from before 396 opens no window");
    assert!(err.message.contains("SHR11"), "{err:?}");

    // From the future.
    plant("1 hour").await;
    let err = narrow(&pool, &s, h, &[c], "private")
        .await
        .expect_err("a row from the future opens no window");
    assert!(err.message.contains("SHR11"), "{err:?}");
    assert_eq!(tenancy(&pool, "claims", c).await, ("group".to_string(), t));

    // Calibration: dated now, after the trust line.
    plant("0 seconds").await;
    let body = narrow(&pool, &s, h, &[c], "private")
        .await
        .expect("a row dated now, after the trust line, opens the window");
    assert_eq!(only_result(&body)["admitted_by"], "undo_window", "{body}");
}

/// An agent with its own personal group whose service client is allowlisted
/// to `operator` (migration 149), with NO operator link: `epigraph_human_of`
/// resolves it to `operator` through the allowance alone.
async fn allowlisted_agent(pool: &PgPool, operator: Uuid, label: &str) -> Uuid {
    let (agent, _) = fixture::seed_agent_with_group(pool, label).await;
    let client: Uuid = sqlx::query_scalar(
        "INSERT INTO oauth_clients (client_id, client_name, client_type, allowed_scopes, \
                                    status, agent_id, legal_entity_name, legal_contact_email) \
         VALUES ($1, $2, 'service', ARRAY['claims:write'], 'active', $3, \
                 'Fixture Org', 'fixture@example.invalid') RETURNING id",
    )
    .bind(format!("allowlisted-{label}-{agent}"))
    .bind(format!("allowlisted {label}"))
    .bind(agent)
    .fetch_one(pool)
    .await
    .expect("the agent's service client");
    let binding: Option<String> =
        fixture::as_role(pool, "epigraph_maintenance", |mut c| async move {
            let b = sqlx::query_scalar(
                "SELECT effective_binding \
                   FROM public.epigraph_allow_author_binding_client($1, $2, 'test')",
            )
            .bind(client)
            .bind(operator)
            .fetch_one(&mut *c)
            .await
            .expect("allow the agent's client");
            (c, b)
        })
        .await;
    assert_eq!(
        binding.as_deref(),
        Some(epigraph_db::CLIENT_ALLOWLIST_BINDING),
        "CALIBRATION: {label} is bound through the allowlist only"
    );
    agent
}

/// `readers_losing` counts a teammate's OPERATED agents, not only the
/// teammate: team T = {h, x}, x a human operator who operates `linked`
/// (operator link) and `allowed` (149 client allowance). Both agents read
/// T's claims through x (234's arm); neither reads h's home group. Leaving T
/// for home outside any window drops x, `linked` and `allowed`: exactly 3,
/// refused SHR11, nothing changed, and both agents still read the claim.
/// Dropping either candidate arm of `epigraph_narrowing_readers_losing`
/// changes the count this pins.
#[sqlx::test(migrations = "../../migrations")]
async fn a_teammates_operated_agents_count_as_readers_losing(pool: PgPool) {
    let s = app_role(&pool).await;
    let t = team(&pool, "team with crews").await;
    let (h, _) = fixture::seed_human_operator(&pool, "narrow-crews-h").await;
    let (x, _) = fixture::seed_human_operator(&pool, "narrow-crews-x").await;
    let (linked, _) = fixture::seed_agent_with_group(&pool, "narrow-crews-linked").await;
    add_member(&pool, t, h, "admin").await;
    add_member(&pool, t, x, "writer").await;
    {
        let mut conn = pool.acquire().await.expect("acquire");
        epigraph_db::AgentRepository::link_operator(&mut conn, linked, x)
            .await
            .expect("live link");
    }
    let allowed = allowlisted_agent(&pool, x, "crew").await;

    let c = write_as(&pool, &s, h, submit("read by x's crew", "team", Some(t))).await;
    assert!(
        reads(&pool, &s, linked, c).await,
        "CALIBRATION: x's linked agent reads the team claim"
    );
    assert!(
        reads(&pool, &s, allowed, c).await,
        "CALIBRATION: x's allowlisted agent reads the team claim"
    );

    let err = narrow(&pool, &s, h, &[c], "private")
        .await
        .expect_err("x and x's two agents would lose it, and no act opens a window");
    assert!(err.message.contains("SHR11"), "{err:?}");
    assert!(
        err.message.contains("3 reader(s) would lose it"),
        "x, the linked agent and the allowlisted agent: {err:?}"
    );
    assert_eq!(tenancy(&pool, "claims", c).await, ("group".to_string(), t));
    assert!(
        reads(&pool, &s, linked, c).await,
        "the linked agent still reads it"
    );
    assert!(
        reads(&pool, &s, allowed, c).await,
        "the allowlisted agent still reads it"
    );
    assert!(narrowed_events(&pool).await.is_empty(), "nothing audited");
}

/// A live ROLE BINDING on the source team is a reader losing even when h is
/// the team's only member: team T = {h} plus one live `group_role_bindings`
/// row (165) whose role has no binding on h's home. Without the binding term
/// the act would answer `readers_losing = 0` and admit the narrowing with no
/// window; with it, SHR11 for exactly 1 reader, nothing changed. Calibration:
/// once the binding is ended, the same narrowing is admitted as
/// `no_reader_loses`.
#[sqlx::test(migrations = "../../migrations")]
async fn a_live_role_binding_on_the_team_counts_as_a_reader_losing(pool: PgPool) {
    let s = app_role(&pool).await;
    let t = team(&pool, "role-bound team").await;
    let (h, home) = fixture::seed_human_operator(&pool, "narrow-role-h").await;
    add_member(&pool, t, h, "admin").await;
    let key = format!("role:narrow-test-{}", Uuid::new_v4().simple());
    let node = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO agents (id, public_key, display_name, agent_type, role, labels) \
         VALUES ($1, uuid_send(gen_random_uuid()) || uuid_send(gen_random_uuid()), $2, 'role', \
                 'custom', ARRAY['role'])",
    )
    .bind(node)
    .bind(&key)
    .execute(&pool)
    .await
    .expect("role node");
    sqlx::query(
        "INSERT INTO platform_roles (key, elevates, reads_audit, role_node_id, description) \
         VALUES ($1, false, false, $2, 'narrowing test role')",
    )
    .bind(&key)
    .bind(node)
    .execute(&pool)
    .await
    .expect("platform role");
    let binding: Uuid = sqlx::query_scalar(
        "INSERT INTO group_role_bindings (group_id, role, member_role, include_agents, reason) \
         VALUES ($1, $2, 'reader', false, 'narrowing test binding') RETURNING id",
    )
    .bind(t)
    .bind(&key)
    .fetch_one(&pool)
    .await
    .expect("live role binding on the team");

    let c = write_as(&pool, &s, h, submit("read through a role", "team", Some(t))).await;
    let err = narrow(&pool, &s, h, &[c], "private")
        .await
        .expect_err("the role's readers would lose it, and no act opens a window");
    assert!(err.message.contains("SHR11"), "{err:?}");
    assert!(err.message.contains("1 reader(s) would lose it"), "{err:?}");
    assert_eq!(tenancy(&pool, "claims", c).await, ("group".to_string(), t));
    assert!(narrowed_events(&pool).await.is_empty(), "nothing audited");

    // Calibration: with the binding ended, nobody but h reads T.
    sqlx::query(
        "UPDATE group_role_bindings SET revoked_at = now(), revoked_by = session_user, \
                revoked_reason = 'narrowing test end' WHERE id = $1",
    )
    .bind(binding)
    .execute(&pool)
    .await
    .expect("end the binding");
    let body = narrow(&pool, &s, h, &[c], "private")
        .await
        .expect("no binding, no other reader: admitted");
    assert_eq!(
        only_result(&body)["admitted_by"],
        "no_reader_loses",
        "{body}"
    );
    assert_eq!(
        tenancy(&pool, "claims", c).await,
        ("group".to_string(), home)
    );
}

// ---- the estimate counts the agents every reader can read (migration 474) ----

/// (agents every reader can read, group author nodes), read past row security.
async fn agent_counts(pool: &PgPool) -> (i64, i64) {
    sqlx::query_as(
        "SELECT count(*) FILTER (WHERE scope_group_id IS NULL), \
                count(*) FILTER (WHERE scope_group_id IS NOT NULL) FROM agents",
    )
    .fetch_one(pool)
    .await
    .expect("count agents")
}

/// The number the act shows `agent` for taking `claim` out of public: no act
/// of theirs opens a window, so it is refused with SHR11, says how many
/// readers would lose the claim, and changes nothing. The act has no dry run;
/// this refusal is its preview.
async fn previewed(pool: &PgPool, s: &AppRole, agent: Uuid, claim: Uuid) -> i64 {
    let err = narrow(pool, s, agent, &[claim], "group")
        .await
        .expect_err("leaving public removes readers, and no act opens a window");
    assert!(err.message.contains("SHR11"), "{err:?}");
    let (before, _) = err
        .message
        .split_once(" reader(s) would lose it")
        .unwrap_or_else(|| panic!("the refusal names the number: {err:?}"));
    before
        .rsplit(|c: char| !c.is_ascii_digit())
        .next()
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| panic!("a number before 'reader(s)': {err:?}"))
}

/// Ingest a one-atom document by `authors` into `group` as `agent`.
async fn ingest_into(pool: &PgPool, s: &AppRole, agent: Uuid, group: Uuid, authors: &[&str]) {
    let extraction: epigraph_ingest::document::schema::DocumentExtraction =
        serde_json::from_value(serde_json::json!({
            "source": {
                "title": "Narrowing estimate paper", "doi": "10.9999/narrowing-estimate",
                "source_type": "Paper",
                "authors": authors.iter().map(|n| serde_json::json!({"name": n}))
                    .collect::<Vec<_>>(),
            },
            "thesis": "Narrowing estimate thesis", "thesis_derivation": "TopDown",
            "sections": [{"title": "S", "paragraphs": [{
                "text": "Narrowing estimate paragraph", "atoms": ["Narrowing estimate atom"],
                "generality": [3], "confidence": 0.8
            }]}],
            "relationships": []
        }))
        .expect("extraction");
    epigraph_mcp::tools::ingestion::do_ingest_document(
        &s.server,
        &viewer(pool, agent).await,
        &extraction,
        Some(&token(agent)),
        epigraph_core::VisibilityChoice::Team(Some(group)),
    )
    .await
    .expect("the team ingest");
}

/// Leaving public is counted over the agents every reader can read (migration
/// 474): a team's ingest that adds two group author nodes leaves the number as
/// it was, for a stranger to the team, for a member and for a member through a
/// role. Control: one more registered agent raises each by exactly one.
#[sqlx::test(migrations = "../../migrations")]
async fn a_group_author_node_is_not_a_reader_losing(pool: PgPool) {
    let s = app_role(&pool).await;
    let (writer, _) = fixture::seed_human_operator(&pool, "estimate-writer").await;
    let (stranger, _) = fixture::seed_human_operator(&pool, "estimate-stranger").await;
    let (member, _) = fixture::seed_human_operator(&pool, "estimate-member").await;
    let (by_role, _) = fixture::seed_human_operator(&pool, "estimate-by-role").await;
    let g = fixture::verb_team_group(&pool, "estimate team", writer).await;
    fixture::verb_team_group_add(&pool, g, member, "reader").await;
    let role = format!("role:estimate-{}", Uuid::new_v4().simple());
    fixture::bind_new_role_to_group(&pool, &role, g, "reader", false).await;
    fixture::grant_role_now(&pool, &role, by_role).await;

    // PREMISE: who reads the team is what the three arms are named for.
    let teams = write_as(&pool, &s, writer, submit("the team's own", "team", Some(g))).await;
    assert!(!reads(&pool, &s, stranger, teams).await, "a stranger");
    assert!(reads(&pool, &s, member, teams).await, "a member");
    assert!(reads(&pool, &s, by_role, teams).await, "a member by role");

    let mut arms = Vec::new();
    for (who, agent) in [
        ("stranger", stranger),
        ("member", member),
        ("member by role", by_role),
    ] {
        let c = write_as(&pool, &s, agent, submit(who, "public", None)).await;
        assert_eq!(tenancy(&pool, "claims", c).await.0, "public", "{who}");
        arms.push((who, agent, c, previewed(&pool, &s, agent, c).await));
    }

    let (open, scoped) = agent_counts(&pool).await;
    ingest_into(
        &pool,
        &s,
        writer,
        g,
        &["Ilse Marrowby-Quint", "Teodor Vance-Aldous"],
    )
    .await;
    assert_eq!(
        agent_counts(&pool).await,
        (open, scoped + 2),
        "CALIBRATION: the ingest added its two authors as the team's nodes, and no other agent"
    );
    for (who, agent, c, before) in &arms {
        assert_eq!(
            previewed(&pool, &s, *agent, *c).await,
            *before,
            "{who}: a group author node reads nothing"
        );
    }

    // The control: a registered agent is a reader of what is public.
    seed_agent(&pool).await;
    for (who, agent, c, before) in &arms {
        assert_eq!(
            previewed(&pool, &s, *agent, *c).await,
            *before + 1,
            "{who}: one more registered agent"
        );
        assert_eq!(tenancy(&pool, "claims", *c).await.0, "public", "{who}");
    }
    assert!(narrowed_events(&pool).await.is_empty(), "nothing audited");
}

/// `epigraph_narrowing_readers_losing(true, target, target)`, as maintenance.
async fn estimate_out_of_public(pool: &PgPool, target: Uuid) -> i64 {
    sqlx::query_scalar("SELECT public.epigraph_narrowing_readers_losing(true, $1, $1)")
        .bind(target)
        .fetch_one(pool)
        .await
        .expect("the estimate")
}

/// A group author node of `group`, as an ingest leaves one.
async fn group_author_node(pool: &PgPool, group: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO agents (id, public_key, display_name, key_kind, scope_group_id, \
                             scoped_name_key) \
         VALUES ($1, uuid_send(gen_random_uuid()) || uuid_send(gen_random_uuid()), \
                 'A Group Author', 'seed-derived', $2, \
                 uuid_send(gen_random_uuid()) || uuid_send(gen_random_uuid()))",
    )
    .bind(id)
    .bind(group)
    .execute(pool)
    .await
    .expect("group author node");
    id
}

/// The readers that stay are taken from the same agents as the total, so a
/// group author node given a membership row of the target does not lower the
/// number. Control: a registered agent given one lowers it by exactly one.
#[sqlx::test(migrations = "../../migrations")]
async fn a_group_author_node_holding_a_membership_does_not_lower_the_estimate(pool: PgPool) {
    let t = team(&pool, "estimate target").await;
    let node = group_author_node(&pool, t).await;
    let plain = seed_agent(&pool).await;
    let before = estimate_out_of_public(&pool, t).await;
    add_member(&pool, t, node, "reader").await;
    assert_eq!(estimate_out_of_public(&pool, t).await, before);
    add_member(&pool, t, plain, "reader").await;
    assert_eq!(estimate_out_of_public(&pool, t).await, before - 1);
}

async fn estimate_body_md5(pool: &PgPool) -> String {
    sqlx::query_scalar(
        "SELECT md5(prosrc) FROM pg_proc WHERE oid = \
           'public.epigraph_narrowing_readers_losing(boolean, uuid, uuid)'::regprocedure",
    )
    .fetch_one(pool)
    .await
    .expect("body")
}

/// `docs/runbooks/474-undo.sql` puts 396's body back, twice over, and 474
/// applies on it again; neither file touches a body it does not know. Owner
/// and grants stay as they were throughout.
#[sqlx::test(migrations = "../../migrations")]
async fn the_474_undo_restores_the_396_body_and_neither_file_reverts_another(pool: PgPool) {
    const BODY_396: &str = "053ad8e5706be07d3d0444108a06dd9c";
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let read = |p: &str| std::fs::read_to_string(root.join(p)).expect(p);
    let migration = read("migrations/474_narrowing_estimate_skips_group_author_nodes.sql");
    let undo = read("docs/runbooks/474-undo.sql");
    let authority = || async {
        sqlx::query_as::<_, (String, Option<String>, bool, Option<Vec<String>>)>(
            "SELECT proowner::regrole::text, proacl::text, prosecdef, proconfig FROM pg_proc \
              WHERE oid = \
               'public.epigraph_narrowing_readers_losing(boolean, uuid, uuid)'::regprocedure",
        )
        .fetch_one(&pool)
        .await
        .expect("authority")
    };

    let t = team(&pool, "undo target").await;
    let head = estimate_body_md5(&pool).await;
    let held = authority().await;
    assert_ne!(head, BODY_396, "474's body is live at head");
    let estimate = estimate_out_of_public(&pool, t).await;
    group_author_node(&pool, t).await;
    assert_eq!(estimate_out_of_public(&pool, t).await, estimate);

    for _ in 0..2 {
        sqlx::raw_sql(&undo)
            .execute(&pool)
            .await
            .expect("the undo applies, twice");
        assert_eq!(estimate_body_md5(&pool).await, BODY_396);
        assert_eq!(authority().await, held);
    }
    assert_eq!(
        estimate_out_of_public(&pool, t).await,
        estimate + 1,
        "396's body counts every agent row"
    );

    sqlx::raw_sql(&migration)
        .execute(&pool)
        .await
        .expect("474 applies on 396's body");
    assert_eq!(estimate_body_md5(&pool).await, head);
    assert_eq!(authority().await, held);

    // A later re-statement is reverted by neither.
    sqlx::raw_sql(
        "CREATE OR REPLACE FUNCTION public.epigraph_narrowing_readers_losing( \
             p_from_public boolean, p_from_group uuid, p_to_group uuid) RETURNS bigint \
         LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp \
         AS 'SELECT 7::bigint'",
    )
    .execute(&pool)
    .await
    .expect("a later body");
    let later = estimate_body_md5(&pool).await;
    for (file, sql) in [("474", &migration), ("474-undo", &undo)] {
        let mut conn = pool.acquire().await.expect("acquire");
        let err = sqlx::raw_sql(sql)
            .execute(&mut *conn)
            .await
            .expect_err("a body it does not know");
        assert_eq!(
            err.as_database_error().and_then(|e| e.code()).as_deref(),
            Some("55000"),
            "{file}: {err}"
        );
        // The undo's own BEGIN is left aborted.
        sqlx::raw_sql("ROLLBACK").execute(&mut *conn).await.ok();
        assert_eq!(estimate_body_md5(&pool).await, later, "{file}");
    }
}
