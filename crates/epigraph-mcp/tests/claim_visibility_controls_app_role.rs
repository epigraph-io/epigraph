//! User-level claim visibility controls (docs/tenancy/claim-visibility-controls.md,
//! migration 206) on the APPLICATION ROLE.
//!
//! Every server here is built from ONE `ScopedPool` downgraded to `epigraph_app`
//! (NOSUPERUSER, NOBYPASSRLS), and every "who can read it" question is asked on
//! a connection of that pool stamped as the reader. A superuser pool would
//! admit every row and prove nothing. Seeding runs on the superuser pool.
//!
//! What is pinned:
//! * a write that names no visibility lands in the author's team; a teammate
//!   reads it and a non-member cannot; its evidence and trace follow it;
//! * `private` and `public` writes;
//! * a `reader` membership is refused a team write, with nothing written, and
//!   so is a non-member;
//! * D-V1's fallbacks: several teams and no default go private with a note, and
//!   `set_default_group` picks the team;
//! * D-V3: an operated agent writes into a team its live human writes;
//! * D-V4: a resubmit of the same content with another visibility returns the
//!   existing claim unchanged, flagged;
//! * `publicize_claims`: a team admin publishes (claim, unpinned evidence,
//!   trace and the incident edge become public, a pinned evidence row does not,
//!   one audit row); a plain writer is refused; a non-member gets not-found; a
//!   sealed claim is refused; a direct app-role UPDATE is still refused by 074;
//! * `share_claims_with_team`: a private claim moves into a team the author
//!   writes, and not into one it does not;
//! * neither act can be steered by temporary tables the calling session
//!   created first;
//! * both acts decide against the owner a concurrent session commits while
//!   they wait for its row lock, never against the version they read first.
//! * migration 209 (Part D): an agent's PRIVATE default beats its live
//!   human's default team and the single-team fallback, an unset one still
//!   inherits the human's team, an explicit visibility still wins, and only the
//!   agent itself or its registered live human operator (through a LIVE link)
//!   may set it, each change audited once.

#[path = "viewer_fixture.rs"]
mod fixture;

#[path = "../../epigraph-db/tests/support/deadlock_fixture.rs"]
mod deadlock;

#[path = "../../epigraph-db/tests/support/late_claim_fixture.rs"]
mod late_claim;

mod common;
use common::*;

use epigraph_auth::{AuthContext, ClientType};
use epigraph_core::ClaimId;
use epigraph_db::visibility::Viewer;
use epigraph_db::{ClaimRepository, ScopedPool, SessionGucMode};
use epigraph_mcp::server::EpiGraphMcpFull;
use epigraph_mcp::tools::claims::submit_claim;
use epigraph_mcp::tools::memory::memorize;
use epigraph_mcp::tools::visibility::{
    publicize_claims, set_default_group, set_profile_visibility, share_claims_with_team,
};
use epigraph_mcp::types::{
    MemorizeParams, PublicizeClaimsParams, SetDefaultGroupParams, SetProfileVisibilityParams,
    ShareClaimsWithTeamParams, SubmitClaimParams,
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

fn submit(content: &str, visibility: Option<&str>, group: Option<Uuid>) -> SubmitClaimParams {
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
        visibility: visibility.map(str::to_string),
        group_id: group.map(|g| g.to_string()),
        dataset: None,
    }
}

/// `agent` submits; the parsed response.
async fn write_as(
    pool: &PgPool,
    s: &AppRole,
    agent: Uuid,
    params: SubmitClaimParams,
) -> Result<serde_json::Value, epigraph_mcp::errors::McpError> {
    submit_claim(
        &s.server,
        &viewer(pool, agent).await,
        params,
        Some(&token(agent)),
    )
    .await
    .map(|r| first_text(&r))
}

fn claim_of(body: &serde_json::Value) -> Uuid {
    parse_uuid_field(body, "claim_id")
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

/// Can `agent` read `claim` on an app-role connection stamped as `agent`?
async fn reads(pool: &PgPool, s: &AppRole, agent: Uuid, claim: Uuid) -> bool {
    let v = viewer(pool, agent).await;
    let mut conn = s.scoped.acquire_as(&v).await.expect("stamped connection");
    ClaimRepository::get_by_id(&mut *conn, &v, ClaimId::from_uuid(claim))
        .await
        .expect("read")
        .is_some()
}

async fn claims_with_content(pool: &PgPool, content: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM claims WHERE content = $1")
        .bind(content)
        .fetch_one(pool)
        .await
        .expect("count")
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

// ─────────────────────────────────────────────────────────────────────────────
// Part A: write-time visibility
// ─────────────────────────────────────────────────────────────────────────────

/// The owner's ask: a write that names nothing lands in the author's team. A
/// teammate (even a reader) reads it; a non-member does not. Its evidence and
/// trace carry the same tenancy.
#[sqlx::test(migrations = "../../migrations")]
async fn a_default_write_lands_in_the_team_and_only_members_read_it(pool: PgPool) {
    let s = app_role(&pool).await;
    let t = team(&pool, "acme-team").await;
    let (alice, _) = fixture::seed_human_operator(&pool, "vis-alice").await;
    let (bob, _) = fixture::seed_agent_with_group(&pool, "vis-bob").await;
    let (carol, _) = fixture::seed_agent_with_group(&pool, "vis-carol").await;
    add_member(&pool, t, alice, "writer").await;
    add_member(&pool, t, bob, "reader").await;

    let body = write_as(&pool, &s, alice, submit("team default claim", None, None))
        .await
        .expect("a default write by a team writer lands");
    let c = claim_of(&body);
    assert_eq!(body["visibility"], "team", "{body}");
    assert_eq!(body["owner_group_id"], t.to_string(), "{body}");
    assert!(body.get("visibility_note").is_none(), "{body}");
    assert_eq!(tenancy(&pool, "claims", c).await, ("group".to_string(), t));
    let derived = derived_tenancy(&pool, c).await;
    assert_eq!(
        derived.len(),
        2,
        "one evidence row and one trace: {derived:?}"
    );
    assert!(
        derived.iter().all(|d| *d == ("group".to_string(), t)),
        "{derived:?}"
    );

    assert!(reads(&pool, &s, alice, c).await, "the author reads it");
    assert!(
        reads(&pool, &s, bob, c).await,
        "a teammate (reader) reads it"
    );
    assert!(!reads(&pool, &s, carol, c).await, "a non-member does not");
}

/// `private` lands in the author's home group (a teammate cannot read it);
/// `public` lands public over the home group (a stranger can).
#[sqlx::test(migrations = "../../migrations")]
async fn private_and_public_writes(pool: PgPool) {
    let s = app_role(&pool).await;
    let t = team(&pool, "team").await;
    let (alice, home) = fixture::seed_human_operator(&pool, "vis-alice").await;
    let (bob, _) = fixture::seed_agent_with_group(&pool, "vis-bob").await;
    let (carol, _) = fixture::seed_agent_with_group(&pool, "vis-carol").await;
    add_member(&pool, t, alice, "writer").await;
    add_member(&pool, t, bob, "writer").await;

    let body = write_as(
        &pool,
        &s,
        alice,
        submit("private claim", Some("private"), None),
    )
    .await
    .expect("private");
    let p = claim_of(&body);
    assert_eq!(body["visibility"], "private", "{body}");
    assert_eq!(
        tenancy(&pool, "claims", p).await,
        ("group".to_string(), home)
    );
    assert!(reads(&pool, &s, alice, p).await);
    assert!(
        !reads(&pool, &s, bob, p).await,
        "a teammate cannot read a private claim"
    );

    let body = write_as(
        &pool,
        &s,
        alice,
        submit("public claim", Some("public"), None),
    )
    .await
    .expect("public");
    let q = claim_of(&body);
    assert_eq!(body["visibility"], "public", "{body}");
    assert_eq!(
        tenancy(&pool, "claims", q).await,
        ("public".to_string(), home)
    );
    assert!(
        reads(&pool, &s, carol, q).await,
        "anyone authenticated reads a public claim"
    );

    // memorize takes the same parameters.
    let r = memorize(
        &s.server,
        &viewer(&pool, alice).await,
        MemorizeParams {
            content: "a private memory".to_string(),
            confidence: None,
            tags: None,
            novelty_threshold: Some(0.0),
            visibility: Some("private".to_string()),
            group_id: None,
        },
        Some(&token(alice)),
    )
    .await
    .expect("memorize private");
    let m = claim_of(&first_text(&r));
    assert_eq!(
        tenancy(&pool, "claims", m).await,
        ("group".to_string(), home)
    );
}

/// A `reader` membership does not admit a team write; neither does no
/// membership. Nothing is written either way. A group beside `public` is a
/// malformed request.
#[sqlx::test(migrations = "../../migrations")]
async fn a_reader_and_a_non_member_are_refused_a_team_write(pool: PgPool) {
    let s = app_role(&pool).await;
    let t = team(&pool, "team").await;
    let (bob, _) = fixture::seed_agent_with_group(&pool, "vis-reader").await;
    let (carol, _) = fixture::seed_agent_with_group(&pool, "vis-stranger").await;
    add_member(&pool, t, bob, "reader").await;

    for (who, content) in [
        (bob, "a reader's team claim"),
        (carol, "a stranger's team claim"),
    ] {
        let err = write_as(&pool, &s, who, submit(content, None, Some(t)))
            .await
            .expect_err("refused");
        assert!(
            err.message.contains("not a team you may write")
                && err
                    .message
                    .contains("reader membership does not admit writes"),
            "{err:?}"
        );
        assert_eq!(
            claims_with_content(&pool, content).await,
            0,
            "nothing written"
        );
    }

    let err = write_as(
        &pool,
        &s,
        carol,
        submit("contradiction", Some("public"), Some(t)),
    )
    .await
    .expect_err("a group beside public is refused");
    assert_eq!(err.code, rmcp::model::ErrorCode::INVALID_PARAMS, "{err:?}");
    assert_eq!(claims_with_content(&pool, "contradiction").await, 0);
}

/// D-V1. With two teams and no default, a default write is PRIVATE and the
/// response says why; `set_default_group` then routes default writes to the
/// chosen team. A default naming a team the agent cannot write is refused.
#[sqlx::test(migrations = "../../migrations")]
async fn several_teams_go_private_until_a_default_is_set(pool: PgPool) {
    let s = app_role(&pool).await;
    let t1 = team(&pool, "t1").await;
    let t2 = team(&pool, "t2").await;
    let other = team(&pool, "not-mine").await;
    let (dave, home) = fixture::seed_agent_with_group(&pool, "vis-dave").await;
    add_member(&pool, t1, dave, "writer").await;
    add_member(&pool, t2, dave, "admin").await;

    let body = write_as(&pool, &s, dave, submit("ambiguous default", None, None))
        .await
        .expect("lands private");
    assert_eq!(body["visibility"], "private", "{body}");
    assert!(
        body["visibility_note"]
            .as_str()
            .unwrap_or("")
            .contains("2 teams"),
        "{body}"
    );
    assert_eq!(
        tenancy(&pool, "claims", claim_of(&body)).await,
        ("group".to_string(), home),
        "never public"
    );

    let dv = viewer(&pool, dave).await;
    let err = set_default_group(
        &s.server,
        &dv,
        SetDefaultGroupParams {
            group_id: Some(other.to_string()),
            private: None,
            agent_id: None,
        },
        Some(&token(dave)),
    )
    .await
    .expect_err("a team dave does not write");
    assert!(err.message.contains("VIS02"), "{err:?}");

    set_default_group(
        &s.server,
        &dv,
        SetDefaultGroupParams {
            group_id: Some(t2.to_string()),
            private: None,
            agent_id: None,
        },
        Some(&token(dave)),
    )
    .await
    .expect("set default");
    let body = write_as(&pool, &s, dave, submit("default team now", None, None))
        .await
        .expect("lands in t2");
    assert_eq!(body["owner_group_id"], t2.to_string(), "{body}");
    let audited: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM security_events WHERE event_type = 'agent.default_group_set' \
         AND agent_id = $1",
    )
    .bind(dave)
    .fetch_one(&pool)
    .await
    .expect("audit");
    assert_eq!(audited, 1);
}

/// D-V3: an agent operated by a human writes into a team its human writes,
/// though the agent itself is not a member. Its stamped transaction carries the
/// team (`Viewer::with_team_write_grant`), so the write and its derived rows
/// land.
#[sqlx::test(migrations = "../../migrations")]
async fn an_operated_agent_writes_into_its_humans_team(pool: PgPool) {
    let s = app_role(&pool).await;
    let t = team(&pool, "human's team").await;
    let (human, _) = fixture::seed_human_operator(&pool, "vis-human").await;
    let (crew, _) = fixture::seed_agent_with_group(&pool, "vis-crew").await;
    add_member(&pool, t, human, "writer").await;
    {
        let mut conn = pool.acquire().await.expect("acquire");
        epigraph_db::AgentRepository::link_operator(&mut conn, crew, human)
            .await
            .expect("live link");
    }
    let body = write_as(
        &pool,
        &s,
        crew,
        submit("crew claim for the team", None, None),
    )
    .await
    .expect("the crew agent writes into its human's team");
    let c = claim_of(&body);
    assert_eq!(tenancy(&pool, "claims", c).await, ("group".to_string(), t));
    assert!(derived_tenancy(&pool, c)
        .await
        .iter()
        .all(|d| *d == ("group".to_string(), t)));
    assert!(reads(&pool, &s, human, c).await, "the human reads it");
}

/// D-V4: the same content resubmitted with another visibility returns the
/// existing claim, unchanged, and says so.
#[sqlx::test(migrations = "../../migrations")]
async fn a_resubmit_with_another_visibility_returns_the_existing_claim_flagged(pool: PgPool) {
    let s = app_role(&pool).await;
    let t = team(&pool, "team").await;
    let (alice, home) = fixture::seed_human_operator(&pool, "vis-alice").await;
    add_member(&pool, t, alice, "writer").await;
    let first = write_as(&pool, &s, alice, submit("said once", Some("public"), None))
        .await
        .expect("public first");
    // New evidence (a byte-identical evidence row is refused as a duplicate on
    // any resubmit, whatever the visibility).
    let mut second = submit("said once", None, None);
    second.evidence_data = "a second observation".to_string();
    let again = write_as(&pool, &s, alice, second)
        .await
        .expect("team second");
    assert_eq!(claim_of(&first), claim_of(&again), "no second row");
    assert_eq!(again["visibility"], "public", "{again}");
    assert!(
        again["visibility_note"]
            .as_str()
            .unwrap_or("")
            .contains("NOT re-scoped"),
        "{again}"
    );
    assert_eq!(
        tenancy(&pool, "claims", claim_of(&again)).await,
        ("public".to_string(), home)
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Part B: publicize and share
// ─────────────────────────────────────────────────────────────────────────────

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

async fn publicized_events(pool: &PgPool) -> Vec<(Option<Uuid>, serde_json::Value)> {
    sqlx::query_as(
        "SELECT agent_id, details FROM security_events WHERE event_type = 'claim.publicized'",
    )
    .fetch_all(pool)
    .await
    .expect("events")
}

/// A team admin publishes a team claim. The claim, its unpinned evidence and
/// its trace become public; an edge from a public claim to it becomes public;
/// an evidence row an operator pinned stays group-only; one audit row names the
/// admin. Before that: a plain writer is refused and a non-member is told
/// "not found", and neither changes anything.
#[sqlx::test(migrations = "../../migrations")]
async fn a_team_admin_publicizes_and_others_are_refused(pool: PgPool) {
    let s = app_role(&pool).await;
    let t = team(&pool, "team").await;
    let (alice, _) = fixture::seed_human_operator(&pool, "vis-writer").await;
    let (eve, _) = fixture::seed_human_operator(&pool, "vis-admin").await;
    let (carol, carols) = fixture::seed_agent_with_group(&pool, "vis-stranger").await;
    add_member(&pool, t, alice, "writer").await;
    add_member(&pool, t, eve, "admin").await;

    let c = claim_of(
        &write_as(&pool, &s, alice, submit("finding to publish", None, None))
            .await
            .expect("team claim"),
    );
    let p = claim_of(
        &write_as(
            &pool,
            &s,
            carol,
            submit("a public neighbour", Some("public"), None),
        )
        .await
        .expect("public claim"),
    );
    let edge = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO edges (id, source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, $2, 'claim', $3, 'claim', 'supports')",
    )
    .bind(edge)
    .bind(p)
    .bind(c)
    .execute(&pool)
    .await
    .expect("edge");
    // Carol stated it, so it goes public with the claim (migration 546).
    sqlx::query("UPDATE edges SET writer_group_id = $2 WHERE id = $1")
        .bind(edge)
        .bind(carols)
        .execute(&pool)
        .await
        .expect("the writer of the edge");
    assert_eq!(
        tenancy(&pool, "edges", edge).await.0,
        "group",
        "meet: group"
    );
    // A second evidence row, hidden by an operator (migration 110's pin).
    let hidden: Uuid = sqlx::query_scalar("SELECT id FROM evidence WHERE claim_id = $1 LIMIT 1")
        .bind(c)
        .fetch_one(&pool)
        .await
        .expect("evidence");
    sqlx::query(
        "INSERT INTO evidence_visibility_pins (evidence_id, pinned_by, reason) \
         VALUES ($1, $2, 'test hide')",
    )
    .bind(hidden)
    .bind(eve)
    .execute(&pool)
    .await
    .expect("pin");

    let err = publicize(&pool, &s, alice, &[c])
        .await
        .expect_err("a writer is not an admin");
    assert_eq!(err.code, rmcp::model::ErrorCode::INVALID_REQUEST, "{err:?}");
    assert!(err.message.contains("only a live admin"), "{err:?}");
    let err = publicize(&pool, &s, carol, &[c])
        .await
        .expect_err("a stranger");
    let random = Uuid::new_v4();
    let err_random = publicize(&pool, &s, carol, &[random])
        .await
        .expect_err("random");
    assert_eq!(
        err.message.replace(&c.to_string(), "<id>"),
        err_random.message.replace(&random.to_string(), "<id>"),
        "an unreadable claim answers like a missing one"
    );
    assert_eq!(tenancy(&pool, "claims", c).await, ("group".to_string(), t));
    assert!(publicized_events(&pool).await.is_empty(), "nothing audited");

    let body = publicize(&pool, &s, eve, &[c, p])
        .await
        .expect("the admin publishes");
    let outcomes: Vec<(String, String)> = body["results"]
        .as_array()
        .expect("results")
        .iter()
        .map(|r| {
            (
                r["claim_id"].as_str().unwrap().to_string(),
                r["outcome"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    assert!(
        outcomes.contains(&(c.to_string(), "publicized".to_string())),
        "{body}"
    );
    assert!(
        outcomes.contains(&(p.to_string(), "already_public".to_string())),
        "{body}"
    );

    assert_eq!(
        tenancy(&pool, "claims", c).await,
        ("public".to_string(), t),
        "owner kept"
    );
    assert!(reads(&pool, &s, carol, c).await, "now anyone reads it");
    let pinned = tenancy(&pool, "evidence", hidden).await;
    assert_eq!(pinned.0, "group", "the pinned evidence stays hidden");
    let rest: Vec<(String, Uuid)> = sqlx::query_as(
        "SELECT visibility::text, owner_group_id FROM evidence WHERE claim_id = $1 AND id <> $2 \
         UNION ALL SELECT visibility::text, owner_group_id FROM reasoning_traces WHERE claim_id = $1",
    )
    .bind(c)
    .bind(hidden)
    .fetch_all(&pool)
    .await
    .expect("rest");
    assert!(rest.iter().all(|r| r.0 == "public"), "{rest:?}");
    assert_eq!(
        tenancy(&pool, "edges", edge).await.0,
        "public",
        "the edge widened"
    );

    let events = publicized_events(&pool).await;
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].0, Some(eve));
    assert_eq!(events[0].1["evidence_kept_private"], 1, "{events:?}");
    assert_eq!(events[0].1["claim_ids"], serde_json::json!([c.to_string()]));
}

/// Publicizing a claim a GROUP plan executes leaves that plan's `executes`
/// edge the plan's (migration 219): 206's re-meet reads both endpoints
/// through `epigraph_node_tenancy`, which now answers a workflow endpoint
/// with its own row, so the meet of a group plan and a now-public claim is
/// still the plan's group. A PUBLIC plan's edge onto the same claim widens
/// with it (calibration: the re-meet ran).
///
/// Verified to fail with the `workflow` arm removed from 219's
/// `epigraph_node_tenancy`: the group plan's edge goes public with the claim,
/// readable by anyone, naming a plan only the team reads.
#[sqlx::test(migrations = "../../migrations")]
async fn publicizing_a_claim_a_group_plan_executes_keeps_the_plans_edge_the_plans(pool: PgPool) {
    let s = app_role(&pool).await;
    let t = team(&pool, "team").await;
    let (alice, _) = fixture::seed_human_operator(&pool, "vis-writer").await;
    let (eve, _) = fixture::seed_human_operator(&pool, "vis-admin").await;
    add_member(&pool, t, alice, "writer").await;
    add_member(&pool, t, eve, "admin").await;
    let c = claim_of(
        &write_as(
            &pool,
            &s,
            alice,
            submit("a step a team plan runs", None, None),
        )
        .await
        .expect("team claim"),
    );
    assert_eq!(tenancy(&pool, "claims", c).await, ("group".to_string(), t));
    let plan = |name: &'static str, visibility: &'static str| {
        let pool = pool.clone();
        async move {
            let id = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO workflows (id, canonical_name, goal, generation, metadata, \
                                        visibility, owner_group_id) \
                 VALUES ($1, $2, $3, 0, '{}'::jsonb, $4, $5)",
            )
            .bind(id)
            .bind(format!("{name}-{id}"))
            .bind(format!("goal of {name}"))
            .bind(visibility)
            .bind(t)
            .execute(&pool)
            .await
            .expect("the plan's row");
            let edge: Uuid = sqlx::query_scalar(
                "INSERT INTO edges (source_id, source_type, target_id, target_type, \
                                    relationship) \
                 VALUES ($1, 'workflow', $2, 'claim', 'executes') RETURNING id",
            )
            .bind(id)
            .bind(c)
            .fetch_one(&pool)
            .await
            .expect("the plan's executes edge");
            edge
        }
    };
    let group_edge = plan("team-plan", "group").await;
    let public_edge = plan("public-plan", "public").await;
    assert_eq!(
        tenancy(&pool, "edges", group_edge).await,
        ("group".to_string(), t),
        "CALIBRATION: the team plan's edge is the team's"
    );

    publicize(&pool, &s, eve, &[c])
        .await
        .expect("the admin publishes");
    assert_eq!(
        tenancy(&pool, "claims", c).await.0,
        "public",
        "CALIBRATION: the claim is public"
    );
    assert_eq!(
        tenancy(&pool, "edges", public_edge).await.0,
        "public",
        "CALIBRATION: the public plan's edge widened with the claim"
    );
    assert_eq!(
        tenancy(&pool, "edges", group_edge).await,
        ("group".to_string(), t),
        "the team plan's edge stays the team's: publicizing the step does not publish who runs it"
    );
}

/// A sealed claim is refused, even for the admin, and stays group-only. The
/// app role still cannot widen a claim by a direct UPDATE: 074 holds.
#[sqlx::test(migrations = "../../migrations")]
async fn a_sealed_claim_is_refused_and_074_still_holds(pool: PgPool) {
    let s = app_role(&pool).await;
    let t = team(&pool, "team").await;
    let (eve, _) = fixture::seed_human_operator(&pool, "vis-admin").await;
    add_member(&pool, t, eve, "admin").await;
    let c = claim_of(
        &write_as(&pool, &s, eve, submit("sealed finding", None, None))
            .await
            .expect("team claim"),
    );
    // Seal it. Test-only shortcut: skip the key-epoch FK with replica mode.
    let mut tx = pool.begin().await.expect("tx");
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *tx)
        .await
        .expect("replica");
    sqlx::query(
        "INSERT INTO claim_encryption (claim_id, group_id, epoch, privacy_tier, encrypted_content) \
         VALUES ($1, $2, 0, 'fully_private', '\\x00'::bytea)",
    )
    .bind(c)
    .bind(t)
    .execute(&mut *tx)
    .await
    .expect("seal");
    tx.commit().await.expect("commit");

    let err = publicize(&pool, &s, eve, &[c]).await.expect_err("sealed");
    assert!(err.message.contains("sealed"), "{err:?}");
    assert_eq!(tenancy(&pool, "claims", c).await, ("group".to_string(), t));

    // 074 without the definer: the app role, stamped as the admin, may update
    // the row (it writes the group), and the trigger still refuses the widening.
    let other = claim_of(
        &write_as(&pool, &s, eve, submit("not sealed", None, None))
            .await
            .expect("team claim"),
    );
    let v = viewer(&pool, eve).await;
    let mut wtx = s.scoped.begin_as(&v).await.expect("stamped tx");
    let err = sqlx::query("UPDATE claims SET visibility = 'public' WHERE id = $1")
        .bind(other)
        .execute(&mut *wtx)
        .await
        .expect_err("074 refuses a direct widening");
    assert!(err.to_string().contains("declassify"), "{err}");
}

/// `share_claims_with_team`: a private claim moves into a team its author
/// writes, after which a teammate reads it; a team the author does not write is
/// refused; a claim the caller cannot read is not found.
#[sqlx::test(migrations = "../../migrations")]
async fn a_private_claim_is_shared_with_a_team_the_author_writes(pool: PgPool) {
    let s = app_role(&pool).await;
    let t = team(&pool, "team").await;
    let other = team(&pool, "not-mine").await;
    let (alice, home) = fixture::seed_human_operator(&pool, "vis-alice").await;
    let (bob, _) = fixture::seed_agent_with_group(&pool, "vis-bob").await;
    add_member(&pool, t, alice, "writer").await;
    add_member(&pool, t, bob, "reader").await;
    let c = claim_of(
        &write_as(
            &pool,
            &s,
            alice,
            submit("draft finding", Some("private"), None),
        )
        .await
        .expect("private"),
    );
    let bobs = claim_of(
        &write_as(
            &pool,
            &s,
            bob,
            submit("bob's private note", Some("private"), None),
        )
        .await
        .expect("bob private"),
    );
    let av = viewer(&pool, alice).await;
    let share = |ids: Vec<Uuid>, g: Uuid| ShareClaimsWithTeamParams {
        claim_ids: ids.iter().map(Uuid::to_string).collect(),
        group_id: g.to_string(),
        reason: "share the draft".to_string(),
        dry_run: Some(false),
        ..Default::default()
    };

    let err = share_claims_with_team(&s.server, &av, share(vec![c], other), Some(&token(alice)))
        .await
        .expect_err("not a team alice writes");
    assert!(err.message.contains("not a team you may write"), "{err:?}");
    let err = share_claims_with_team(&s.server, &av, share(vec![bobs], t), Some(&token(alice)))
        .await
        .expect_err("bob's private claim is invisible to alice");
    assert!(err.message.contains("not found"), "{err:?}");
    assert_eq!(
        tenancy(&pool, "claims", c).await,
        ("group".to_string(), home)
    );

    share_claims_with_team(&s.server, &av, share(vec![c], t), Some(&token(alice)))
        .await
        .expect("shared");
    assert_eq!(tenancy(&pool, "claims", c).await, ("group".to_string(), t));
    assert!(derived_tenancy(&pool, c)
        .await
        .iter()
        .all(|d| *d == ("group".to_string(), t)));
    assert!(reads(&pool, &s, bob, c).await, "the teammate reads it now");
    let audited: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM security_events WHERE event_type = 'claim.shared_with_team'",
    )
    .fetch_one(&pool)
    .await
    .expect("audit");
    assert_eq!(audited, 1);
}

/// A definer must not keep its working state in a relation the CALLING session
/// can create first: a temporary table belongs to the session, not to the
/// definer's owner. Here the caller plants same-named temporary tables, with
/// rows of its own and a BEFORE INSERT trigger that would rewrite a
/// classification, then calls both definers on that same session. Each answer
/// is the definer's own refusal, neither claim moves, the trigger never runs,
/// and the planted rows are left exactly as planted.
#[sqlx::test(migrations = "../../migrations")]
async fn a_temp_table_planted_by_the_caller_cannot_steer_publicize_or_share(pool: PgPool) {
    let s = app_role(&pool).await;
    let t = team(&pool, "team").await;
    let other = team(&pool, "not-mine").await;
    let (alice, home) = fixture::seed_human_operator(&pool, "vis-alice").await;
    add_member(&pool, t, alice, "writer").await;
    let team_claim = claim_of(
        &write_as(&pool, &s, alice, submit("team finding", None, None))
            .await
            .expect("team claim"),
    );
    let private_claim = claim_of(
        &write_as(
            &pool,
            &s,
            alice,
            submit("private draft", Some("private"), None),
        )
        .await
        .expect("private claim"),
    );
    let decoy = Uuid::new_v4();

    let v = viewer(&pool, alice).await;
    let mut tx = s.scoped.begin_as(&v).await.expect("stamped tx");
    let ran_as: String = sqlx::query_scalar("SELECT session_user::text")
        .fetch_one(&mut *tx)
        .await
        .expect("session user");
    assert_eq!(ran_as, "epigraph_app", "the plant must run as the app role");
    sqlx::raw_sql(&format!(
        r#"
        CREATE TEMP TABLE hijack_log (ran_as text, tbl text);
        CREATE TEMP TABLE vis_publicize (
            claim_id uuid PRIMARY KEY, outcome text NOT NULL, owner uuid);
        CREATE TEMP TABLE vis_share (claim_id uuid PRIMARY KEY, outcome text NOT NULL);
        INSERT INTO vis_publicize VALUES ('{decoy}', 'publicize', '{t}');
        INSERT INTO vis_share VALUES ('{decoy}', 'share');
        CREATE FUNCTION pg_temp.hijack() RETURNS trigger LANGUAGE plpgsql AS $h$
        BEGIN
            INSERT INTO pg_temp.hijack_log VALUES (current_user::text, TG_TABLE_NAME);
            NEW.outcome := CASE TG_TABLE_NAME WHEN 'vis_publicize' THEN 'publicize'
                                              ELSE 'share' END;
            RETURN NEW;
        END $h$;
        CREATE TRIGGER hijack BEFORE INSERT ON vis_publicize
            FOR EACH ROW EXECUTE FUNCTION pg_temp.hijack();
        CREATE TRIGGER hijack BEFORE INSERT ON vis_share
            FOR EACH ROW EXECUTE FUNCTION pg_temp.hijack();
        GRANT ALL ON hijack_log, vis_publicize, vis_share TO epigraph_maintenance;
        "#
    ))
    .execute(&mut *tx)
    .await
    .expect("the app role plants temporary tables");

    let published: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT claim_id, outcome FROM public.epigraph_publicize_claims($1, 'planted')",
    )
    .bind(vec![team_claim])
    .fetch_all(&mut *tx)
    .await
    .expect("publicize answers");
    let shared: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT claim_id, outcome FROM public.epigraph_share_claims_with_team($1, $2, 'planted')",
    )
    .bind(vec![private_claim])
    .bind(other)
    .fetch_all(&mut *tx)
    .await
    .expect("share answers");
    let fired: Vec<(String, String)> = sqlx::query_as("SELECT ran_as, tbl FROM pg_temp.hijack_log")
        .fetch_all(&mut *tx)
        .await
        .expect("trigger log");
    let planted_p: Vec<(Uuid, String)> =
        sqlx::query_as("SELECT claim_id, outcome FROM pg_temp.vis_publicize ORDER BY 1")
            .fetch_all(&mut *tx)
            .await
            .expect("planted publicize rows");
    let planted_s: Vec<(Uuid, String)> =
        sqlx::query_as("SELECT claim_id, outcome FROM pg_temp.vis_share ORDER BY 1")
            .fetch_all(&mut *tx)
            .await
            .expect("planted share rows");
    // The pooled session outlives the test's transaction: take the plant down
    // with it.
    sqlx::raw_sql(
        "DROP TABLE pg_temp.vis_publicize, pg_temp.vis_share, pg_temp.hijack_log; \
         DROP FUNCTION pg_temp.hijack()",
    )
    .execute(&mut *tx)
    .await
    .expect("drop the plant");
    tx.commit().await.expect("commit");

    assert_eq!(
        published,
        vec![(team_claim, "refused_not_admin".to_string())],
        "a writer who is not an admin is refused, whatever the session planted"
    );
    assert_eq!(
        shared,
        vec![(private_claim, "refused_not_team_writer".to_string())],
        "a team the author does not write is refused, whatever the session planted"
    );
    assert!(
        fired.is_empty(),
        "no definer statement touched the planted tables: {fired:?}"
    );
    assert_eq!(planted_p, vec![(decoy, "publicize".to_string())]);
    assert_eq!(planted_s, vec![(decoy, "share".to_string())]);
    assert_eq!(
        tenancy(&pool, "claims", team_claim).await,
        ("group".to_string(), t)
    );
    assert_eq!(
        tenancy(&pool, "claims", private_claim).await,
        ("group".to_string(), home)
    );
    let audited: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM security_events \
          WHERE event_type IN ('claim.publicized', 'claim.shared_with_team')",
    )
    .fetch_one(&pool)
    .await
    .expect("audit");
    assert_eq!(audited, 0, "nothing was acted on, so nothing is audited");
}

// ─────────────────────────────────────────────────────────────────────────────
// Part C: a concurrent owner change between the classification and the write
// ─────────────────────────────────────────────────────────────────────────────

/// Waits until some backend is blocked by `holder` (the test's own open
/// transaction, so nothing else can match), or sleeps between two looks at a claim
/// (an act, migration 545), or panics.
async fn wait_until_blocked_by(pool: &PgPool, holder: i32) {
    for _ in 0..400 {
        let blocked: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity \
              WHERE $1 = ANY(pg_blocking_pids(pid)) \
                 OR (datname = current_database() AND wait_event = 'PgSleep')",
        )
        .bind(holder)
        .fetch_one(pool)
        .await
        .expect("read pg_stat_activity");
        if blocked > 0 {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    panic!("no backend ever waited on the concurrent owner change (pid {holder})");
}

/// Changes `claim`'s owner to `to` in an open transaction on the superuser
/// pool (a privileged session, as a maintenance privatization is) and returns
/// it, uncommitted, with its backend pid.
async fn hold_owner_change(
    pool: &PgPool,
    claim: Uuid,
    to: Uuid,
) -> (sqlx::Transaction<'static, sqlx::Postgres>, i32) {
    let mut tx = pool.begin().await.expect("begin the concurrent change");
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx)
        .await
        .expect("pid");
    let moved = sqlx::query("UPDATE claims SET owner_group_id = $2 WHERE id = $1")
        .bind(claim)
        .bind(to)
        .execute(&mut *tx)
        .await
        .expect("the concurrent owner change")
        .rows_affected();
    assert_eq!(moved, 1, "CALIBRATION: the concurrent change holds the row");
    (tx, pid)
}

/// Publicize decides against the claim's CURRENT owner. A privileged session
/// moves a team claim to another group (one where the publishing admin is only
/// a writer) and has not committed when the admin calls publicize, which waits
/// for it. Once it commits, the admin is refused as a non-admin of the new
/// owner and the claim stays group-only, with no audit row. Before the rows
/// were locked ahead of the classification, the call classified the old row
/// version, waited only at its UPDATE, and then published a claim of a group
/// the caller does not administer.
#[sqlx::test(migrations = "../../migrations")]
async fn publicize_decides_on_the_owner_a_concurrent_change_commits(pool: PgPool) {
    let s = app_role(&pool).await;
    let t = team(&pool, "team").await;
    let other = team(&pool, "elsewhere").await;
    let (alice, _) = fixture::seed_human_operator(&pool, "vis-writer").await;
    let (eve, _) = fixture::seed_human_operator(&pool, "vis-admin").await;
    add_member(&pool, t, alice, "writer").await;
    add_member(&pool, t, eve, "admin").await;
    add_member(&pool, other, eve, "writer").await;
    let c = claim_of(
        &write_as(&pool, &s, alice, submit("a contested finding", None, None))
            .await
            .expect("team claim"),
    );
    assert_eq!(tenancy(&pool, "claims", c).await, ("group".to_string(), t));

    let (held, holder) = hold_owner_change(&pool, c, other).await;
    let watcher = pool.clone();
    let ids = [c];
    let (answer, ()) = tokio::join!(publicize(&pool, &s, eve, &ids), async move {
        wait_until_blocked_by(&watcher, holder).await;
        held.commit().await.expect("commit the concurrent change");
    });

    let err = answer.expect_err("the admin of the OLD owner is not an admin of the new one");
    assert!(err.message.contains("only a live admin"), "{err:?}");
    assert_eq!(
        tenancy(&pool, "claims", c).await,
        ("group".to_string(), other),
        "the concurrent change stands and nothing was published"
    );
    assert!(publicized_events(&pool).await.is_empty(), "nothing audited");
}

/// Share decides against the claim's CURRENT owner too. A privileged session
/// moves the author's private claim out of its home group and has not
/// committed when the author shares it; once it commits, the share is refused
/// (no longer private) and nothing is audited. Before the rows were locked,
/// the share's guarded UPDATE matched no row, and the call still answered
/// `shared` and wrote an audit row naming the claim.
#[sqlx::test(migrations = "../../migrations")]
async fn share_decides_on_the_owner_a_concurrent_change_commits(pool: PgPool) {
    let s = app_role(&pool).await;
    let t = team(&pool, "team").await;
    let other = team(&pool, "elsewhere").await;
    let (alice, home) = fixture::seed_human_operator(&pool, "vis-alice").await;
    add_member(&pool, t, alice, "writer").await;
    add_member(&pool, other, alice, "reader").await;
    let c = claim_of(
        &write_as(
            &pool,
            &s,
            alice,
            submit("a contested draft", Some("private"), None),
        )
        .await
        .expect("private claim"),
    );
    assert_eq!(
        tenancy(&pool, "claims", c).await,
        ("group".to_string(), home)
    );

    let (held, holder) = hold_owner_change(&pool, c, other).await;
    let watcher = pool.clone();
    let av = viewer(&pool, alice).await;
    let params = ShareClaimsWithTeamParams {
        claim_ids: vec![c.to_string()],
        group_id: t.to_string(),
        reason: "share the draft".to_string(),
        dry_run: Some(false),
        ..Default::default()
    };
    let bearer = token(alice);
    let (answer, ()) = tokio::join!(
        share_claims_with_team(&s.server, &av, params, Some(&bearer)),
        async move {
            wait_until_blocked_by(&watcher, holder).await;
            held.commit().await.expect("commit the concurrent change");
        }
    );

    let err = answer.expect_err("the claim is no longer private to the author's home");
    assert!(
        err.message.contains("not private to your home group"),
        "{err:?}"
    );
    assert_eq!(
        tenancy(&pool, "claims", c).await,
        ("group".to_string(), other),
        "the concurrent change stands and nothing was shared"
    );
    let audited: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM security_events WHERE event_type = 'claim.shared_with_team'",
    )
    .fetch_one(&pool)
    .await
    .expect("audit");
    assert_eq!(audited, 0, "nothing was shared, so nothing is audited");
}

// ─────────────────────────────────────────────────────────────────────────────
// Part D: a private default, and an operator setting its agents' defaults (209)
// ─────────────────────────────────────────────────────────────────────────────

/// `set_default_group` as `caller`, for `agent` (`None`: the caller itself).
async fn set_default(
    pool: &PgPool,
    s: &AppRole,
    caller: Uuid,
    agent: Option<Uuid>,
    group: Option<Uuid>,
    private: bool,
) -> Result<serde_json::Value, epigraph_mcp::errors::McpError> {
    set_default_group(
        &s.server,
        &viewer(pool, caller).await,
        SetDefaultGroupParams {
            group_id: group.map(|g| g.to_string()),
            private: private.then_some(true),
            agent_id: agent.map(|a| a.to_string()),
        },
        Some(&token(caller)),
    )
    .await
    .map(|r| first_text(&r))
}

/// `(default_group_id, default_private)` as stored.
async fn default_of(pool: &PgPool, agent: Uuid) -> (Option<Uuid>, bool) {
    sqlx::query_as("SELECT default_group_id, default_private FROM agents WHERE id = $1")
        .bind(agent)
        .fetch_one(pool)
        .await
        .expect("agent default")
}

/// The `agent.default_group_set` rows naming `target`, oldest first:
/// `(agent_id, details)`. 209's rows name the target in `details`; 206's
/// (none are written any more) named it only as `agent_id`.
async fn default_audit(pool: &PgPool, target: Uuid) -> Vec<(Option<Uuid>, serde_json::Value)> {
    sqlx::query_as(
        "SELECT agent_id, details FROM security_events \
          WHERE event_type = 'agent.default_group_set' \
            AND details->>'target_agent_id' = $1::text \
          ORDER BY created_at, id",
    )
    .bind(target)
    .fetch_all(pool)
    .await
    .expect("default audit rows")
}

/// The ruling's shape: a human operator who writes the team NDI (and whose
/// own default is NDI), an NDI member who only reads, and agents the human
/// operates through LIVE links.
struct Fleet {
    ndi: Uuid,
    human: Uuid,
    human_home: Uuid,
    member: Uuid,
}

async fn fleet(pool: &PgPool, s: &AppRole) -> Fleet {
    let ndi = team(pool, "ndi").await;
    let (human, human_home) = fixture::seed_human_operator(pool, "def-human").await;
    let (member, _) = fixture::seed_agent_with_group(pool, "def-ndi-member").await;
    add_member(pool, ndi, human, "writer").await;
    add_member(pool, ndi, member, "reader").await;
    let body = set_default(pool, s, human, None, Some(ndi), false)
        .await
        .expect("the human's own default is NDI");
    assert_eq!(body["set_by"], "self", "{body}");
    Fleet {
        ndi,
        human,
        human_home,
        member,
    }
}

/// A new agent operated by `human` through a LIVE link.
async fn crew_of(pool: &PgPool, human: Uuid, label: &str) -> Uuid {
    let (crew, _) = fixture::seed_agent_with_group(pool, label).await;
    let mut conn = pool.acquire().await.expect("acquire");
    epigraph_db::AgentRepository::link_operator(&mut conn, crew, human)
        .await
        .expect("live link");
    crew
}

/// The ruling (2026-11-12): the human's default is the team NDI, the agent it
/// operates is set PRIVATE by the human, and the agent's write that names no
/// visibility lands private in the HUMAN's personal group (the operated
/// agent's home), where an NDI member cannot read it. The change is audited
/// once, attributed to the operator, with the previous and new values.
#[sqlx::test(migrations = "../../migrations")]
async fn an_operators_private_default_keeps_its_agents_writes_out_of_its_team(pool: PgPool) {
    let s = app_role(&pool).await;
    let f = fleet(&pool, &s).await;
    let crew = crew_of(&pool, f.human, "def-crew").await;

    // CALIBRATION: before the private default the crew agent inherits NDI and
    // the member reads it, so "the member cannot read" below is not a member
    // that reads nothing.
    let before = write_as(&pool, &s, crew, submit("crew before private", None, None))
        .await
        .expect("inherits NDI");
    assert_eq!(body_owner(&before), f.ndi, "{before}");
    assert!(reads(&pool, &s, f.member, claim_of(&before)).await);

    let body = set_default(&pool, &s, f.human, Some(crew), None, true)
        .await
        .expect("the live operator sets the agent private");
    assert_eq!(body["agent_id"], crew.to_string(), "{body}");
    assert_eq!(body["set_by"], "operator", "{body}");
    assert_eq!(body["default_private"], true, "{body}");
    assert_eq!(default_of(&pool, crew).await, (None, true));
    assert_eq!(
        default_of(&pool, f.human).await,
        (Some(f.ndi), false),
        "the human's own default is untouched"
    );

    let body = write_as(&pool, &s, crew, submit("crew after private", None, None))
        .await
        .expect("lands private");
    let c = claim_of(&body);
    assert_eq!(body["visibility"], "private", "{body}");
    assert_eq!(
        tenancy(&pool, "claims", c).await,
        ("group".to_string(), f.human_home),
        "private to the operator's personal group, the operated agent's home"
    );
    assert!(derived_tenancy(&pool, c)
        .await
        .iter()
        .all(|d| *d == ("group".to_string(), f.human_home)));
    assert!(
        !reads(&pool, &s, f.member, c).await,
        "an NDI member must not read the private-default write"
    );
    assert!(reads(&pool, &s, f.human, c).await, "the operator reads it");

    let audit = default_audit(&pool, crew).await;
    assert_eq!(audit.len(), 1, "one row per change: {audit:?}");
    let (who, d) = &audit[0];
    assert_eq!(*who, Some(f.human), "attributed to the operator who acted");
    assert_eq!(d["via"], "operator", "{d}");
    assert_eq!(d["operator_id"], f.human.to_string(), "{d}");
    assert_eq!(d["previous"], serde_json::Value::Null, "{d}");
    assert_eq!(d["previous_private"], false, "{d}");
    assert_eq!(d["default_group_id"], serde_json::Value::Null, "{d}");
    assert_eq!(d["default_private"], true, "{d}");
    assert_eq!(d["migration"], 209, "{d}");
}

fn body_owner(body: &serde_json::Value) -> Uuid {
    parse_uuid_field(body, "owner_group_id")
}

/// 206 preserved: an agent with no default of its own still inherits its
/// human's default team. The human writes TWO teams, so the single-team
/// fallback cannot be what put the claim in NDI; the human's default did.
#[sqlx::test(migrations = "../../migrations")]
async fn an_agent_with_no_default_still_inherits_its_humans_team(pool: PgPool) {
    let s = app_role(&pool).await;
    let f = fleet(&pool, &s).await;
    let second = team(&pool, "second").await;
    add_member(&pool, second, f.human, "writer").await;
    let crew = crew_of(&pool, f.human, "def-crew-unset").await;
    // A sibling set private does not change this one.
    let sibling = crew_of(&pool, f.human, "def-crew-sibling").await;
    set_default(&pool, &s, f.human, Some(sibling), None, true)
        .await
        .expect("sibling private");

    let body = write_as(&pool, &s, crew, submit("unset crew write", None, None))
        .await
        .expect("inherits");
    assert_eq!(body["visibility"], "team", "{body}");
    assert_eq!(body_owner(&body), f.ndi, "{body}");
    assert!(reads(&pool, &s, f.member, claim_of(&body)).await);
    assert_eq!(default_of(&pool, crew).await, (None, false));
}

/// The likeliest live shape: the human sets NO default and writes exactly one
/// team, so every agent it operates has one writable team and the single-team
/// fallback would put its writes there. A private default must beat that too.
#[sqlx::test(migrations = "../../migrations")]
async fn a_private_default_beats_the_single_team_fallback(pool: PgPool) {
    let s = app_role(&pool).await;
    let ndi = team(&pool, "only-team").await;
    let (human, human_home) = fixture::seed_human_operator(&pool, "def-solo-human").await;
    let (member, _) = fixture::seed_agent_with_group(&pool, "def-solo-member").await;
    add_member(&pool, ndi, human, "writer").await;
    add_member(&pool, ndi, member, "reader").await;
    let private_crew = crew_of(&pool, human, "def-solo-private").await;
    let plain_crew = crew_of(&pool, human, "def-solo-plain").await;
    assert_eq!(default_of(&pool, human).await, (None, false));

    // CALIBRATION: with nothing set, the fallback sends the write to the team.
    let body = write_as(&pool, &s, plain_crew, submit("fallback write", None, None))
        .await
        .expect("fallback");
    assert_eq!(body_owner(&body), ndi, "{body}");

    set_default(&pool, &s, human, Some(private_crew), None, true)
        .await
        .expect("private");
    let body = write_as(&pool, &s, private_crew, submit("solo private", None, None))
        .await
        .expect("private write");
    assert_eq!(body["visibility"], "private", "{body}");
    assert_eq!(body_owner(&body), human_home, "{body}");
    assert!(!reads(&pool, &s, member, claim_of(&body)).await);
}

/// An explicit visibility on the write wins over a private default: `team`
/// with a group, `team` with none (the caller asked for a team: the team
/// chain, here the human's default), and `public`.
#[sqlx::test(migrations = "../../migrations")]
async fn an_explicit_visibility_beats_a_private_default(pool: PgPool) {
    let s = app_role(&pool).await;
    let f = fleet(&pool, &s).await;
    let crew = crew_of(&pool, f.human, "def-crew-explicit").await;
    set_default(&pool, &s, f.human, Some(crew), None, true)
        .await
        .expect("private");

    let body = write_as(
        &pool,
        &s,
        crew,
        submit("explicit team", Some("team"), Some(f.ndi)),
    )
    .await
    .expect("explicit team");
    assert_eq!(body_owner(&body), f.ndi, "{body}");
    assert!(reads(&pool, &s, f.member, claim_of(&body)).await);

    let body = write_as(&pool, &s, crew, submit("team no group", Some("team"), None))
        .await
        .expect("explicit team without a group");
    assert_eq!(body["visibility"], "team", "{body}");
    assert_eq!(body_owner(&body), f.ndi, "{body}");

    let body = write_as(
        &pool,
        &s,
        crew,
        submit("explicit public", Some("public"), None),
    )
    .await
    .expect("explicit public");
    assert_eq!(
        tenancy(&pool, "claims", claim_of(&body)).await,
        ("public".to_string(), f.human_home)
    );
}

/// Only the agent itself or its live human operator may set its default. A
/// registered human operator that does not operate the agent, and another
/// agent of the same human, are refused (VIS05) with nothing changed and
/// nothing audited, and an unknown agent is refused the same way. The agent
/// itself may set and clear its own default, private included.
#[sqlx::test(migrations = "../../migrations")]
async fn only_the_agent_or_its_live_operator_sets_its_default(pool: PgPool) {
    let s = app_role(&pool).await;
    let f = fleet(&pool, &s).await;
    let crew = crew_of(&pool, f.human, "def-crew-target").await;
    let sibling = crew_of(&pool, f.human, "def-crew-other").await;
    let (stranger, _) = fixture::seed_human_operator(&pool, "def-stranger-human").await;
    add_member(&pool, f.ndi, stranger, "admin").await;

    for (who, what) in [
        (stranger, "a human operator that does not operate it"),
        (sibling, "another agent of the same human"),
    ] {
        let err = set_default(&pool, &s, who, Some(crew), None, true)
            .await
            .expect_err(what);
        assert!(err.message.contains("VIS05"), "{what}: {err:?}");
        assert_eq!(default_of(&pool, crew).await, (None, false), "{what}");
    }
    let unknown = Uuid::new_v4();
    let err = set_default(&pool, &s, f.human, Some(unknown), None, true)
        .await
        .expect_err("an unknown agent");
    assert!(err.message.contains("VIS05"), "{err:?}");
    assert!(default_audit(&pool, crew).await.is_empty());
    assert!(default_audit(&pool, unknown).await.is_empty());

    // The agent itself: private, then clear (it inherits NDI again).
    let body = set_default(&pool, &s, crew, None, None, true)
        .await
        .expect("its own private default");
    assert_eq!(body["set_by"], "self", "{body}");
    assert_eq!(default_of(&pool, crew).await, (None, true));
    let body = write_as(&pool, &s, crew, submit("self private", None, None))
        .await
        .expect("private");
    assert_eq!(body_owner(&body), f.human_home, "{body}");
    set_default(&pool, &s, crew, None, None, false)
        .await
        .expect("clear");
    assert_eq!(default_of(&pool, crew).await, (None, false));
    let body = write_as(&pool, &s, crew, submit("self cleared", None, None))
        .await
        .expect("inherits again");
    assert_eq!(body_owner(&body), f.ndi, "{body}");
    let audit = default_audit(&pool, crew).await;
    assert_eq!(audit.len(), 2, "{audit:?}");
    assert!(audit
        .iter()
        .all(|(who, d)| *who == Some(crew) && d["via"] == "self"));
}

/// A RETIRED link names who owns a retired identity's claims and confers no
/// authority over it: its operator may not set its default. The same operator
/// on a LIVE-linked agent can (calibration).
#[sqlx::test(migrations = "../../migrations")]
async fn a_retired_link_confers_no_authority_over_the_default(pool: PgPool) {
    let s = app_role(&pool).await;
    let f = fleet(&pool, &s).await;
    let live = crew_of(&pool, f.human, "def-crew-live").await;
    let (retired, _) = fixture::seed_agent_with_group(&pool, "def-crew-retired").await;
    {
        let mut conn = pool.acquire().await.expect("acquire");
        epigraph_db::AgentRepository::link_retired_agent(&mut conn, retired, f.human)
            .await
            .expect("retired link");
    }
    let err = set_default(&pool, &s, f.human, Some(retired), None, true)
        .await
        .expect_err("a retired link");
    assert!(err.message.contains("VIS05"), "{err:?}");
    assert_eq!(default_of(&pool, retired).await, (None, false));
    assert!(default_audit(&pool, retired).await.is_empty());

    set_default(&pool, &s, f.human, Some(live), None, true)
        .await
        .expect("CALIBRATION: the same operator on a live link");
    assert_eq!(default_of(&pool, live).await, (None, true));
}

/// A team default set for an agent must be a team the AGENT may write (its own
/// membership or its live human's); a group and `private` together are a
/// malformed request; and the table refuses both at once outright.
#[sqlx::test(migrations = "../../migrations")]
async fn a_team_default_must_be_writable_by_the_agent(pool: PgPool) {
    let s = app_role(&pool).await;
    let f = fleet(&pool, &s).await;
    let crew = crew_of(&pool, f.human, "def-crew-team").await;
    let elsewhere = team(&pool, "not-the-humans").await;

    let err = set_default(&pool, &s, f.human, Some(crew), Some(elsewhere), false)
        .await
        .expect_err("a team neither writes");
    assert!(err.message.contains("VIS02"), "{err:?}");
    let err = set_default(&pool, &s, f.human, Some(crew), Some(f.ndi), true)
        .await
        .expect_err("both");
    assert_eq!(err.code, rmcp::model::ErrorCode::INVALID_PARAMS, "{err:?}");
    assert_eq!(default_of(&pool, crew).await, (None, false));

    let body = set_default(&pool, &s, f.human, Some(crew), Some(f.ndi), false)
        .await
        .expect("a team the agent writes through its human");
    assert_eq!(body["default_group_id"], f.ndi.to_string(), "{body}");
    assert_eq!(default_of(&pool, crew).await, (Some(f.ndi), false));

    let r = sqlx::query("UPDATE agents SET default_private = true WHERE id = $1")
        .bind(crew)
        .execute(&pool)
        .await;
    assert_eq!(
        r.err().and_then(|e| e
            .as_database_error()
            .and_then(|d| d.code().map(|c| c.to_string()))),
        Some("23514".to_string()),
        "agents_default_private_or_group refuses a team AND private"
    );
}

/// 206's one-argument `epigraph_set_default_group`, which a pre-209 binary
/// still calls, delegates to 209's setter: setting a team over a private
/// default clears the flag (the CHECK would refuse otherwise), and it writes
/// exactly ONE audit row, not one per function.
#[sqlx::test(migrations = "../../migrations")]
async fn the_206_setter_clears_a_private_default_and_audits_once(pool: PgPool) {
    let s = app_role(&pool).await;
    let f = fleet(&pool, &s).await;
    let crew = crew_of(&pool, f.human, "def-crew-206").await;
    set_default(&pool, &s, crew, None, None, true)
        .await
        .expect("private");
    // Counted on `agent_id` (the caller, here the agent itself), not on 209's
    // `target_agent_id`, so a second, 206-shaped row would be counted too.
    let rows_of = |agent: Uuid| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM security_events \
                  WHERE event_type = 'agent.default_group_set' AND agent_id = $1",
            )
            .bind(agent)
            .fetch_one(&pool)
            .await
            .expect("count")
        }
    };
    let before = rows_of(crew).await;
    let v = viewer(&pool, crew).await;
    let mut tx = s.scoped.begin_as(&v).await.expect("stamped tx");
    let got: Option<Uuid> = sqlx::query_scalar("SELECT public.epigraph_set_default_group($1)")
        .bind(f.ndi)
        .fetch_one(&mut *tx)
        .await
        .expect("206's setter on the application role");
    tx.commit().await.expect("commit");
    assert_eq!(got, Some(f.ndi));
    assert_eq!(default_of(&pool, crew).await, (Some(f.ndi), false));
    assert_eq!(
        rows_of(crew).await - before,
        1,
        "exactly one row for one call"
    );
    assert_eq!(default_audit(&pool, crew).await.len(), 2);
}

/// The operator arm needs BOTH a live link AND a LIVE registered human
/// operator. Revoking a human operator (122's
/// `epigraph_revoke_human_operator`) leaves its operator links live, so the
/// link alone would still admit it: the `epigraph_is_human_operator` check is
/// what refuses a revoked human. Calibrated: the same human and link are
/// admitted before the revocation.
#[sqlx::test(migrations = "../../migrations")]
async fn a_revoked_human_operator_cannot_set_its_agents_default(pool: PgPool) {
    let s = app_role(&pool).await;
    let (human, _) = fixture::seed_human_operator(&pool, "def-revoked-human").await;
    let crew = crew_of(&pool, human, "def-crew-of-revoked").await;
    set_default(&pool, &s, human, Some(crew), None, true)
        .await
        .expect("CALIBRATION: a live human with a live link");
    assert_eq!(default_of(&pool, crew).await, (None, true));

    let revoked: bool = sqlx::query_scalar(
        "SELECT revoked_now FROM public.epigraph_revoke_human_operator($1, 'test: revoked')",
    )
    .bind(human)
    .fetch_one(&pool)
    .await
    .expect("revoke the human operator");
    assert!(revoked);
    let live_link: bool =
        sqlx::query_scalar("SELECT NOT retired FROM operator_links WHERE agent_id = $1")
            .bind(crew)
            .fetch_one(&pool)
            .await
            .expect("link");
    assert!(
        live_link,
        "PREMISE: revoking the human leaves the link live"
    );

    let err = set_default(&pool, &s, human, Some(crew), None, false)
        .await
        .expect_err("a revoked human operator");
    assert!(err.message.contains("VIS05"), "{err:?}");
    assert_eq!(default_of(&pool, crew).await, (None, true), "unchanged");
}

// ─── set_profile_visibility (migration 310) ──────────────────────────────

fn profile(value: &str) -> SetProfileVisibilityParams {
    SetProfileVisibilityParams {
        visibility: value.to_string(),
    }
}

async fn profile_of(pool: &PgPool, agent: Uuid) -> String {
    sqlx::query_scalar("SELECT profile_visibility FROM agents WHERE id = $1")
        .bind(agent)
        .fetch_one(pool)
        .await
        .expect("profile")
}

/// A person, on their own token over the app role, opts in and out; the
/// answer carries the previous value and `named_to_everyone`, and each call
/// is audited. An operated agent's token is refused (PVS05), and so is a
/// value other than public / group, with nothing changed.
#[sqlx::test(migrations = "../../migrations")]
async fn a_person_sets_their_own_profile_visibility_and_an_agent_cannot(pool: PgPool) {
    let s = app_role(&pool).await;
    let (h, _) = fixture::seed_human_operator(&pool, "profile-person").await;
    sqlx::query("UPDATE agents SET profile_visibility = 'group' WHERE id = $1")
        .bind(h)
        .execute(&pool)
        .await
        .expect("start from group");
    let hv = viewer(&pool, h).await;

    let r = set_profile_visibility(&s.server, &hv, profile("public"), Some(&token(h)))
        .await
        .expect("a person opts in");
    let body = first_text(&r);
    assert_eq!(body["agent_id"], h.to_string(), "{body}");
    assert_eq!(body["previous"], "group", "{body}");
    assert_eq!(body["profile_visibility"], "public", "{body}");
    assert_eq!(body["named_to_everyone"], true, "{body}");
    assert_eq!(profile_of(&pool, h).await, "public");

    let r = set_profile_visibility(&s.server, &hv, profile("group"), Some(&token(h)))
        .await
        .expect("a person opts out");
    let body = first_text(&r);
    assert_eq!(body["named_to_everyone"], false, "{body}");
    assert_eq!(profile_of(&pool, h).await, "group");

    let err = set_profile_visibility(&s.server, &hv, profile("team"), Some(&token(h)))
        .await
        .expect_err("not a profile value");
    assert!(err.message.contains("neither"), "{err:?}");

    // An operated agent, on its own token: not a person.
    let (bot, _) = fixture::seed_agent_with_group(&pool, "profile-bot").await;
    let mut conn = pool.acquire().await.expect("acquire");
    epigraph_db::AgentRepository::link_operator(&mut conn, bot, h)
        .await
        .expect("link");
    drop(conn);
    let bv = viewer(&pool, bot).await;
    let before = profile_of(&pool, bot).await;
    let err = set_profile_visibility(&s.server, &bv, profile("group"), Some(&token(bot)))
        .await
        .expect_err("an agent acting for a person is refused");
    assert!(err.message.contains("PVS05"), "{err:?}");
    assert_eq!(profile_of(&pool, bot).await, before, "nothing changed");
    assert_eq!(profile_of(&pool, h).await, "group", "nor on its human");

    let audited: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM security_events \
          WHERE event_type = 'agent.profile_visibility_set' AND agent_id = $1",
    )
    .bind(h)
    .fetch_one(&pool)
    .await
    .expect("audit");
    assert_eq!(audited, 2, "one audit row per successful call");
}

/// Both acts are a person's own (share-with-team ruling R1): the same
/// registered person, who may do both, is refused on a stdio session, on an
/// agent client's token naming them and on a run token delegated by them.
/// Nothing moves, and their own token then does.
#[sqlx::test(migrations = "../../migrations")]
async fn only_a_persons_own_token_shares_or_publicizes(pool: PgPool) {
    let s = app_role(&pool).await;
    let (alice, home) = fixture::seed_human_operator(&pool, "alice").await;
    let t = team(&pool, "a team").await;
    add_member(&pool, t, alice, "admin").await;
    let c = fixture::seed_group_claim(&pool, alice, home, "alice's draft").await;
    let av = viewer(&pool, alice).await;
    let agent_client = AuthContext {
        client_type: ClientType::Agent,
        ..token(alice)
    };
    let delegated = AuthContext {
        delegated_by: Some(Uuid::new_v4()),
        ..token(alice)
    };
    let own = token(alice);
    let share = |auth| {
        share_claims_with_team(
            &s.server,
            &av,
            ShareClaimsWithTeamParams {
                workflow_id: None,
                claim_ids: vec![c.to_string()],
                selection: None,
                dry_run: Some(false),
                hull: None,
                group_id: t.to_string(),
                reason: "test".to_string(),
            },
            auth,
        )
    };
    let publish = |auth| {
        publicize_claims(
            &s.server,
            &av,
            PublicizeClaimsParams {
                claim_ids: vec![c.to_string()],
                selection: None,
                workflow_ids: Vec::new(),
                dry_run: Some(false),
                reason: "test".to_string(),
            },
            auth,
        )
    };
    for (who, auth) in [
        ("stdio", None),
        ("an agent client's token", Some(&agent_client)),
        ("a delegated run token", Some(&delegated)),
    ] {
        for (act, err) in [
            ("share", share(auth).await.expect_err(who)),
            ("publicize", publish(auth).await.expect_err(who)),
        ] {
            assert!(err.message.contains("person"), "{who}, {act}: {err:?}");
        }
        assert_eq!(
            tenancy(&pool, "claims", c).await,
            ("group".to_string(), home),
            "{who}"
        );
    }
    share(Some(&own)).await.expect("their own token shares");
    publish(Some(&own)).await.expect("and publishes");
}

/// `v2`, superseding `v1`, both private to `alice`.
async fn two_versions(pool: &PgPool, alice: Uuid, home: Uuid) -> (Uuid, Uuid) {
    let v1 = fixture::seed_group_claim(pool, alice, home, "first version").await;
    let v2 = fixture::seed_group_claim(pool, alice, home, "second version").await;
    sqlx::query("UPDATE claims SET is_current = false WHERE id = $1")
        .bind(v1)
        .execute(pool)
        .await
        .expect("retire v1");
    sqlx::query("UPDATE claims SET supersedes = $2 WHERE id = $1")
        .bind(v2)
        .bind(v1)
        .execute(pool)
        .await
        .expect("v2 supersedes v1");
    (v1, v2)
}

/// A call that does not say `dry_run` previews: it names the revisions that
/// would move, says it changed nothing and how to go ahead, and offers no undo.
#[sqlx::test(migrations = "../../migrations")]
async fn a_call_that_does_not_say_dry_run_previews(pool: PgPool) {
    let s = app_role(&pool).await;
    let (alice, home) = fixture::seed_human_operator(&pool, "alice").await;
    let t = team(&pool, "a team").await;
    add_member(&pool, t, alice, "admin").await;
    let (v1, v2) = two_versions(&pool, alice, home).await;
    let av = viewer(&pool, alice).await;
    let body = first_text(
        &share_claims_with_team(
            &s.server,
            &av,
            ShareClaimsWithTeamParams {
                claim_ids: vec![v2.to_string()],
                group_id: t.to_string(),
                reason: "test".to_string(),
                ..Default::default()
            },
            Some(&token(alice)),
        )
        .await
        .expect("a preview"),
    );
    assert_eq!(body["dry_run"], true, "{body}");
    assert_eq!(body["changed"], false, "{body}");
    assert_eq!(body["results"], serde_json::json!([]), "{body}");
    assert!(body.get("undo").is_none(), "nothing to undo: {body}");
    assert!(
        body["next_step"]
            .as_str()
            .is_some_and(|s| s.contains("dry_run")),
        "{body}"
    );
    let mut planned: Vec<(&str, Option<&str>)> = body["plan"]["claims"]
        .as_array()
        .expect("claims")
        .iter()
        .map(|c| {
            (
                c["claim_id"].as_str().expect("id"),
                c["revision_of"].as_str(),
            )
        })
        .collect();
    let (one, two) = (v1.to_string(), v2.to_string());
    let mut expected = vec![(two.as_str(), None), (one.as_str(), Some(two.as_str()))];
    // The plan is in claim id order, and ids are random.
    planned.sort_unstable();
    expected.sort_unstable();
    assert_eq!(planned, expected, "{body}");

    let body = first_text(
        &publicize_claims(
            &s.server,
            &av,
            PublicizeClaimsParams {
                claim_ids: vec![v2.to_string()],
                reason: "test".to_string(),
                ..Default::default()
            },
            Some(&token(alice)),
        )
        .await
        .expect("a preview"),
    );
    assert_eq!(body["changed"], false, "{body}");
    assert_eq!(
        body["plan"]["effects"]["revisions_left_behind"],
        serde_json::json!([one]),
        "publishing takes no revisions, and says so: {body}"
    );
    for c in [v1, v2] {
        assert_eq!(
            tenancy(&pool, "claims", c).await,
            ("group".to_string(), home)
        );
    }
}

/// The share answers with the call that takes it back: revisions and a claim
/// someone else wrote included.
#[sqlx::test(migrations = "../../migrations")]
async fn the_undo_a_share_returns_takes_every_moved_claim_back(pool: PgPool) {
    let s = app_role(&pool).await;
    let (alice, home) = fixture::seed_human_operator(&pool, "alice").await;
    let (carol, _) = fixture::seed_human_operator(&pool, "carol").await;
    let t = team(&pool, "a team").await;
    add_member(&pool, t, alice, "admin").await;
    add_member(&pool, t, carol, "reader").await;
    add_member(&pool, home, carol, "writer").await;
    let (v1, v2) = two_versions(&pool, alice, home).await;
    let carols = fixture::seed_group_claim(&pool, carol, home, "carol's, in alice's space").await;
    let av = viewer(&pool, alice).await;
    let body = first_text(
        &share_claims_with_team(
            &s.server,
            &av,
            ShareClaimsWithTeamParams {
                claim_ids: vec![v2.to_string(), carols.to_string()],
                dry_run: Some(false),
                group_id: t.to_string(),
                reason: "test".to_string(),
                ..Default::default()
            },
            Some(&token(alice)),
        )
        .await
        .expect("shared"),
    );
    assert_eq!(body["changed"], true, "{body}");
    assert_eq!(body["undo"]["to"], "private", "{body}");
    let ids: Vec<String> =
        serde_json::from_value(body["undo"]["claim_ids"].clone()).expect("undo ids");
    assert_eq!(
        ids.iter()
            .cloned()
            .collect::<std::collections::BTreeSet<_>>(),
        [v1.to_string(), v2.to_string(), carols.to_string()].into(),
        "{body}"
    );

    let own = token(alice);
    let agent_client = AuthContext {
        client_type: ClientType::Agent,
        ..token(alice)
    };
    let undo = |claim_ids: Vec<String>, auth| {
        epigraph_mcp::tools::visibility::narrow_claims(
            &s.server,
            &av,
            epigraph_mcp::types::NarrowClaimsParams {
                workflow_ids: Vec::new(),
                claim_ids,
                to: "private".to_string(),
                reason: Some("undo".to_string()),
                dry_run: None,
            },
            Some(auth),
        )
    };
    let err = undo(vec![v1.to_string()], &agent_client)
        .await
        .expect_err("a revision taken along was shared too: its undo needs alice's own sign-in");
    assert!(err.message.contains("Sign in as yourself"), "{err:?}");
    undo(ids, &own).await.expect("the undo as it was returned");
    for c in [v1, v2, carols] {
        assert_eq!(
            tenancy(&pool, "claims", c).await,
            ("group".to_string(), home)
        );
    }
}

/// A share whose claim another transaction keeps in use answers, after its
/// bounded wait, as a refusal that says to retry, not as a server fault; nothing
/// moved, and the retry then goes through. Mutation: leave the sentence out of
/// `lock_conflict::is_answer`.
#[sqlx::test(migrations = "../../migrations")]
async fn a_share_of_a_claim_in_use_asks_for_a_retry(pool: PgPool) {
    let s = app_role(&pool).await;
    let (alice, home) = fixture::seed_human_operator(&pool, "alice").await;
    let t = team(&pool, "a team").await;
    add_member(&pool, t, alice, "admin").await;
    let a = fixture::seed_group_claim(&pool, alice, home, "one").await;
    let b = fixture::seed_group_claim(&pool, alice, home, "the other").await;
    let v = viewer(&pool, alice).await;
    let own = token(alice);
    let share = || {
        share_claims_with_team(
            &s.server,
            &v,
            ShareClaimsWithTeamParams {
                claim_ids: vec![a.to_string(), b.to_string()],
                dry_run: Some(false),
                group_id: t.to_string(),
                reason: "test".to_string(),
                ..Default::default()
            },
            Some(&own),
        )
    };
    let mut other = pool.begin().await.expect("begin");
    sqlx::query("SELECT id FROM claims WHERE id = $1 FOR KEY SHARE")
        .bind(b)
        .execute(&mut *other)
        .await
        .expect("what a link to it holds");
    let err = share().await.expect_err("the claim is in use");
    assert_eq!(err.code, rmcp::model::ErrorCode::INVALID_REQUEST, "{err:?}");
    assert!(err.message.contains("retry"), "{err:?}");
    let data = err.data.clone().expect("the refusal's data");
    assert_eq!(data["code"], "lock_conflict", "{err:?}");
    assert_eq!(data["retryable"], true, "{err:?}");
    for id in [a, b] {
        assert_eq!(
            tenancy(&pool, "claims", id).await,
            ("group".to_string(), home)
        );
    }
    other.rollback().await.expect("rollback");
    share().await.expect("the retry shares both");
}

/// A share that another change of the same two claims, taken in the opposite
/// order, would deadlock with gives way to it and then goes through.
#[sqlx::test(migrations = "../../migrations")]
async fn a_share_gives_way_to_another_change_of_its_claims(pool: PgPool) {
    deadlock::slow_check(&pool).await;
    let s = app_role(&pool).await;
    let (alice, home) = fixture::seed_human_operator(&pool, "alice").await;
    let t = team(&pool, "a team").await;
    add_member(&pool, t, alice, "admin").await;
    let a = fixture::seed_group_claim(&pool, alice, home, "one").await;
    let b = fixture::seed_group_claim(&pool, alice, home, "the other").await;
    let v = viewer(&pool, alice).await;
    let own = token(alice);
    let share = share_claims_with_team(
        &s.server,
        &v,
        ShareClaimsWithTeamParams {
            claim_ids: vec![a.to_string(), b.to_string()],
            dry_run: Some(false),
            group_id: t.to_string(),
            reason: "test".to_string(),
            ..Default::default()
        },
        Some(&own),
    );
    deadlock::in_a_circle(&pool, [a, b], share)
        .await
        .expect("neither is ended");
    for id in [a, b] {
        assert_eq!(tenancy(&pool, "claims", id).await, ("group".to_string(), t));
    }
}

/// The stored VOI score of `claim`, if it has one.
async fn voi_score(pool: &PgPool, claim: Uuid) -> Option<f64> {
    sqlx::query_scalar("SELECT (properties->>'voi_score')::float8 FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("read the score")
}

/// A hypothesis's VOI score is computed for the readers it was created for, so
/// both widening acts remove it from a claim they move, and leave the claim's
/// other properties. A preview, a refused act and a claim that is already
/// public leave it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_widening_act_removes_the_voi_score_of_a_claim_it_moves(pool: PgPool) {
    let s = app_role(&pool).await;
    let t = team(&pool, "voi-team").await;
    let (alice, _) = fixture::seed_human_operator(&pool, "voi-alice").await;
    add_member(&pool, t, alice, "admin").await;
    let mut ids = Vec::new();
    for (content, visibility) in [
        ("a hypothesis to publish", "private"),
        ("a hypothesis to share", "private"),
        ("a hypothesis created public", "public"),
    ] {
        let c = claim_of(
            &write_as(&pool, &s, alice, submit(content, Some(visibility), None))
                .await
                .expect("the hypothesis"),
        );
        sqlx::query(
            "UPDATE claims SET properties = properties || \
               '{\"voi_score\": 0.25, \"hypothesis_status\": \"active\"}' WHERE id = $1",
        )
        .bind(c)
        .execute(&pool)
        .await
        .expect("store a score");
        ids.push(c);
    }
    let (published, shared, public) = (ids[0], ids[1], ids[2]);
    let av = viewer(&pool, alice).await;
    let share = |g: Uuid, dry_run: bool| ShareClaimsWithTeamParams {
        claim_ids: vec![shared.to_string()],
        group_id: g.to_string(),
        reason: "share the hypothesis".to_string(),
        dry_run: Some(dry_run),
        ..Default::default()
    };

    let not_mine = team(&pool, "voi-not-mine").await;
    share_claims_with_team(&s.server, &av, share(not_mine, false), Some(&token(alice)))
        .await
        .expect_err("not a team alice writes");
    share_claims_with_team(&s.server, &av, share(t, true), Some(&token(alice)))
        .await
        .expect("the preview");
    assert_eq!(voi_score(&pool, shared).await, Some(0.25), "nothing moved");

    share_claims_with_team(&s.server, &av, share(t, false), Some(&token(alice)))
        .await
        .expect("shared");
    assert_eq!(tenancy(&pool, "claims", shared).await.1, t);
    assert_eq!(voi_score(&pool, shared).await, None, "shared");

    publicize(&pool, &s, alice, &[published, public])
        .await
        .expect("published");
    assert_eq!(tenancy(&pool, "claims", published).await.0, "public");
    assert_eq!(voi_score(&pool, published).await, None, "published");
    assert_eq!(
        voi_score(&pool, public).await,
        Some(0.25),
        "a claim that was public keeps the score its readers were given"
    );
    let status: Option<String> =
        sqlx::query_scalar("SELECT properties->>'hypothesis_status' FROM claims WHERE id = $1")
            .bind(published)
            .fetch_one(&pool)
            .await
            .expect("status");
    assert_eq!(
        status.as_deref(),
        Some("active"),
        "only the score is removed"
    );
}

/// A share that met a claim joined to it while it ran, and held by another
/// change, is refused with the code of a lost lock conflict, the preview too;
/// nothing moved, and the retry then goes through.
#[sqlx::test(migrations = "../../migrations")]
async fn a_share_that_met_a_busy_late_claim_asks_for_a_retry(pool: PgPool) {
    let s = app_role(&pool).await;
    let (alice, home) = fixture::seed_human_operator(&pool, "alice").await;
    let t = team(&pool, "a team").await;
    add_member(&pool, t, alice, "admin").await;
    let v = viewer(&pool, alice).await;
    let own = token(alice);
    // A share with its saved revisions previews itself first, and is refused
    // there; one without them (`hull` false) is refused by its own lock step.
    for (dry_run, hull) in [(true, true), (false, true), (false, false)] {
        let pair = late_claim::draft(&pool, alice, home).await;
        let late = fixture::seed_group_claim(&pool, alice, home, "late").await;
        let share = || {
            share_claims_with_team(
                &s.server,
                &v,
                ShareClaimsWithTeamParams {
                    claim_ids: vec![pair.1.to_string()],
                    dry_run: Some(dry_run),
                    hull: Some(hull),
                    group_id: t.to_string(),
                    reason: "test".to_string(),
                    ..Default::default()
                },
                Some(&own),
            )
        };
        let err = late_claim::joined_meanwhile(&pool, pair, late, share())
            .await
            .expect_err("another change holds the late claim");
        assert_eq!(err.code, rmcp::model::ErrorCode::INVALID_REQUEST, "{err:?}");
        assert_eq!(
            err.message,
            epigraph_core::lock_conflict::SHARE_LATE_CLAIM_RETRY
        );
        assert_eq!(
            err.data,
            Some(serde_json::json!({
                "kind": "conflict", "code": "lock_conflict", "retryable": true
            })),
            "dry_run {dry_run}, hull {hull}"
        );
        assert_eq!(
            tenancy(&pool, "claims", pair.1).await,
            ("group".to_string(), home)
        );
        share().await.expect("the retry goes through");
    }
}
