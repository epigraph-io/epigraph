//! MCP `retract_claim` (backlog 5f0c974a; migration 398) on the APPLICATION
//! ROLE: retire a claim as RETRACTED by a named current claim, with no new
//! content and no `supersedes` link. The HTTP twin is
//! `epigraph-api/tests/retract_claim_http.rs`.
//!
//! Both of the server's pools are downgraded to `epigraph_app`, so row
//! security decides the write. Seeding and `Viewer::resolve` run on the
//! superuser pool.

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;
use common::*;

use epigraph_auth::{AuthContext, ClientType};
use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_mcp::server::EpiGraphMcpFull;
use epigraph_mcp::tools::claims::get_claim;
use epigraph_mcp::tools::supersede::retract_claim;
use epigraph_mcp::types::{GetClaimParams, RetractClaimParams};
use sqlx::PgPool;
use uuid::Uuid;

async fn app_role_server(pool: &PgPool) -> EpiGraphMcpFull {
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let plain = fixture::downgraded_pool(pool, "epigraph_app").await;
    let server = build_scoped_test_server(plain, scoped);
    // Every `claims:admin` borrow records itself on the server agent's stamp,
    // which migration 439's recorder admits only for the registered agent.
    let agent = server.server_agent_id().await.expect("server agent");
    register_mcp_server_agent(pool, agent).await;
    server
}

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
                             visibility, owner_group_id) \
         VALUES ($1, $2, $3, 0.5, $4, true, $5, $6)",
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

fn params(claim: Uuid, by: Uuid) -> RetractClaimParams {
    RetractClaimParams {
        claim_id: claim.to_string(),
        retracted_by: by.to_string(),
        reason: "retracted by a later finding".to_string(),
    }
}

/// `(is_current, supersedes, retired_kind, retired_into, retired_by)`.
async fn record(
    pool: &PgPool,
    claim: Uuid,
) -> (
    bool,
    Option<Uuid>,
    Option<String>,
    Option<Uuid>,
    Option<Uuid>,
) {
    sqlx::query_as(
        "SELECT is_current, supersedes, retired_kind, retired_into, retired_by \
           FROM claims WHERE id = $1",
    )
    .bind(claim)
    .fetch_one(pool)
    .await
    .expect("record")
}

async fn retracted_by_edges(pool: &PgPool, claim: Uuid) -> Vec<(Uuid, serde_json::Value)> {
    sqlx::query_as(
        "SELECT target_id, properties FROM edges \
          WHERE source_id = $1 AND relationship = 'retracted_by'",
    )
    .bind(claim)
    .fetch_all(pool)
    .await
    .expect("edges")
}

/// The scope map routes the tool at `claims:write`; a `claims:read` token is
/// refused at dispatch.
#[test]
fn the_tool_is_dispatched_at_claims_write() {
    let agent = Uuid::new_v4();
    EpiGraphMcpFull::enforce_tool_scope(
        Some(&human(agent, &["claims:read", "claims:write"])),
        "retract_claim",
    )
    .expect("claims:write reaches retract_claim");
    assert!(
        EpiGraphMcpFull::enforce_tool_scope(Some(&human(agent, &["claims:read"])), "retract_claim")
            .is_err(),
        "claims:read alone is refused"
    );
}

/// A retraction retires the claim, so it needs an ADMIN of the claim's owner
/// group. An owner-group admin retracts with `claims:write`: the typed record
/// names it, no `supersedes` and no claim is written, one `retracted_by` edge
/// records the tool and the reason, and the cascade is deferred under the
/// caller with cause `retraction`. A reader of the owning group is refused
/// (`not_claim_writer`) and a plain WRITER of it is refused (`not_claim_admin`)
/// first, each with nothing written; a retracting claim that is not current is
/// refused after.
#[sqlx::test(migrations = "../../migrations")]
async fn an_owner_group_admin_retracts_and_a_reader_a_writer_or_a_retired_target_is_refused(
    pool: PgPool,
) {
    let server = app_role_server(&pool).await;
    let (h, hg) = fixture::seed_agent_with_group(&pool, "retract-mcp-human").await;
    let (rd, _) = fixture::seed_agent_with_group(&pool, "retract-mcp-reader").await;
    let (wr, _) = fixture::seed_agent_with_group(&pool, "retract-mcp-writer").await;
    add_member(&pool, hg, rd, "reader").await;
    add_member(&pool, hg, wr, "writer").await;
    let role_of = |agent: Uuid| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, String>(
                "SELECT role FROM group_memberships WHERE group_id = $1 AND agent_id = $2",
            )
            .bind(hg)
            .bind(agent)
            .fetch_one(&pool)
            .await
            .expect("membership")
        }
    };
    assert_eq!(role_of(h).await, "admin", "PREMISE: h administers hg");
    assert_eq!(role_of(wr).await, "writer", "PREMISE: wr only writes hg");
    let x = claim_of(&pool, h, hg, "group", "the finding").await;
    let y = claim_of(&pool, h, hg, "group", "the retraction").await;
    let stale = claim_of(&pool, h, hg, "group", "an earlier retraction").await;
    sqlx::query("UPDATE claims SET is_current = false WHERE id = $1")
        .bind(stale)
        .execute(&pool)
        .await
        .expect("retire (privileged)");

    let err = retract_claim(
        &server,
        &viewer(&pool, rd).await,
        params(x, y),
        Some(&human(rd, &["claims:write"])),
    )
    .await
    .expect_err("a reader is refused");
    let data = err.data.as_ref().unwrap_or_else(|| panic!("{err:?}"));
    assert_eq!(data["error"], "not_owner", "{err:?}");
    assert_eq!(data["rule"], "not_claim_writer", "{err:?}");
    assert_eq!(record(&pool, x).await, (true, None, None, None, None));

    let err = retract_claim(
        &server,
        &viewer(&pool, wr).await,
        params(x, y),
        Some(&human(wr, &["claims:write"])),
    )
    .await
    .expect_err("a plain owner-group writer may not retract");
    let data = err.data.as_ref().unwrap_or_else(|| panic!("{err:?}"));
    assert_eq!(data["error"], "not_owner", "{err:?}");
    assert_eq!(data["rule"], "not_claim_admin", "{err:?}");
    assert_eq!(record(&pool, x).await, (true, None, None, None, None));
    assert!(retracted_by_edges(&pool, x).await.is_empty());

    let err = retract_claim(
        &server,
        &viewer(&pool, h).await,
        params(x, stale),
        Some(&human(h, &["claims:write"])),
    )
    .await
    .expect_err("a retired retracting claim is refused");
    assert!(err.message.contains("not current"), "{err:?}");
    assert_eq!(record(&pool, x).await, (true, None, None, None, None));
    assert!(retracted_by_edges(&pool, x).await.is_empty());

    let before: i64 = sqlx::query_scalar("SELECT count(*) FROM claims")
        .fetch_one(&pool)
        .await
        .expect("count");
    let r = retract_claim(
        &server,
        &viewer(&pool, h).await,
        params(x, y),
        Some(&human(h, &["claims:write"])),
    )
    .await
    .expect("an owner-group admin retracts at claims:write");
    let body = first_text(&r);
    assert_eq!(body["mode"], "retraction", "{body}");
    assert_eq!(
        record(&pool, x).await,
        (
            false,
            None,
            Some("retraction".to_string()),
            Some(y),
            Some(h)
        )
    );
    assert_eq!(
        record(&pool, y).await,
        (true, None, None, None, None),
        "the retracting claim is untouched"
    );
    let after: i64 = sqlx::query_scalar("SELECT count(*) FROM claims")
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(after, before, "no claim was written");
    let edges = retracted_by_edges(&pool, x).await;
    assert_eq!(edges.len(), 1, "{edges:?}");
    assert_eq!(edges[0].0, y);
    assert_eq!(edges[0].1["retraction"]["tool"], "retract_claim");
    assert_eq!(
        edges[0].1["retraction"]["retracted_by_agent"],
        h.to_string()
    );

    assert_eq!(body["cascade"]["status"], "deferred", "{body}");
    let audit: Uuid = body["cascade"]["audit_event_id"]
        .as_str()
        .and_then(|s| s.parse().ok())
        .expect("the deferral's audit row");
    let (who, cause): (Option<Uuid>, String) =
        sqlx::query_as("SELECT agent_id, details->>'cause' FROM security_events WHERE id = $1")
            .bind(audit)
            .fetch_one(&pool)
            .await
            .expect("the deferral row");
    assert_eq!((who, cause.as_str()), (Some(h), "retraction"));
}

/// The `claims:admin` borrow: a caller that does not write the claim's owning
/// group (here the server agent's) acts on the SERVER agent's stamp, as
/// `supersede_claim` does, and the act's write predicate is that stamp's. The
/// retirement record and the edge still name the CALLER (the borrow lends
/// row-level reach, not attribution: migration 389's setting, read by 398's
/// guard), and so does the deferral, which CX02 binds to the session principal
/// or, on a recorded borrow, to its recorded caller (migration 439). Without
/// `claims:admin` the same caller is refused by name.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claims_admin_borrow_retracts_and_records_the_caller(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let server_agent = server.server_agent_id().await.expect("server agent");
    let server_group = personal_group_of(&pool, server_agent).await;
    let (x, _) = fixture::seed_agent_with_group(&pool, "retract-mcp-author-x").await;
    let (a, _) = fixture::seed_agent_with_group(&pool, "retract-mcp-admin").await;
    let c = claim_of(&pool, x, server_group, "public", "X's finding").await;
    let y = claim_of(&pool, x, server_group, "public", "X's retraction").await;
    let av = viewer(&pool, a).await;

    let err = retract_claim(
        &server,
        &av,
        params(c, y),
        Some(&human(a, &["claims:write"])),
    )
    .await
    .expect_err("without claims:admin the caller is a bystander");
    let data = err.data.as_ref().unwrap_or_else(|| panic!("{err:?}"));
    assert_eq!(data["rule"], "not_claim_writer", "{err:?}");
    assert_eq!(record(&pool, c).await, (true, None, None, None, None));

    let token = human(a, &["claims:write", "claims:admin"]);
    seed_admin_grant(&pool, &token).await;
    let r = retract_claim(&server, &av, params(c, y), Some(&token))
        .await
        .expect("claims:admin admits it on the borrowed stamp");
    let body = first_text(&r);
    assert_eq!(
        record(&pool, c).await,
        (
            false,
            None,
            Some("retraction".to_string()),
            Some(y),
            Some(a)
        ),
        "retired_by is the caller, not the borrowed stamp"
    );
    let edges = retracted_by_edges(&pool, c).await;
    assert_eq!(edges.len(), 1, "{edges:?}");
    assert_eq!(
        edges[0].1["retraction"]["retracted_by_agent"],
        a.to_string()
    );
    let audit: Uuid = body["cascade"]["audit_event_id"]
        .as_str()
        .and_then(|s| s.parse().ok())
        .expect("the deferral's audit row");
    let who: Option<Uuid> =
        sqlx::query_scalar("SELECT agent_id FROM security_events WHERE id = $1")
            .bind(audit)
            .fetch_one(&pool)
            .await
            .expect("the deferral row");
    assert_eq!(who, Some(a), "the deferral names the calling admin");
    let lent: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT agent_id, details->>'server_agent_id' FROM security_events \
          WHERE event_type = 'claims.admin_borrow'",
    )
    .fetch_all(&pool)
    .await
    .expect("borrow audit rows");
    assert_eq!(
        lent,
        vec![(a, server_agent.to_string())],
        "calibration: the stamp was borrowed, once"
    );
}

async fn get_claim_as(
    server: &EpiGraphMcpFull,
    pool: &PgPool,
    caller: Uuid,
    claim: Uuid,
) -> serde_json::Value {
    let out = get_claim(
        server,
        &viewer(pool, caller).await,
        GetClaimParams {
            claim_id: claim.to_string(),
            frame_id: None,
            perspective_id: None,
            viewer_lens: None,
        },
    )
    .await
    .expect("get_claim");
    first_text(&out)
}

/// `get_claim` reads a retraction back: `is_current = false` and a
/// `retirement` whose `kind` is `retraction` and whose `retired_into` is the
/// retracting claim (the item's done condition). A public claim retracted by a
/// claim private to its author's group still answers every reader with the
/// kind, but names the retracting claim only to a reader of it: the outsider's
/// answer carries no trace of its id. A current claim carries no `retirement`.
#[sqlx::test(migrations = "../../migrations")]
async fn get_claim_shows_the_retraction_and_names_the_retracting_claim_only_to_its_readers(
    pool: PgPool,
) {
    let server = app_role_server(&pool).await;
    let (h, hg) = fixture::seed_agent_with_group(&pool, "retract-read-author").await;
    let (o, _) = fixture::seed_agent_with_group(&pool, "retract-read-outsider").await;
    let x = claim_of(&pool, h, hg, "public", "the finding").await;
    let y = claim_of(&pool, h, hg, "group", "the group's retraction").await;

    let before = get_claim_as(&server, &pool, h, x).await;
    assert!(before.get("retirement").is_none(), "{before}");

    retract_claim(
        &server,
        &viewer(&pool, h).await,
        params(x, y),
        Some(&human(h, &["claims:write"])),
    )
    .await
    .expect("the author, an admin of its own group, retracts");

    let author = get_claim_as(&server, &pool, h, x).await;
    assert_eq!(author["is_current"], false, "{author}");
    assert!(author["supersedes"].is_null(), "{author}");
    assert_eq!(author["retirement"]["kind"], "retraction", "{author}");
    assert_eq!(
        author["retirement"]["retired_into"],
        y.to_string(),
        "{author}"
    );
    assert!(author["retirement"]["retired_at"].is_string(), "{author}");

    let outsider = get_claim_as(&server, &pool, o, x).await;
    assert_eq!(outsider["is_current"], false, "{outsider}");
    assert_eq!(outsider["retirement"]["kind"], "retraction", "{outsider}");
    assert!(
        outsider["retirement"].get("retired_into").is_none(),
        "{outsider}"
    );
    assert!(
        !outsider.to_string().contains(&y.to_string()),
        "the outsider's answer names the private retracting claim: {outsider}"
    );

    let current = get_claim_as(&server, &pool, h, y).await;
    assert!(current.get("retirement").is_none(), "{current}");
}
