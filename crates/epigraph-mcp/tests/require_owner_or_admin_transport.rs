//! Transport parity for the claim-control gate on the no-`AuthContext`
//! (stdio) transport, on the APPLICATION ROLE.
//!
//! These call the gated tools themselves (`supersede_claim`,
//! `mark_duplicate`, `resolve_backlog_item`) so the REAL gate runs.
//! `tools::supersede`'s in-module `mod tests` deliberately does not: it has no
//! pool, so anything asserting the gate's actual behavior belongs here.
//!
//! ## What is under test
//!
//! Since ownership P1 (backlog 2e2c3ec3, "teams own, writers get credit") the
//! gate asks one question on both transports: does the caller's agent control
//! the group that OWNS the claim (a live writer; an admin to retract), or,
//! over HTTP only, does it hold `claims:admin`? Over stdio the caller is the
//! server's own agent. How the signer was chosen (declared with
//! `--agent-key` / `--agent-model`, `select_signer` rungs 1-3, or a fresh
//! per-process keypair, rung 4) is no longer an arm:
//!
//! * before P1 a declared signer was compared with the claim's AUTHOR and a
//!   generated one was ADMITTED on every claim (its owner-equality check was
//!   undecidable). The admission was the remedy for a production refusal
//!   ("caller agent ... cannot retire it (no AuthContext on this transport)")
//!   whose remedy was unreachable from stdio;
//! * now both are refused a claim whose owning group their agent does not
//!   write, by the coded `not_claim_writer` refusal, and admitted on a claim
//!   whose owning group it writes, whoever authored it. The cross-agent work
//!   the old arm unblocked is reached by membership of the owning group.
//!
//! Both of the server's pools are downgraded to `epigraph_app`, so the gate
//! and row security both decide as in production (a `BYPASSRLS` session
//! bypasses row security).

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_mcp::errors::McpError;
use epigraph_mcp::server::EpiGraphMcpFull;
use epigraph_mcp::tools::claims::resolve_backlog_item;
use epigraph_mcp::tools::supersede::{mark_duplicate, supersede_claim};
use epigraph_mcp::types::{MarkDuplicateParams, ResolveBacklogItemParams, SupersedeClaimParams};
use sqlx::PgPool;
use uuid::Uuid;

mod common;
use common::{build_scoped_test_server, build_scoped_test_server_generated_signer};

/// A server on the application role, with a GENERATED signer or a declared
/// one, and its agent.
async fn app_role_server(pool: &PgPool, generated: bool) -> (EpiGraphMcpFull, Uuid) {
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(pool)
            .await
            .expect("read epigraph_app");
    assert!(
        !bypassrls,
        "epigraph_app holds BYPASSRLS: every refusal here is vacuous"
    );
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let plain = fixture::downgraded_pool(pool, "epigraph_app").await;
    let server = if generated {
        build_scoped_test_server_generated_signer(plain, scoped)
    } else {
        build_scoped_test_server(plain, scoped)
    };
    let agent = server.server_agent_id().await.expect("server agent");
    (server, agent)
}

async fn server_viewer(pool: &PgPool, agent: Uuid) -> Viewer {
    Viewer::resolve(pool, agent).await.expect("server viewer")
}

/// `err` is the gate's coded `not_claim_writer` refusal, for one of `claims`.
fn assert_not_claim_writer(err: &McpError, claims: &[Uuid], who: &str) {
    let data = err
        .data
        .as_ref()
        .unwrap_or_else(|| panic!("{who}: a coded refusal carries data: {err:?}"));
    assert_eq!(data["error"], "not_owner", "{who}: {err:?}");
    assert_eq!(data["rule"], "not_claim_writer", "{who}: {err:?}");
    assert!(
        claims.iter().any(|c| data["claim_id"] == c.to_string()),
        "{who}: the refusal names the claim: {err:?}"
    );
}

async fn is_current(pool: &PgPool, claim: Uuid) -> bool {
    sqlx::query_scalar("SELECT is_current FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("is_current")
}

async fn labels(pool: &PgPool, claim: Uuid) -> Vec<String> {
    sqlx::query_scalar("SELECT labels FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("labels")
}

/// A PUBLIC claim authored by `author`, owned by `group`, with `labels`.
async fn claim_in(pool: &PgPool, author: Uuid, group: Uuid, labels: &[&str]) -> Uuid {
    let id = Uuid::new_v4();
    let hash: Vec<u8> = id.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id, labels) \
         VALUES ($1, $2, $3, 0.5, $4, true, 'public', $5, $6)",
    )
    .bind(id)
    .bind(format!("transport claim {id}"))
    .bind(&hash)
    .bind(author)
    .bind(group)
    .bind(labels.iter().map(|s| (*s).to_string()).collect::<Vec<_>>())
    .execute(pool)
    .await
    .expect("seed claim");
    id
}

/// A stranger and its personal group, which no server here writes.
async fn stranger(pool: &PgPool) -> (Uuid, Uuid) {
    fixture::seed_agent_with_group(pool, &format!("rooa-stranger-{}", Uuid::new_v4())).await
}

/// The generated (rung-4) signer is refused all three gated retirement verbs
/// on claims whose owning group its agent does not write, each by the coded
/// refusal and with nothing written. Before P1 this file pinned the opposite
/// (`generated_signer_permits_cross_agent_{supersede,mark_duplicate,
/// backlog_retirement}_without_auth`): the undeclared-signer arm admitted
/// them. Each verb is asserted separately because each reaches the gate from
/// its own call site.
#[sqlx::test(migrations = "../../migrations")]
async fn a_generated_signer_is_refused_every_claim_act_outside_its_groups(pool: PgPool) {
    let (server, me) = app_role_server(&pool, true).await;
    let viewer = server_viewer(&pool, me).await;
    let (author, group) = stranger(&pool).await;

    let c = claim_in(&pool, author, group, &[]).await;
    let err = supersede_claim(
        &server,
        &viewer,
        SupersedeClaimParams {
            claim_id: c.to_string(),
            content: "must not be written".to_string(),
            truth_value: 0.7,
            reason: "should be refused".to_string(),
            cause: None,
        },
        None,
    )
    .await
    .expect_err("supersede outside the server's groups");
    assert_not_claim_writer(&err, &[c], "supersede");
    assert!(is_current(&pool, c).await, "the refused supersede wrote");

    let duplicate = claim_in(&pool, author, group, &[]).await;
    let canonical = claim_in(&pool, author, group, &[]).await;
    let err = mark_duplicate(
        &server,
        &viewer,
        MarkDuplicateParams {
            claim_id: duplicate.to_string(),
            canonical_id: canonical.to_string(),
            reason: Some("cross-group dedup from a stdio agent".to_string()),
        },
        None,
    )
    .await
    .expect_err("mark_duplicate outside the server's groups");
    assert_not_claim_writer(&err, &[duplicate, canonical], "mark_duplicate");
    assert!(is_current(&pool, duplicate).await, "the refused mark wrote");

    let item = claim_in(&pool, author, group, &["backlog"]).await;
    let err = resolve_backlog_item(
        &server,
        &viewer,
        ResolveBacklogItemParams {
            original_id: item.to_string(),
            resolution_content: "must not be written".to_string(),
            methodology: None,
            basis_claim_ids: Vec::new(),
        },
        None,
    )
    .await
    .expect_err("resolve_backlog_item outside the server's groups");
    assert_not_claim_writer(&err, &[item], "resolve_backlog_item");
    assert_eq!(labels(&pool, item).await, vec!["backlog".to_string()]);
}

/// Ownership P3 (backlog 3d02368f; the actor record of 73085534) on the
/// no-`AuthContext` (stdio) arm: the act runs as this server's write identity,
/// so the successor is CREDITED to that agent and that agent is its one
/// `AUTHORED` edge (the #600 properties). The server's agent writes the
/// claim's owning group and did not author the claim (ownership P1), so the
/// predecessor keeps its own author.
///
/// The server's write identity is now an identity credited with a claim, and
/// it must keep its exclusion from the legacy signer re-own (430's arm (d),
/// which no longer reads credit): given an attested signing row and a signed
/// legacy world edge, the re-own leaves that edge world-owned. (Mutation: 253's
/// arm (d), which excluded a signing-key holder only while it was credited
/// with NO claim, re-owns the edge to the server agent's group.)
///
/// Red at the pre-P3 contract: the successor kept the predecessor's author.
#[sqlx::test(migrations = "../../migrations")]
async fn a_stdio_supersede_is_credited_to_the_servers_write_identity(pool: PgPool) {
    let (server, server_agent) = app_role_server(&pool, true).await;
    let (foreign_agent, _) = fixture::seed_agent_with_group(&pool, "rooa-actor-author").await;
    // Another agent's claim in a group the server's agent WRITES: a writer of
    // the owning group, not the author, supersedes it.
    let foreign_claim = claim_in(
        &pool,
        foreign_agent,
        common::personal_group_of(&pool, server_agent).await,
        &[],
    )
    .await;

    let r = supersede_claim(
        &server,
        &server_viewer(&pool, server_agent).await,
        SupersedeClaimParams {
            claim_id: foreign_claim.to_string(),
            content: "a replacement written over stdio".to_string(),
            truth_value: 0.7,
            reason: "stdio actor record".to_string(),
            cause: None,
        },
        None,
    )
    .await
    .expect("the stdio supersede lands");
    let new = common::parse_uuid_field(&common::first_text(&r), "new_claim_id");
    assert_ne!(server_agent, foreign_agent, "CALIBRATION: distinct agents");

    let author: Uuid = sqlx::query_scalar("SELECT agent_id FROM claims WHERE id = $1")
        .bind(new)
        .fetch_one(&pool)
        .await
        .expect("the successor");
    assert_eq!(
        author, server_agent,
        "the successor is credited to the server's write identity"
    );
    let predecessor: Uuid = sqlx::query_scalar("SELECT agent_id FROM claims WHERE id = $1")
        .bind(foreign_claim)
        .fetch_one(&pool)
        .await
        .expect("the predecessor");
    assert_eq!(
        predecessor, foreign_agent,
        "the predecessor keeps its author"
    );
    let authored: Vec<(Uuid, String, serde_json::Value)> = sqlx::query_as(
        "SELECT source_id, source_type, COALESCE(properties, '{}'::jsonb) FROM edges \
          WHERE relationship = 'AUTHORED' AND target_id = $1 AND target_type = 'claim'",
    )
    .bind(new)
    .fetch_all(&pool)
    .await
    .expect("read AUTHORED edges");
    assert_eq!(
        authored,
        vec![(
            server_agent,
            "agent".to_string(),
            serde_json::json!({"tool": "supersede_claim", "was_created": true, "supersede_act": "supersede_claim"}),
        )],
        "the server's write identity performed the act and is recorded"
    );

    // The credited server identity keeps its legacy re-own exclusion.
    sqlx::query(
        "INSERT INTO agent_keys (agent_id, public_key, key_type, status) \
         VALUES ($1, decode(repeat('c7', 32), 'hex'), 'signing', 'active')",
    )
    .bind(server_agent)
    .execute(&pool)
    .await
    .expect("an attested signing row (privileged)");
    let a = fixture::seed_public_claim(&pool, foreign_agent, "a legacy edge's source").await;
    let b = fixture::seed_public_claim(&pool, foreign_agent, "a legacy edge's target").await;
    let edge = fixture::seed_edge(&pool, a, b).await;
    sqlx::query(
        "UPDATE edges SET signature = decode(repeat('ab', 64), 'hex'), signer_id = $2 \
          WHERE id = $1",
    )
    .bind(edge)
    .bind(server_agent)
    .execute(&pool)
    .await
    .expect("the server signs the legacy edge (privileged)");
    let owner_of_edge = |pool: PgPool| async move {
        sqlx::query_as::<_, (Uuid, Option<Uuid>)>(
            "SELECT owner_group_id, writer_group_id FROM edges WHERE id = $1",
        )
        .bind(edge)
        .fetch_one(&pool)
        .await
        .expect("edge")
    };
    assert_eq!(
        owner_of_edge(pool.clone()).await,
        (Uuid::nil(), None),
        "CALIBRATION: a legacy-shaped world edge with no recorded writer"
    );
    let _reowned: i64 = fixture::as_role(&pool, "epigraph_maintenance", |mut conn| async move {
        sqlx::query(
            "SELECT set_config('epigraph.group_ids', '', false), \
                    set_config('epigraph.writable_group_ids', '', false), \
                    set_config('epigraph.principal_id', '', false)",
        )
        .execute(&mut *conn)
        .await
        .expect("an unstamped maintenance session");
        let n: i64 = sqlx::query_scalar(
            "SELECT public.epigraph_reown_legacy_edges_to_signer(100, ARRAY[]::uuid[])",
        )
        .fetch_one(&mut *conn)
        .await
        .expect("the legacy signer re-own");
        (conn, n)
    })
    .await;
    assert_eq!(
        owner_of_edge(pool.clone()).await,
        (Uuid::nil(), None),
        "a credited server signer stays excluded from the legacy re-own"
    );
}

/// A DECLARED signer is refused the same way: a claim whose owning group its
/// agent does not write. Before P1 the refusal was the author comparison's
/// ("declared signer identity").
#[sqlx::test(migrations = "../../migrations")]
async fn declared_signer_still_denies_cross_agent_supersede_without_auth(pool: PgPool) {
    let (server, me) = app_role_server(&pool, false).await;
    let (author, group) = stranger(&pool).await;
    let c = claim_in(&pool, author, group, &[]).await;

    let err = supersede_claim(
        &server,
        &server_viewer(&pool, me).await,
        SupersedeClaimParams {
            claim_id: c.to_string(),
            content: "must not be written".to_string(),
            truth_value: 0.7,
            reason: "should be refused".to_string(),
            cause: None,
        },
        None,
    )
    .await
    .expect_err("a declared signer must not supersede a foreign group's claim");
    assert_not_claim_writer(&err, &[c], "declared signer");
    assert!(is_current(&pool, c).await, "the refused supersede wrote");
}

/// A generated-signer server does not relax the AUTHENTICATED path: an HTTP
/// caller outside the claim's owning group, without `claims:admin`, is refused
/// by the coded refusal, which names the scope that would admit it.
#[sqlx::test(migrations = "../../migrations")]
async fn generated_signer_does_not_relax_the_authenticated_path(pool: PgPool) {
    let (server, _) = app_role_server(&pool, true).await;
    let (author, group) = stranger(&pool).await;
    let c = claim_in(&pool, author, group, &[]).await;
    // A REAL agent principal (batch H-b, D1): a token with no `agent_id` is
    // refused before the gate, which would not test the gate at all.
    let (_caller, auth, caller_viewer) = common::seed_caller(&pool, &["claims:write"]).await;

    let err = supersede_claim(
        &server,
        &caller_viewer,
        SupersedeClaimParams {
            claim_id: c.to_string(),
            content: "must not be written".to_string(),
            truth_value: 0.7,
            reason: "should be refused".to_string(),
            cause: None,
        },
        Some(&auth),
    )
    .await
    .expect_err("an authenticated caller outside the owning group must be denied");
    assert_not_claim_writer(&err, &[c], "HTTP caller");
    assert!(
        err.message.contains("claims:admin"),
        "the authenticated denial must keep citing the scope it needs: {:?}",
        err.message
    );
    assert!(is_current(&pool, c).await, "the refused supersede wrote");
}
