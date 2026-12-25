//! Batch OA1 (operator decision D1): `supersede_claim` and `mark_duplicate` at
//! `claims:write`, on the APPLICATION ROLE, for a HUMAN caller that is not the
//! MCP server's own agent.
//!
//! Before OA1 both tools were mapped to `claims:admin`, a scope no registration
//! path grants to a human client, so a human could not retire even their own
//! claim over OAuth. D1 says the act is the caller's own write and only the
//! cascade is administrative; these tests pin that split end to end:
//!
//! * a member of the claim's owner group (here the author, who administers its
//!   own personal group: the MEMBERSHIP admits it, never the authorship)
//!   retires the claim with `claims:write` (the act lands on a
//!   transaction stamped with the CALLER's authority, the cascade defers with a
//!   `cascade.deferred` row naming the caller, and the replay applies it on the
//!   maintenance connection);
//! * a writer of the claim's owning group may do the same;
//! * authorship alone is not write authority: an author whose membership in
//!   the owning group was revoked, or who is only a reader there, is refused
//!   by name on both tools, and the act never borrows the MCP server agent's
//!   stamp for it;
//! * a bystander with `claims:write` is refused by name on a claim it can read,
//!   and on a claim it cannot read gets exactly the answer a random id gets
//!   (duplicate and canonical alike);
//! * `claims:admin` admits a claim the caller neither wrote nor writes.
//!
//! Both of the server's pools are downgraded to `epigraph_app` (see
//! `writer_owned_attach_app_role.rs` for why a superuser pool proves nothing
//! here). Seeding and `Viewer::resolve` run on the superuser pool.

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;
use common::*;

use epigraph_auth::{AuthContext, ClientType};
use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_mcp::server::EpiGraphMcpFull;
use epigraph_mcp::tools::supersede::{mark_duplicate, supersede_claim};
use epigraph_mcp::types::{MarkDuplicateParams, SupersedeClaimParams};
use sqlx::PgPool;
use uuid::Uuid;

async fn app_role_server(pool: &PgPool) -> (EpiGraphMcpFull, Uuid) {
    let (server, agent) = unregistered_app_role_server(pool).await;
    assert!(
        register_mcp_server_agent(pool, agent).await,
        "the operator registers the server agent, which every claims:admin borrow records on"
    );
    (server, agent)
}

/// [`app_role_server`] before an operator has registered its agent as the
/// 'mcp-server' system agent: every `claims:admin` borrow on it is refused.
async fn unregistered_app_role_server(pool: &PgPool) -> (EpiGraphMcpFull, Uuid) {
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
    (server, agent)
}

/// The token a human's OAuth client presents: its graph agent is `agent`, and
/// its login principal (`owner_id`) is NOT that agent, so the pre-OA1
/// token-owner rule cannot be what admits it.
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

/// A claim authored by `agent`, owned by `group`, with `visibility`.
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

async fn edge_between(pool: &PgPool, source: Uuid, target: Uuid) -> Uuid {
    let e = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO edges (id, source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, $2, 'claim', $3, 'claim', 'supports')",
    )
    .bind(e)
    .bind(source)
    .bind(target)
    .execute(pool)
    .await
    .expect("seed edge");
    e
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

async fn revoke(pool: &PgPool, group: Uuid, agent: Uuid) {
    let n = sqlx::query(
        "UPDATE group_memberships SET revoked_at = now() WHERE group_id = $1 AND agent_id = $2",
    )
    .bind(group)
    .bind(agent)
    .execute(pool)
    .await
    .expect("revoke")
    .rows_affected();
    assert_eq!(n, 1, "exactly one membership revoked");
}

async fn is_current(pool: &PgPool, claim: Uuid) -> bool {
    sqlx::query_scalar("SELECT is_current FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("is_current")
}

async fn successors(pool: &PgPool, claim: Uuid) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM claims WHERE supersedes = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("successors")
}

async fn edge_target(pool: &PgPool, edge: Uuid) -> Uuid {
    sqlx::query_scalar("SELECT target_id FROM edges WHERE id = $1")
        .bind(edge)
        .fetch_one(pool)
        .await
        .expect("edge")
}

/// How many `cascade.deferred` rows exist.
async fn cascade_deferrals(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM security_events WHERE event_type = 'cascade.deferred'")
        .fetch_one(pool)
        .await
        .expect("count")
}

/// The `cascade.deferred` row a result names: `(agent_id, cause)`.
async fn deferral(pool: &PgPool, body: &serde_json::Value) -> (Option<Uuid>, String) {
    assert_eq!(body["cascade"]["status"], "deferred", "{body}");
    let id: Uuid = body["cascade"]["audit_event_id"]
        .as_str()
        .and_then(|s| s.parse().ok())
        .expect("the deferral carries its audit row id");
    let (et, who, cause): (String, Option<Uuid>, String) = sqlx::query_as(
        "SELECT event_type::text, agent_id, details->>'cause' FROM security_events WHERE id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .expect("the deferral row");
    assert_eq!(et, "cascade.deferred");
    (who, cause)
}

/// Every `claims.admin_borrow` audit row, `(claim, caller, server agent)`,
/// ordered by claim.
async fn borrows(pool: &PgPool) -> Vec<(Uuid, Uuid, Uuid)> {
    sqlx::query_as(
        "SELECT (details->>'claim_id')::uuid, agent_id, (details->>'server_agent_id')::uuid \
           FROM security_events WHERE event_type = 'claims.admin_borrow' ORDER BY 1",
    )
    .fetch_all(pool)
    .await
    .expect("borrow audit rows")
}

/// The `marked_by` of the identity edge from `dup` to `canonical`.
async fn marked_by(pool: &PgPool, dup: Uuid, canonical: Uuid) -> serde_json::Value {
    sqlx::query_scalar(
        "SELECT properties->'dedup'->'marked_by' FROM edges \
          WHERE source_id = $1 AND target_id = $2 AND relationship = 'same_as' \
            AND valid_to IS NULL",
    )
    .bind(dup)
    .bind(canonical)
    .fetch_one(pool)
    .await
    .expect("identity edge")
}

async fn replay_now(pool: &PgPool, label: &str) -> epigraph_engine::admin_cascade::ReplayReport {
    let url = fixture::database_url_for(pool).await;
    let maintenance = fixture::downgraded_pool(pool, "epigraph_maintenance").await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("ScopedPool")
            .with_maintenance_pool(maintenance);
    let mut session = scoped
        .maintenance_session(epigraph_db::visibility::SystemReason::BeliefRecomputation)
        .await
        .expect("maintenance session");
    session
        .assert_privileged()
        .await
        .expect("the replay's connection is privileged");
    let (conn, admin_viewer) = session.split();
    epigraph_engine::admin_cascade::replay_deferred(
        conn,
        admin_viewer,
        label,
        50,
        epigraph_engine::admin_cascade::DEFAULT_MAX_FAILURES,
    )
    .await
    .expect("replay")
}

fn supersede_params(claim: Uuid) -> SupersedeClaimParams {
    SupersedeClaimParams {
        claim_id: claim.to_string(),
        content: format!("a correction of {claim}"),
        truth_value: 0.6,
        reason: "oa1 test".to_string(),
        cause: None,
    }
}

fn dedup_params(dup: Uuid, canonical: Uuid) -> MarkDuplicateParams {
    MarkDuplicateParams {
        claim_id: dup.to_string(),
        canonical_id: canonical.to_string(),
        reason: None,
    }
}

/// The claims:write scope is what the tool map asks, and the per-claim rule is
/// what admits the author: the scope check is asserted on the same token the
/// tool is then driven with.
fn assert_scope_admits(auth: &AuthContext, tool: &str) {
    EpiGraphMcpFull::enforce_tool_scope(Some(auth), tool)
        .unwrap_or_else(|e| panic!("{tool} must be reachable at claims:write: {e:?}"));
}

/// The named refusal: `data.error = not_owner`, `data.rule = not_claim_writer`.
fn assert_not_claim_writer(err: &epigraph_mcp::errors::McpError, claim: Uuid) {
    let data = err.data.as_ref().unwrap_or_else(|| panic!("{err:?}"));
    assert_eq!(data["error"], "not_owner", "{err:?}");
    assert_eq!(data["rule"], "not_claim_writer", "{err:?}");
    assert_eq!(data["claim_id"], claim.to_string(), "{err:?}");
}

/// The answer for `hidden` and for a random id, with each id replaced by a
/// placeholder: they must be identical, or the refusal is an existence oracle.
fn assert_same_as_missing(
    hidden: &epigraph_mcp::errors::McpError,
    hidden_id: Uuid,
    missing: &epigraph_mcp::errors::McpError,
    missing_id: Uuid,
) {
    let h = hidden.message.replace(&hidden_id.to_string(), "<id>");
    let m = missing.message.replace(&missing_id.to_string(), "<id>");
    assert_eq!(h, m, "hidden={hidden:?} missing={missing:?}");
    assert_eq!(
        hidden.code, missing.code,
        "hidden={hidden:?} missing={missing:?}"
    );
    assert_eq!(
        hidden.data, missing.data,
        "hidden={hidden:?} missing={missing:?}"
    );
    assert!(h.contains("not found"), "{h}");
}

// ─────────────────────────────────────────────────────────────────────────────
// The author, as a member of its own claim's owner group
// ─────────────────────────────────────────────────────────────────────────────

/// The author supersedes its own claim with `claims:write` alone, admitted as
/// an admin of the claim's owner group (its personal group; authorship alone
/// grants nothing, see `an_author_who_no_longer_writes_the_owning_group_is_refused`):
/// the act lands
/// under the CALLER's stamp (the deferral row names the human, not the server
/// agent), the cascade defers, and the replay moves another writer's edge onto
/// the replacement.
#[sqlx::test(migrations = "../../migrations")]
async fn the_author_supersedes_its_own_claim_with_claims_write(pool: PgPool) {
    let (server, server_agent) = app_role_server(&pool).await;
    let (h, hg) = fixture::seed_agent_with_group(&pool, "oa1-human").await;
    let (x, xg) = fixture::seed_agent_with_group(&pool, "oa1-writer-x").await;
    let old = claim_of(&pool, h, hg, "public", "the human's claim").await;
    let xc = claim_of(&pool, x, xg, "public", "X cites the human's claim").await;
    let incoming = edge_between(&pool, xc, old).await;
    let auth = human(h, &["claims:read", "claims:write"]);
    assert_scope_admits(&auth, "supersede_claim");

    let r = supersede_claim(
        &server,
        &viewer(&pool, h).await,
        supersede_params(old),
        Some(&auth),
    )
    .await
    .expect("the author's supersede lands at claims:write");
    let body = first_text(&r);
    let new: Uuid = parse_uuid_field(&body, "new_claim_id");
    assert!(!is_current(&pool, old).await, "the act retired the claim");
    let (supersedes, new_owner): (Option<Uuid>, Uuid) =
        sqlx::query_as("SELECT supersedes, owner_group_id FROM claims WHERE id = $1")
            .bind(new)
            .fetch_one(&pool)
            .await
            .expect("replacement");
    assert_eq!(supersedes, Some(old));
    assert_eq!(new_owner, hg, "the replacement inherits the claim's owner");

    let (who, cause) = deferral(&pool, &body).await;
    assert_eq!(cause, "supersede");
    assert_eq!(
        who,
        Some(h),
        "the act was stamped with the CALLER's authority, not the server agent {server_agent}'s"
    );
    assert_eq!(
        edge_target(&pool, incoming).await,
        old,
        "the deferred cascade has not run yet"
    );

    let report = replay_now(&pool, "oa1-supersede").await;
    assert_eq!((report.applied, report.failed), (1, 0), "{report:?}");
    assert_eq!(
        edge_target(&pool, incoming).await,
        new,
        "the replay moved another writer's edge onto the replacement with admin authority"
    );
}

/// The author marks its own claim a duplicate of another claim it writes, with
/// `claims:write` alone, admitted as an admin of both claims' owner group (its
/// personal group), not as their author; the replay re-points another writer's
/// edge onto the canonical.
#[sqlx::test(migrations = "../../migrations")]
async fn the_author_dedups_its_own_claim_with_claims_write(pool: PgPool) {
    let (server, _) = app_role_server(&pool).await;
    let (h, hg) = fixture::seed_agent_with_group(&pool, "oa1-human").await;
    let (x, xg) = fixture::seed_agent_with_group(&pool, "oa1-writer-x").await;
    let dup = claim_of(&pool, h, hg, "public", "the human's duplicate").await;
    let canonical = claim_of(&pool, h, hg, "public", "the human's canonical").await;
    let xc = claim_of(&pool, x, xg, "public", "X cites the duplicate").await;
    let incoming = edge_between(&pool, xc, dup).await;
    let auth = human(h, &["claims:read", "claims:write"]);
    assert_scope_admits(&auth, "mark_duplicate");

    let r = mark_duplicate(
        &server,
        &viewer(&pool, h).await,
        dedup_params(dup, canonical),
        Some(&auth),
    )
    .await
    .expect("the author's dedup lands at claims:write");
    let body = first_text(&r);
    let (current, supersedes): (bool, Option<Uuid>) =
        sqlx::query_as("SELECT is_current, supersedes FROM claims WHERE id = $1")
            .bind(dup)
            .fetch_one(&pool)
            .await
            .expect("dup");
    assert!(!current);
    assert_eq!(supersedes, Some(canonical));
    let (who, cause) = deferral(&pool, &body).await;
    assert_eq!((who, cause.as_str()), (Some(h), "dedup"));

    let report = replay_now(&pool, "oa1-dedup").await;
    assert_eq!((report.applied, report.failed), (1, 0), "{report:?}");
    assert_eq!(edge_target(&pool, incoming).await, canonical);
}

/// The canonical is a target claim too (brief (a)): the cascade re-points other
/// writers' edges and BBAs onto it with administrative authority, so at
/// `claims:write` the caller must write the canonical's owning group as well.
/// A readable public canonical in another writer's group is refused BY NAME,
/// the refusal naming the canonical, nothing written and no cascade recorded;
/// `claims:admin` admits the same dedup.
#[sqlx::test(migrations = "../../migrations")]
async fn a_canonical_the_caller_cannot_write_is_refused_at_claims_write(pool: PgPool) {
    let (server, _) = app_role_server(&pool).await;
    let (h, hg) = fixture::seed_agent_with_group(&pool, "oa1-human").await;
    let (x, xg) = fixture::seed_agent_with_group(&pool, "oa1-writer-x").await;
    let dup = claim_of(&pool, h, hg, "public", "the human's duplicate").await;
    let theirs = claim_of(&pool, x, xg, "public", "X's attractive canonical").await;
    let hv = viewer(&pool, h).await;

    let err = mark_duplicate(
        &server,
        &hv,
        dedup_params(dup, theirs),
        Some(&human(h, &["claims:read", "claims:write"])),
    )
    .await
    .expect_err("a canonical the caller cannot write is refused at claims:write");
    assert_not_claim_writer(&err, theirs);
    assert!(is_current(&pool, dup).await, "nothing was written");
    let deferrals: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM security_events WHERE event_type = 'cascade.deferred'",
    )
    .fetch_one(&pool)
    .await
    .expect("count");
    assert_eq!(deferrals, 0, "a refused act records no cascade");

    let r = mark_duplicate(
        &server,
        &hv,
        dedup_params(dup, theirs),
        Some(&human(h, &["claims:write", "claims:admin"])),
    )
    .await
    .expect("claims:admin admits any readable canonical");
    let (who, cause) = deferral(&pool, &first_text(&r)).await;
    assert_eq!((who, cause.as_str()), (Some(h), "dedup"));
    let supersedes: Option<Uuid> =
        sqlx::query_scalar("SELECT supersedes FROM claims WHERE id = $1")
            .bind(dup)
            .fetch_one(&pool)
            .await
            .expect("dup");
    assert_eq!(supersedes, Some(theirs));
}

/// Authorship is not write authority. The human wrote the claim while a
/// `writer` of the server agent's group, then that membership was REVOKED; a
/// second author is only a `reader` there. Neither writes the owning group, so
/// both are refused by name on both tools, nothing is written, no cascade is
/// recorded, and in particular the act does not run on the MCP server agent's
/// stamp (which CAN write that group: before this rule a `claims:write` author
/// retired and rewrote the group's claim through it).
///
/// Each author's dedup names a canonical in THAT author's own personal group,
/// which the author writes, so the canonical check admits it and the
/// duplicate alone decides. (A canonical the author cannot write would be
/// refused first, naming the canonical, and the duplicate's gate would never
/// be reached.)
#[sqlx::test(migrations = "../../migrations")]
async fn an_author_who_no_longer_writes_the_owning_group_is_refused(pool: PgPool) {
    let (server, server_agent) = app_role_server(&pool).await;
    let server_group = personal_group_of(&pool, server_agent).await;
    let (revoked, revoked_g) = fixture::seed_agent_with_group(&pool, "oa1-revoked-author").await;
    let (reader, rg) = fixture::seed_agent_with_group(&pool, "oa1-reader-author").await;
    add_member(&pool, server_group, revoked, "writer").await;
    add_member(&pool, server_group, reader, "reader").await;
    let by_revoked = claim_of(
        &pool,
        revoked,
        server_group,
        "public",
        "written while a member",
    )
    .await;
    let by_reader = claim_of(
        &pool,
        reader,
        server_group,
        "group",
        "group-private, author only reads",
    )
    .await;
    let revoked_own = claim_of(
        &pool,
        revoked,
        revoked_g,
        "public",
        "the revoked author's own claim",
    )
    .await;
    let reader_own = claim_of(&pool, reader, rg, "public", "the reader's own claim").await;
    revoke(&pool, server_group, revoked).await;

    for (author, own_group, c, canonical) in [
        (revoked, revoked_g, by_revoked, revoked_own),
        (reader, rg, by_reader, reader_own),
    ] {
        let v = viewer(&pool, author).await;
        assert!(
            !v.writable_groups().contains(&server_group),
            "fixture: the author does not write the owning group"
        );
        assert!(
            v.writable_groups().contains(&own_group),
            "fixture: the author writes the canonical's group"
        );
        let auth = human(author, &["claims:read", "claims:write"]);

        let mut p = supersede_params(c);
        p.content = "content the author may not write into this group".to_string();
        let err = supersede_claim(&server, &v, p, Some(&auth))
            .await
            .expect_err("an author without write authority may not supersede");
        assert_not_claim_writer(&err, c);

        // The canonical is the author's OWN claim, in a group it writes, so
        // the canonical check admits it and only the duplicate decides: the
        // refusal must name the duplicate `c`, not the canonical.
        let err = mark_duplicate(&server, &v, dedup_params(c, canonical), Some(&auth))
            .await
            .expect_err("an author without write authority may not mark a duplicate");
        assert_not_claim_writer(&err, c);

        assert!(is_current(&pool, c).await, "nothing was written");
        assert!(is_current(&pool, canonical).await, "nothing was written");
        assert_eq!(successors(&pool, c).await, 0, "no replacement exists");
    }
    let deferrals: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM security_events WHERE event_type = 'cascade.deferred'",
    )
    .fetch_one(&pool)
    .await
    .expect("count");
    assert_eq!(deferrals, 0, "a refused act records no cascade");
}

// ─────────────────────────────────────────────────────────────────────────────
// A writer of the owning group
// ─────────────────────────────────────────────────────────────────────────────

/// A `writer` of the group that owns the claim, who did not author it, may
/// retire it; a `reader` of the same group may not (the arm is write
/// authority, not membership).
#[sqlx::test(migrations = "../../migrations")]
async fn a_writer_of_the_owning_group_may_retire_its_claim_and_a_reader_may_not(pool: PgPool) {
    let (server, _) = app_role_server(&pool).await;
    let (h, hg) = fixture::seed_agent_with_group(&pool, "oa1-human").await;
    let (w, _) = fixture::seed_agent_with_group(&pool, "oa1-group-writer").await;
    let (rd, _) = fixture::seed_agent_with_group(&pool, "oa1-group-reader").await;
    add_member(&pool, hg, w, "writer").await;
    add_member(&pool, hg, rd, "reader").await;
    let c = claim_of(&pool, h, hg, "group", "the group's claim").await;

    let err = supersede_claim(
        &server,
        &viewer(&pool, rd).await,
        supersede_params(c),
        Some(&human(rd, &["claims:write"])),
    )
    .await
    .expect_err("a reader of the owning group may read but not retire");
    assert_not_claim_writer(&err, c);
    assert!(is_current(&pool, c).await);

    let r = supersede_claim(
        &server,
        &viewer(&pool, w).await,
        supersede_params(c),
        Some(&human(w, &["claims:write"])),
    )
    .await
    .expect("a writer of the owning group retires its claim");
    let (who, _) = deferral(&pool, &first_text(&r)).await;
    assert_eq!(who, Some(w), "stamped with the writer's own authority");
    assert!(!is_current(&pool, c).await);
}

/// Every `AUTHORED` edge into `claim`: `(source_id, source_type, properties)`.
async fn authored_into(pool: &PgPool, claim: Uuid) -> Vec<(Uuid, String, serde_json::Value)> {
    sqlx::query_as(
        "SELECT source_id, source_type, COALESCE(properties, '{}'::jsonb) FROM edges \
          WHERE relationship = 'AUTHORED' AND target_id = $1 AND target_type = 'claim' \
          ORDER BY source_id",
    )
    .bind(claim)
    .fetch_all(pool)
    .await
    .expect("read AUTHORED edges")
}

/// `(successor id, its author)` of the supersession `r` reported.
async fn successor_of(pool: &PgPool, r: &rmcp::model::CallToolResult) -> (Uuid, Uuid) {
    let body = first_text(r);
    let new: Uuid = body["new_claim_id"]
        .as_str()
        .and_then(|s| s.parse().ok())
        .expect("new_claim_id");
    let author: Uuid = sqlx::query_scalar("SELECT agent_id FROM claims WHERE id = $1")
        .bind(new)
        .fetch_one(pool)
        .await
        .expect("the successor");
    (new, author)
}

/// Backlog 73085534 over MCP on the application role: a group writer W
/// supersedes the human H's claim. The successor is credited to W (ownership
/// P3: the writer is the author), and W, the agent that performed the act, is
/// recorded by exactly one `AUTHORED` edge to the successor.
#[sqlx::test(migrations = "../../migrations")]
async fn a_writers_supersede_records_the_writer_as_the_successors_author_edge(pool: PgPool) {
    let (server, _) = app_role_server(&pool).await;
    let (h, hg) = fixture::seed_agent_with_group(&pool, "r23-human").await;
    let (w, _) = fixture::seed_agent_with_group(&pool, "r23-group-writer").await;
    add_member(&pool, hg, w, "writer").await;
    let c = claim_of(&pool, h, hg, "group", "the group's claim").await;

    let r = supersede_claim(
        &server,
        &viewer(&pool, w).await,
        supersede_params(c),
        Some(&human(w, &["claims:write"])),
    )
    .await
    .expect("a writer of the owning group retires its claim");
    let (new, author) = successor_of(&pool, &r).await;
    assert_eq!(
        author, w,
        "the successor is credited to its writer W, not H"
    );
    assert_eq!(
        authored_into(&pool, new).await,
        vec![(
            w,
            "agent".to_string(),
            serde_json::json!({"tool": "supersede_claim", "was_created": true, "supersede_act": "supersede_claim"}),
        )],
        "the acting writer is recorded as the successor's AUTHORED edge"
    );
}

/// Backlog 1a54283d (ruling R-85 (a)) over MCP on the application role, with
/// the operator binding ARMED. Human A's live agent X, human B's live agent Y
/// (a writer of A's group, which B writes too), an unlinked legacy identity L,
/// and an unbound agent U holding a `writer` membership of A's group; one
/// claim in A's group by X and one by L. Armed after seeding.
struct ArmedMcp {
    server: EpiGraphMcpFull,
    a: Uuid,
    x: Uuid,
    y: Uuid,
    u: Uuid,
    legacy: Uuid,
    x_claim: Uuid,
    legacy_claim: Uuid,
}

async fn armed_two_humans_over_mcp(pool: &PgPool) -> ArmedMcp {
    let (server, _) = app_role_server(pool).await;
    let (a, ag) = fixture::seed_human_operator(pool, "r85-human-a").await;
    let (b, _) = fixture::seed_human_operator(pool, "r85-human-b").await;
    let (x, _) = fixture::seed_agent_with_group(pool, "r85-a-agent-x").await;
    let (y, _) = fixture::seed_agent_with_group(pool, "r85-b-agent-y").await;
    let (u, _) = fixture::seed_agent_with_group(pool, "r85-unbound-u").await;
    let (legacy, _) = fixture::seed_agent_with_group(pool, "r85-unlinked-legacy").await;
    {
        let mut conn = pool.acquire().await.expect("acquire");
        epigraph_db::AgentRepository::link_operator(&mut conn, x, a)
            .await
            .expect("X's live link");
        epigraph_db::AgentRepository::link_operator(&mut conn, y, b)
            .await
            .expect("Y's live link");
    }
    add_member(pool, ag, b, "writer").await;
    add_member(pool, ag, y, "writer").await;
    add_member(pool, ag, u, "writer").await;
    let x_claim = claim_of(pool, x, ag, "public", "X's claim").await;
    let legacy_claim = claim_of(pool, legacy, ag, "public", "the legacy claim").await;
    arm_for_test(pool).await;
    ArmedMcp {
        server,
        a,
        x,
        y,
        u,
        legacy,
        x_claim,
        legacy_claim,
    }
}

async fn arm_for_test(pool: &PgPool) {
    sqlx::query("INSERT INTO operator_binding_arming DEFAULT VALUES")
        .execute(pool)
        .await
        .expect("arm (the harness stands in for the maintenance role)");
}

/// `caller` supersedes `old` over MCP with `claims:write`.
async fn mcp_supersede(
    pool: &PgPool,
    server: &EpiGraphMcpFull,
    caller: Uuid,
    old: Uuid,
) -> Result<rmcp::model::CallToolResult, epigraph_mcp::errors::McpError> {
    supersede_claim(
        server,
        &viewer(pool, caller).await,
        supersede_params(old),
        Some(&human(caller, &["claims:write"])),
    )
    .await
}

/// The supersede `r` landed: its successor is credited to `caller` (ownership
/// P3: the writer is the author; a borrow credits the caller), its one act
/// edge names `caller`, and `old` is retired and keeps `author`.
async fn assert_landed_for(
    pool: &PgPool,
    r: &rmcp::model::CallToolResult,
    old: Uuid,
    author: Uuid,
    caller: Uuid,
) {
    let (new, credited) = successor_of(pool, r).await;
    assert_eq!(credited, caller, "the successor is credited to the caller");
    let predecessor: Uuid = sqlx::query_scalar("SELECT agent_id FROM claims WHERE id = $1")
        .bind(old)
        .fetch_one(pool)
        .await
        .expect("the predecessor");
    assert_eq!(predecessor, author, "the predecessor keeps its author");
    let actors: Vec<Uuid> = authored_into(pool, new)
        .await
        .into_iter()
        .map(|(source, _, _)| source)
        .collect();
    assert_eq!(actors, vec![caller], "the act edge names the caller");
    assert!(!is_current(pool, old).await, "the predecessor is retired");
}

/// R-85 (a) over MCP, armed: B's agent Y restates A's agent X's claim. It
/// lands; the successor is credited to Y (X keeps its claim) and its act edge
/// names Y.
///
/// Red before migration 185: the database refuses the act (OPL02: X belongs
/// to A, not to Y's human).
#[sqlx::test(migrations = "../../migrations")]
async fn an_armed_supersede_of_another_humans_agent_is_bound_on_the_caller(pool: PgPool) {
    let s = armed_two_humans_over_mcp(&pool).await;
    let r = mcp_supersede(&pool, &s.server, s.y, s.x_claim)
        .await
        .unwrap_or_else(|e| panic!("Y is bound and writes the group: {e:?}"));
    assert_landed_for(&pool, &r, s.x_claim, s.x, s.y).await;
}

/// R-85 (a) over MCP, armed: A's agent X restates the unlinked legacy
/// identity L's claim. It lands; the successor is credited to X (L keeps its
/// claim) and its act edge names X.
///
/// Red before migration 185: the database refuses the act (OPL01: L is bound
/// to no human).
#[sqlx::test(migrations = "../../migrations")]
async fn an_armed_supersede_of_an_unbound_legacy_author_is_bound_on_the_caller(pool: PgPool) {
    let s = armed_two_humans_over_mcp(&pool).await;
    let r = mcp_supersede(&pool, &s.server, s.x, s.legacy_claim)
        .await
        .unwrap_or_else(|e| panic!("X is bound and writes the group: {e:?}"));
    assert_landed_for(&pool, &r, s.legacy_claim, s.legacy, s.x).await;
}

/// R-85 (a) over MCP, armed: the binding is still checked on the CALLER. U
/// holds a `writer` membership of A's group, so the tool's act authority
/// admits it (the refusal is not the named `not_claim_writer` one), but U is
/// bound to no human: the database refuses its supersede of X's claim, and
/// nothing is written. A transport that stamped the act as the predecessor's
/// author, or ran it on a privileged session, would land it.
///
/// CONTROL: once U is linked to A (X's own human), the same supersede lands
/// with the act edge naming U, so the refusal was U's binding and nothing
/// else. The error code the refusal maps to is not pinned here (a separate
/// follow-up).
#[sqlx::test(migrations = "../../migrations")]
async fn an_armed_supersede_by_an_unbound_caller_is_refused_on_the_caller(pool: PgPool) {
    let s = armed_two_humans_over_mcp(&pool).await;
    let err = mcp_supersede(&pool, &s.server, s.u, s.x_claim)
        .await
        .expect_err("an unbound caller may not supersede once armed");
    let rule = err.data.as_ref().map(|d| d["rule"].clone());
    assert_ne!(
        rule,
        Some(serde_json::json!("not_claim_writer")),
        "the act authority admits U; the database refuses: {err:?}"
    );
    assert!(is_current(&pool, s.x_claim).await, "nothing retired");
    assert_eq!(successors(&pool, s.x_claim).await, 0, "no successor");

    {
        let mut conn = pool.acquire().await.expect("acquire");
        epigraph_db::AgentRepository::link_operator(&mut conn, s.u, s.a)
            .await
            .expect("U's live link to A");
    }
    let r = mcp_supersede(&pool, &s.server, s.u, s.x_claim)
        .await
        .unwrap_or_else(|e| panic!("CONTROL: U, now bound to A, supersedes: {e:?}"));
    assert_landed_for(&pool, &r, s.x_claim, s.x, s.u).await;
}

/// The `claims:admin` borrow: the act runs on the SERVER agent's stamp (the
/// caller cannot write the group), but the agent that performed it is the
/// CALLER, so the successor is credited to the caller (ownership P3: a borrow
/// credits the calling admin) and the `AUTHORED` edge names the caller, never
/// the borrowed stamp.
#[sqlx::test(migrations = "../../migrations")]
async fn an_admin_borrowed_supersede_records_the_caller_not_the_server_agent(pool: PgPool) {
    let (server, server_agent) = app_role_server(&pool).await;
    let server_group = personal_group_of(&pool, server_agent).await;
    let (x, _) = fixture::seed_agent_with_group(&pool, "r23-author-x").await;
    let (a, _) = fixture::seed_agent_with_group(&pool, "r23-admin").await;
    let c = claim_of(&pool, x, server_group, "public", "X's claim, server group").await;
    let token = human(a, &["claims:write", "claims:admin"]);
    seed_admin_grant(&pool, &token).await;

    let r = supersede_claim(
        &server,
        &viewer(&pool, a).await,
        supersede_params(c),
        Some(&token),
    )
    .await
    .expect("claims:admin admits it");
    let (who, _) = deferral(&pool, &first_text(&r)).await;
    assert_eq!(who, Some(a), "the deferral names the calling admin");
    assert_eq!(
        borrows(&pool).await,
        vec![(c, a, server_agent)],
        "the stamp was borrowed, once"
    );
    let (new, author) = successor_of(&pool, &r).await;
    assert_eq!(
        author, a,
        "the successor is credited to the calling admin, not the server stamp"
    );
    assert_eq!(
        authored_into(&pool, new).await,
        vec![(
            a,
            "agent".to_string(),
            serde_json::json!({"tool": "supersede_claim", "was_created": true, "supersede_act": "supersede_claim"}),
        )],
        "the caller, not the borrowed server stamp, is recorded"
    );
}

/// The `claims:admin` borrow with the operator binding ARMED (backlog
/// 1a54283d, backlog 199f9c76 / migration 389, then ownership P5 / migration
/// 439). The borrowed transaction is stamped with the SERVER agent's
/// identity, whose write authority over its group row security sees, and the
/// borrow is RECORDED on it (`epigraph_record_admin_borrow`); the operator
/// binding is checked on the CALLER. The predecessor is a claim in the server
/// agent's group by X, a live agent of another human A; the server identity
/// is linked to a human S who writes its group.
///
/// * Before an operator registers the server agent as the 'mcp-server'
///   system agent, the recorder refuses the borrow (`ABR02`, a deployment
///   fault: `INTERNAL_ERROR`), and nothing is written.
/// * Registered: the caller bound to no human is refused `OPL01` (the caller's
///   coded denial), and nothing is written.
/// * The caller linked to a human H who does NOT write the group lands: the
///   recorded borrow credits the calling admin across humans (the caller
///   itself still writes no such group, so the act borrows). The successor
///   is credited to the caller, its act edge names the caller, X keeps its
///   claim, and the borrow is audited once.
///
/// Red before migration 439 at the third step (389 bound the caller's writer
/// scope: `OPL02`), and with the recorder call removed from
/// `begin_claim_act` (the same `OPL02`).
#[sqlx::test(migrations = "../../migrations")]
async fn an_armed_admin_borrow_is_bound_on_the_caller(pool: PgPool) {
    let (server, server_agent) = unregistered_app_role_server(&pool).await;
    let server_group = personal_group_of(&pool, server_agent).await;
    let (a, _) = fixture::seed_human_operator(&pool, "r85-borrow-human-a").await;
    let (s_human, _) = fixture::seed_human_operator(&pool, "r85-borrow-server-human").await;
    let (h, _) = fixture::seed_human_operator(&pool, "borrow-caller-human-h").await;
    let (x, _) = fixture::seed_agent_with_group(&pool, "r85-borrow-a-agent-x").await;
    let (admin, _) = fixture::seed_agent_with_group(&pool, "r85-borrow-admin").await;
    {
        let mut conn = pool.acquire().await.expect("acquire");
        epigraph_db::AgentRepository::link_operator(&mut conn, x, a)
            .await
            .expect("X's live link");
        epigraph_db::AgentRepository::link_operator(&mut conn, server_agent, s_human)
            .await
            .expect("the server identity's live link to S");
    }
    add_member(&pool, server_group, s_human, "writer").await;
    let c = claim_of(&pool, x, server_group, "public", "X's claim, server group").await;
    let token = human(admin, &["claims:write", "claims:admin"]);
    seed_admin_grant(&pool, &token).await;
    arm_for_test(&pool).await;
    {
        let mut conn = pool.acquire().await.expect("acquire");
        epigraph_db::AgentRepository::link_operator(&mut conn, admin, h)
            .await
            .expect("the caller's live link to H");
    }
    let borrow_events = || {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM security_events \
                  WHERE event_type = 'claims.admin_borrow' AND agent_id = $1",
            )
            .bind(admin)
            .fetch_one(&pool)
            .await
            .expect("audit rows")
        }
    };

    let err = supersede_claim(
        &server,
        &viewer(&pool, admin).await,
        supersede_params(c),
        Some(&token),
    )
    .await
    .expect_err("no borrow is recorded before the server agent is registered");
    assert_eq!(
        err.code,
        rmcp::model::ErrorCode::INTERNAL_ERROR,
        "an unregistered server agent is a deployment fault, not the caller's: {err:?}"
    );
    assert!(
        err.message.starts_with("ABR02"),
        "the fault is the recorder's ABR02, not any other server fault: {err:?}"
    );
    assert!(is_current(&pool, c).await, "nothing retired");
    assert_eq!(successors(&pool, c).await, 0, "no successor");
    assert_eq!(borrow_events().await, 0, "no audit row");

    assert!(
        register_mcp_server_agent(&pool, server_agent).await,
        "the operator registers the server agent"
    );

    let refused = |err: &epigraph_mcp::errors::McpError, code: &str, what: &str| {
        assert_eq!(
            err.code,
            rmcp::model::ErrorCode::INVALID_REQUEST,
            "{what}: the caller's denial, not a fault: {err:?}"
        );
        assert!(
            err.message.starts_with(code),
            "{what}: refused {code}: {err:?}"
        );
        let data = err.data.clone().unwrap_or_default();
        assert_ne!(
            data["rule"],
            serde_json::json!("not_claim_writer"),
            "{what}: claims:admin admits the caller; the database refuses: {err:?}"
        );
        assert_ne!(
            data["error"],
            serde_json::json!("borrow_server_cannot_write_group"),
            "{what}: the server agent writes the group: {err:?}"
        );
    };

    let (unbound, _) = fixture::seed_agent_with_group(&pool, "r85-borrow-unbound-admin").await;
    let unbound_token = human(unbound, &["claims:write", "claims:admin"]);
    seed_admin_grant(&pool, &unbound_token).await;
    let err = supersede_claim(
        &server,
        &viewer(&pool, unbound).await,
        supersede_params(c),
        Some(&unbound_token),
    )
    .await
    .expect_err("an unbound caller may not supersede on the borrow");
    refused(&err, "OPL01", "an unbound caller");
    assert!(is_current(&pool, c).await, "nothing retired");
    assert_eq!(successors(&pool, c).await, 0, "no successor");

    let caller_viewer = viewer(&pool, admin).await;
    assert!(
        !caller_viewer.writable_groups().contains(&server_group),
        "CALIBRATION: the caller itself does not write the group, so the act borrows"
    );
    let r = supersede_claim(&server, &caller_viewer, supersede_params(c), Some(&token))
        .await
        .unwrap_or_else(|e| panic!("the recorded admin borrow, across humans: {e:?}"));
    let (who, _) = deferral(&pool, &first_text(&r)).await;
    assert_eq!(who, Some(admin), "the deferral names the calling admin");
    assert_eq!(
        borrows(&pool).await,
        vec![(c, admin, server_agent)],
        "the stamp was borrowed, once"
    );
    assert_landed_for(&pool, &r, c, x, admin).await;
    assert_eq!(borrow_events().await, 1, "the borrow is audited once");
}

/// `duplicate` is retired onto `canonical`, and both the act's deferral
/// (cause `dedup`) and the identity edge's `marked_by` name `caller`, the
/// agent that called, on the `claims:admin` borrow as off it.
async fn assert_dedup_landed(
    pool: &PgPool,
    r: &rmcp::model::CallToolResult,
    duplicate: Uuid,
    canonical: Uuid,
    caller: Uuid,
    what: &str,
) {
    let (current, supersedes): (bool, Option<Uuid>) =
        sqlx::query_as("SELECT is_current, supersedes FROM claims WHERE id = $1")
            .bind(duplicate)
            .fetch_one(pool)
            .await
            .expect("the duplicate");
    assert!(!current, "{what}: the duplicate is retired");
    assert_eq!(
        supersedes,
        Some(canonical),
        "{what}: it points at the canonical"
    );
    let (who, cause) = deferral(pool, &first_text(r)).await;
    assert_eq!(
        (who, cause.as_str()),
        (Some(caller), "dedup"),
        "{what}: the deferral names the caller"
    );
    assert_eq!(
        marked_by(pool, duplicate, canonical).await,
        serde_json::json!(caller),
        "{what}: the mark names the caller"
    );
}

/// The `claims:admin` borrow also carries `mark_duplicate`, so the borrowed
/// dedup act runs with the caller named on its transaction too. A dedup
/// RETIRES a row, and an application session's retire is bound on no writer
/// (the claims trigger returns before its writer checks, armed or not), so
/// the named caller changes nothing there: with the binding ARMED, a borrowed
/// dedup lands for a caller bound to no human and for a caller whose human
/// writes the group alike, exactly as an unbound writer's own dedup lands off
/// the borrow (the CONTROL).
///
/// A regression guard, not red before migration 389 (the borrow's dedup
/// landed then too). It is red as soon as the borrowed dedup reaches a
/// writer check bound on the caller (checked by mutation: 389's trigger made
/// to bind the borrow's caller ahead of its retire return refuses the first
/// step `OPL01`), so such a change has to be made, and this test changed,
/// on purpose.
#[sqlx::test(migrations = "../../migrations")]
async fn an_armed_admin_borrowed_dedup_is_bound_as_an_unborrowed_dedup_is(pool: PgPool) {
    let (server, server_agent) = app_role_server(&pool).await;
    let server_group = personal_group_of(&pool, server_agent).await;
    let (a, _) = fixture::seed_human_operator(&pool, "dedup-borrow-human-a").await;
    let (h, _) = fixture::seed_human_operator(&pool, "dedup-borrow-caller-human-h").await;
    let (x, _) = fixture::seed_agent_with_group(&pool, "dedup-borrow-a-agent-x").await;
    let (admin, _) = fixture::seed_agent_with_group(&pool, "dedup-borrow-admin").await;
    let (u, ug) = fixture::seed_agent_with_group(&pool, "dedup-unbound-u").await;
    {
        let mut conn = pool.acquire().await.expect("acquire");
        epigraph_db::AgentRepository::link_operator(&mut conn, x, a)
            .await
            .expect("X's live link");
    }
    let canonical = claim_of(&pool, x, server_group, "public", "X's canonical").await;
    let first = claim_of(&pool, x, server_group, "public", "X's first duplicate").await;
    let second = claim_of(&pool, x, server_group, "public", "X's second duplicate").await;
    let u_canonical = claim_of(&pool, u, ug, "public", "U's canonical").await;
    let u_duplicate = claim_of(&pool, u, ug, "public", "U's duplicate").await;
    let token = human(admin, &["claims:write", "claims:admin"]);
    seed_admin_grant(&pool, &token).await;
    arm_for_test(&pool).await;

    let caller_viewer = viewer(&pool, admin).await;
    assert!(
        !caller_viewer.writable_groups().contains(&server_group),
        "CALIBRATION: the caller does not write the group, so the act borrows"
    );
    let r = mark_duplicate(
        &server,
        &caller_viewer,
        dedup_params(first, canonical),
        Some(&token),
    )
    .await
    .unwrap_or_else(|e| panic!("a borrowed dedup by an unbound caller: {e:?}"));
    assert_dedup_landed(&pool, &r, first, canonical, admin, "an unbound caller").await;

    {
        let mut conn = pool.acquire().await.expect("acquire");
        epigraph_db::AgentRepository::link_operator(&mut conn, admin, h)
            .await
            .expect("the caller's live link to H");
    }
    add_member(&pool, server_group, h, "writer").await;
    let caller_viewer = viewer(&pool, admin).await;
    assert!(
        !caller_viewer.writable_groups().contains(&server_group),
        "CALIBRATION: the caller itself still does not write the group"
    );
    let r = mark_duplicate(
        &server,
        &caller_viewer,
        dedup_params(second, canonical),
        Some(&token),
    )
    .await
    .unwrap_or_else(|e| panic!("a borrowed dedup by a caller in scope: {e:?}"));
    assert_dedup_landed(&pool, &r, second, canonical, admin, "a caller in scope").await;

    // CONTROL: off the borrow, armed, an unbound writer's own dedup lands on
    // its own stamp.
    let r = mark_duplicate(
        &server,
        &viewer(&pool, u).await,
        dedup_params(u_duplicate, u_canonical),
        Some(&human(u, &["claims:write"])),
    )
    .await
    .unwrap_or_else(|e| panic!("CONTROL: an unbound writer's own dedup: {e:?}"));
    assert_dedup_landed(
        &pool,
        &r,
        u_duplicate,
        u_canonical,
        u,
        "the unborrowed control",
    )
    .await;
}

// ─────────────────────────────────────────────────────────────────────────────
// A bystander
// ─────────────────────────────────────────────────────────────────────────────

/// A bystander holding `claims:write` is refused by name on a claim it can
/// read, and nothing is written, on both tools.
#[sqlx::test(migrations = "../../migrations")]
async fn a_bystander_with_claims_write_is_refused_by_name(pool: PgPool) {
    let (server, _) = app_role_server(&pool).await;
    let (h, hg) = fixture::seed_agent_with_group(&pool, "oa1-human").await;
    let (b, bg) = fixture::seed_agent_with_group(&pool, "oa1-bystander").await;
    let c = claim_of(&pool, h, hg, "public", "the human's public claim").await;
    let mine = claim_of(&pool, b, bg, "public", "the bystander's own claim").await;
    let bv = viewer(&pool, b).await;
    let auth = human(b, &["claims:read", "claims:write"]);

    let err = supersede_claim(&server, &bv, supersede_params(c), Some(&auth))
        .await
        .expect_err("a bystander may not supersede another's claim");
    assert_not_claim_writer(&err, c);

    let err = mark_duplicate(&server, &bv, dedup_params(c, mine), Some(&auth))
        .await
        .expect_err("a bystander may not mark another's claim a duplicate");
    assert_not_claim_writer(&err, c);

    assert!(is_current(&pool, c).await, "nothing was written");
    assert_eq!(successors(&pool, c).await, 0);
    let deferrals: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM security_events WHERE event_type = 'cascade.deferred'",
    )
    .fetch_one(&pool)
    .await
    .expect("count");
    assert_eq!(deferrals, 0, "a refused act records no cascade");
}

/// A claim the bystander cannot read answers exactly like a random id: for the
/// supersede target, the duplicate, and the canonical.
///
/// Two hidden claims, because WHOSE authority reads the gate matters: one
/// private to the human's group (no party in play but the human reads it), and
/// one private to the MCP SERVER AGENT's own group, which the server agent can
/// read and the bystander cannot. A gate that read through the server agent's
/// authority instead of the caller's would find the second one and answer
/// `not_owner` for it (an existence oracle over everything the server agent
/// reads, which on the HTTP transport is the signer's group) while still
/// answering "not found" for the first.
#[sqlx::test(migrations = "../../migrations")]
async fn a_bystander_cannot_learn_whether_a_hidden_claim_exists(pool: PgPool) {
    let (server, server_agent) = app_role_server(&pool).await;
    let server_group = personal_group_of(&pool, server_agent).await;
    let (h, hg) = fixture::seed_agent_with_group(&pool, "oa1-human").await;
    let (b, bg) = fixture::seed_agent_with_group(&pool, "oa1-bystander").await;
    let hidden_h = claim_of(&pool, h, hg, "group", "the human's private claim").await;
    let hidden_s = claim_of(
        &pool,
        server_agent,
        server_group,
        "group",
        "the server agent's private claim",
    )
    .await;
    let mine = claim_of(&pool, b, bg, "public", "the bystander's own claim").await;
    let random = Uuid::new_v4();
    let bv = viewer(&pool, b).await;
    let sv = viewer(&pool, server_agent).await;
    assert!(
        sv.group_bind().is_some_and(|g| g.contains(&server_group)),
        "fixture: the server agent reads its own group's private claim"
    );
    let auth = human(b, &["claims:read", "claims:write"]);

    for hidden in [hidden_h, hidden_s] {
        let e_hidden = supersede_claim(&server, &bv, supersede_params(hidden), Some(&auth))
            .await
            .expect_err("hidden");
        let e_random = supersede_claim(&server, &bv, supersede_params(random), Some(&auth))
            .await
            .expect_err("random");
        assert_same_as_missing(&e_hidden, hidden, &e_random, random);

        // The duplicate hidden.
        let e_hidden = mark_duplicate(&server, &bv, dedup_params(hidden, mine), Some(&auth))
            .await
            .expect_err("hidden duplicate");
        let e_random = mark_duplicate(&server, &bv, dedup_params(random, mine), Some(&auth))
            .await
            .expect_err("random duplicate");
        assert_same_as_missing(&e_hidden, hidden, &e_random, random);

        // The canonical hidden, the duplicate the bystander's OWN claim: the act
        // would be admitted, so only the canonical's visibility decides.
        let e_hidden = mark_duplicate(&server, &bv, dedup_params(mine, hidden), Some(&auth))
            .await
            .expect_err("hidden canonical");
        let e_random = mark_duplicate(&server, &bv, dedup_params(mine, random), Some(&auth))
            .await
            .expect_err("random canonical");
        assert_same_as_missing(&e_hidden, hidden, &e_random, random);

        assert!(is_current(&pool, hidden).await);
    }
    assert!(is_current(&pool, mine).await, "nothing was written");
}

// ─────────────────────────────────────────────────────────────────────────────
// claims:admin
// ─────────────────────────────────────────────────────────────────────────────

/// `claims:admin` admits a claim the caller neither authored nor writes, where
/// the same caller with `claims:write` alone is refused by name. The claim is
/// owned by the server agent's group, so the act runs on the server agent's
/// stamp (the caller cannot write that group) and lands.
#[sqlx::test(migrations = "../../migrations")]
async fn claims_admin_admits_a_claim_the_caller_neither_wrote_nor_writes(pool: PgPool) {
    let (server, server_agent) = app_role_server(&pool).await;
    let server_group = personal_group_of(&pool, server_agent).await;
    let (x, _) = fixture::seed_agent_with_group(&pool, "oa1-author-x").await;
    let (a, _) = fixture::seed_agent_with_group(&pool, "oa1-admin").await;
    let c = claim_of(
        &pool,
        x,
        server_group,
        "public",
        "X's claim in the server's group",
    )
    .await;
    let av = viewer(&pool, a).await;

    let err = supersede_claim(
        &server,
        &av,
        supersede_params(c),
        Some(&human(a, &["claims:write"])),
    )
    .await
    .expect_err("without claims:admin the caller is a bystander");
    assert_not_claim_writer(&err, c);

    // The borrow needs a LIVE grant on the token's client record, as the
    // admin token endpoint mints it (migration 111's ADM02 predicate).
    let admin_token = human(a, &["claims:write", "claims:admin"]);
    seed_admin_grant(&pool, &admin_token).await;
    let r = supersede_claim(&server, &av, supersede_params(c), Some(&admin_token))
        .await
        .expect("claims:admin admits it");
    assert!(!is_current(&pool, c).await, "the act landed");
    let (who, _) = deferral(&pool, &first_text(&r)).await;
    assert_eq!(who, Some(a), "the deferral names the calling admin");
    assert_eq!(
        borrows(&pool).await,
        vec![(c, a, server_agent)],
        "a caller that cannot write the group acts on the server agent's stamp"
    );
}

/// The server-stamp borrow re-checks the token's client record, not only the
/// token's scope: MCP does not check revocation, so a still-unexpired
/// `claims:admin` token whose client was de-scoped (`revoke-client-scope`) or
/// revoked is refused at once (ADM02), with nothing written and no cascade
/// recorded, for both tools that borrow. The same token lands once the grant
/// is live again, so the refusal is the grant check and nothing else.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claims_admin_token_without_a_live_grant_cannot_borrow_the_server_stamp(pool: PgPool) {
    let (server, server_agent) = app_role_server(&pool).await;
    let server_group = personal_group_of(&pool, server_agent).await;
    let (x, _) = fixture::seed_agent_with_group(&pool, "oa1-author-x").await;
    let (a, ag) = fixture::seed_agent_with_group(&pool, "oa1-admin").await;
    let c = claim_of(&pool, x, server_group, "public", "X's claim, server group").await;
    let canon = claim_of(&pool, a, ag, "public", "the admin's canonical").await;
    let av = viewer(&pool, a).await;
    let token = human(a, &["claims:write", "claims:admin"]);
    seed_admin_grant(&pool, &token).await;

    let assert_adm02 = |err: &epigraph_mcp::errors::McpError, what: &str| {
        assert!(
            err.message.contains("ADM02") && err.message.contains("nothing was written"),
            "{what}: refused, but not by the live-grant check: {err:?}"
        );
    };

    for (label, revoke_sql) in [
        (
            "de-scoped",
            "UPDATE oauth_clients SET granted_scopes = array_remove(granted_scopes, \
             'claims:admin') WHERE id = $1",
        ),
        (
            "revoked",
            "UPDATE oauth_clients SET status = 'revoked' WHERE id = $1",
        ),
    ] {
        sqlx::query(revoke_sql)
            .bind(token.client_id)
            .execute(&pool)
            .await
            .expect(label);
        let err = supersede_claim(&server, &av, supersede_params(c), Some(&token))
            .await
            .expect_err("supersede without a live grant");
        assert_adm02(&err, &format!("supersede, {label}"));
        let err = mark_duplicate(&server, &av, dedup_params(c, canon), Some(&token))
            .await
            .expect_err("dedup without a live grant");
        assert_adm02(&err, &format!("dedup, {label}"));
        assert!(is_current(&pool, c).await, "{label}: nothing was written");
        assert_eq!(successors(&pool, c).await, 0, "{label}: no successor");
        assert_eq!(
            cascade_deferrals(&pool).await,
            0,
            "{label}: no cascade recorded"
        );
        sqlx::query(
            "UPDATE oauth_clients SET status = 'active', granted_scopes = ARRAY['claims:admin'] \
             WHERE id = $1",
        )
        .bind(token.client_id)
        .execute(&pool)
        .await
        .expect("restore the grant");
    }

    // CALIBRATION: the identical token with its grant live again lands.
    let r = supersede_claim(&server, &av, supersede_params(c), Some(&token))
        .await
        .expect("a live grant admits the borrow");
    assert!(!is_current(&pool, c).await, "the act landed");
    let (who, _) = deferral(&pool, &first_text(&r)).await;
    assert_eq!(who, Some(a), "the deferral names the calling admin");
    assert_eq!(
        borrows(&pool).await,
        vec![(c, a, server_agent)],
        "only the admitted borrow left an audit row"
    );
}

/// `consolidate_claims(mode='identity')` on the application role (backlog
/// 635dbfae, review of its fix): an authority refusal raised by an act inside
/// the call's one transaction is a denial (INVALID_REQUEST), and no source is
/// left marked.
///
/// The human (`claims:admin`, so it may mark onto X's public canonical, which
/// it cannot write) consolidates two of its own claims, the clean one first.
/// The second is bound to `binary_truth` at a non-zero index and cited by an
/// edge, so its act raises FA07 (a dedup may not hand that binding to a
/// canonical the session cannot write); the call's gates do not predict FA07.
/// Before the batch transaction the clean source stayed marked (each source
/// committed on its own); with the batch transaction alone the rolled-back
/// call still answered INTERNAL_ERROR, a server fault an agent retries.
#[sqlx::test(migrations = "../../migrations")]
async fn an_identity_consolidation_refused_by_an_acts_authority_rule_marks_nothing(pool: PgPool) {
    let (server, _) = app_role_server(&pool).await;
    let (h, hg) = fixture::seed_agent_with_group(&pool, "t36-human").await;
    let (x, xg) = fixture::seed_agent_with_group(&pool, "t36-writer-x").await;
    let survivor = claim_of(&pool, x, xg, "public", "X's canonical").await;
    let clean = claim_of(&pool, h, hg, "public", "the human's restatement").await;
    let bound = claim_of(&pool, h, hg, "public", "the human's restatement, bound").await;
    let cite = claim_of(&pool, h, hg, "public", "a claim citing the bound one").await;
    edge_between(&pool, cite, bound).await;
    let frame: Uuid = sqlx::query_scalar(
        "INSERT INTO frames (name, hypotheses) VALUES ('binary_truth', ARRAY['TRUE','FALSE']) \
         ON CONFLICT (name) DO UPDATE SET name = EXCLUDED.name RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .expect("frame");
    sqlx::query(
        "INSERT INTO claim_frames (claim_id, frame_id, hypothesis_index) VALUES ($1, $2, 1)",
    )
    .bind(bound)
    .bind(frame)
    .execute(&pool)
    .await
    .expect("bind the second source FALSE");
    let hv = viewer(&pool, h).await;

    let err = epigraph_mcp::tools::consolidate::consolidate_claims(
        &server,
        &hv,
        epigraph_mcp::types::ConsolidateClaimsParams {
            source_claim_ids: [survivor, clean, bound]
                .iter()
                .map(ToString::to_string)
                .collect(),
            merged_content: String::new(),
            mode: "identity".to_string(),
            survivor_claim_id: Some(survivor.to_string()),
            reason: "an index restatement".to_string(),
            confidence: None,
        },
        Some(&human(h, &["claims:write", "claims:admin"])),
    )
    .await
    .expect_err("the second source's act refuses the call");
    for dup in [clean, bound] {
        let standing: (Option<Uuid>, bool) =
            sqlx::query_as("SELECT supersedes, is_current FROM claims WHERE id = $1")
                .bind(dup)
                .fetch_one(&pool)
                .await
                .expect("source");
        assert_eq!(
            standing,
            (None, true),
            "source {dup} is not left marked: {err:?}"
        );
    }
    let identity_edges: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM edges WHERE target_id = $1 AND relationship = 'same_as'",
    )
    .bind(survivor)
    .fetch_one(&pool)
    .await
    .expect("identity edges");
    assert_eq!(identity_edges, 0, "no identity edge stands: {err:?}");
    assert!(err.message.contains("FA07"), "the act's refusal: {err:?}");
    assert_eq!(
        err.code,
        rmcp::model::ErrorCode::INVALID_REQUEST,
        "a denial, not a server fault: {err:?}"
    );
    assert!(err.message.contains("no source was marked"), "{err:?}");
}

// ─────────────────────────────────────────────────────────────────────────────
// The writer is the author (ownership P3, backlog 3d02368f): a supersede
// successor is credited to the agent that wrote it; ownership stays with the
// predecessor's owning group.
// ─────────────────────────────────────────────────────────────────────────────

/// The owning group of `claim`.
async fn owner_group_of(pool: &PgPool, claim: Uuid) -> Uuid {
    sqlx::query_scalar("SELECT owner_group_id FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("the claim")
}

/// Over MCP on the application role: a group writer W supersedes the human
/// H's claim. The successor is AUTHORED by W, the agent that wrote it; H's
/// claim keeps H; the act edge names W, agreeing with the author; the
/// successor stays in H's group (ownership is not credit).
///
/// Red at the pre-P3 contract: the successor inherits H.
#[sqlx::test(migrations = "../../migrations")]
async fn writer_is_author_a_group_writers_mcp_successor_is_authored_by_the_writer(pool: PgPool) {
    let (server, _) = app_role_server(&pool).await;
    let (h, hg) = fixture::seed_agent_with_group(&pool, "wia-human").await;
    let (w, _) = fixture::seed_agent_with_group(&pool, "wia-group-writer").await;
    add_member(&pool, hg, w, "writer").await;
    let c = claim_of(&pool, h, hg, "group", "the group's claim").await;

    let r = supersede_claim(
        &server,
        &viewer(&pool, w).await,
        supersede_params(c),
        Some(&human(w, &["claims:write"])),
    )
    .await
    .expect("a writer of the owning group supersedes");
    let (new, author) = successor_of(&pool, &r).await;
    assert_eq!(
        author, w,
        "the successor is authored by its writer W, not H"
    );
    let predecessor: Uuid = sqlx::query_scalar("SELECT agent_id FROM claims WHERE id = $1")
        .bind(c)
        .fetch_one(&pool)
        .await
        .expect("the predecessor");
    assert_eq!(predecessor, h, "the predecessor keeps its own author");
    let actors: Vec<Uuid> = authored_into(&pool, new)
        .await
        .into_iter()
        .map(|(source, _, _)| source)
        .collect();
    assert_eq!(actors, vec![w], "the act edge names W");
    assert_eq!(
        owner_group_of(&pool, new).await,
        hg,
        "the successor stays in the predecessor's owning group, not W's"
    );
}

/// The `claims:admin` borrow, unarmed: the act runs on the SERVER agent's
/// stamp (the caller does not write the group), but the successor is authored
/// by the CALLER (a borrow credits the calling admin), never by
/// the borrowed stamp and never by the predecessor's author X.
///
/// Red at the pre-P3 contract: the successor inherits X.
#[sqlx::test(migrations = "../../migrations")]
async fn writer_is_author_an_admin_borrow_successor_is_authored_by_the_caller(pool: PgPool) {
    let (server, server_agent) = app_role_server(&pool).await;
    let server_group = personal_group_of(&pool, server_agent).await;
    let (x, _) = fixture::seed_agent_with_group(&pool, "wia-author-x").await;
    let (a, _) = fixture::seed_agent_with_group(&pool, "wia-admin").await;
    let c = claim_of(&pool, x, server_group, "public", "X's claim, server group").await;
    let token = human(a, &["claims:write", "claims:admin"]);
    seed_admin_grant(&pool, &token).await;

    let r = supersede_claim(
        &server,
        &viewer(&pool, a).await,
        supersede_params(c),
        Some(&token),
    )
    .await
    .expect("claims:admin admits it");
    let (who, _) = deferral(&pool, &first_text(&r)).await;
    assert_eq!(who, Some(a), "the deferral names the calling admin");
    assert_eq!(
        borrows(&pool).await,
        vec![(c, a, server_agent)],
        "the stamp was borrowed, once"
    );
    let (new, author) = successor_of(&pool, &r).await;
    assert_eq!(
        author, a,
        "the successor is authored by the calling admin, not the server stamp \
         ({server_agent}) nor X ({x})"
    );
    let actors: Vec<Uuid> = authored_into(&pool, new)
        .await
        .into_iter()
        .map(|(source, _, _)| source)
        .collect();
    assert_eq!(actors, vec![a], "the act edge names the caller");
    assert_eq!(
        owner_group_of(&pool, new).await,
        server_group,
        "the successor stays in the predecessor's owning group"
    );
}

/// The `claims:admin` borrow, ARMED, where the calling admin and the server
/// identity belong to the SAME human S (who writes the server's group): the
/// borrow lands and the successor is authored by the caller.
///
/// Red at the pre-P3 contract: the successor inherits X.
#[sqlx::test(migrations = "../../migrations")]
async fn writer_is_author_an_armed_same_human_borrow_is_authored_by_the_caller(pool: PgPool) {
    let (server, server_agent) = app_role_server(&pool).await;
    let server_group = personal_group_of(&pool, server_agent).await;
    let (s_human, _) = fixture::seed_human_operator(&pool, "wia-borrow-server-human").await;
    let (x, _) = fixture::seed_agent_with_group(&pool, "wia-borrow-author-x").await;
    let (admin, _) = fixture::seed_agent_with_group(&pool, "wia-borrow-admin").await;
    {
        let mut conn = pool.acquire().await.expect("acquire");
        epigraph_db::AgentRepository::link_operator(&mut conn, server_agent, s_human)
            .await
            .expect("the server identity's live link to S");
        epigraph_db::AgentRepository::link_operator(&mut conn, admin, s_human)
            .await
            .expect("the admin's live link to S");
    }
    add_member(&pool, server_group, s_human, "writer").await;
    let c = claim_of(&pool, x, server_group, "public", "X's claim, server group").await;
    let token = human(admin, &["claims:write", "claims:admin"]);
    seed_admin_grant(&pool, &token).await;
    arm_for_test(&pool).await;

    let r = supersede_claim(
        &server,
        &viewer(&pool, admin).await,
        supersede_params(c),
        Some(&token),
    )
    .await
    .unwrap_or_else(|e| panic!("the same human's borrow lands: {e:?}"));
    let (who, _) = deferral(&pool, &first_text(&r)).await;
    assert_eq!(who, Some(admin), "the deferral names the calling admin");
    assert_eq!(
        borrows(&pool).await,
        vec![(c, admin, server_agent)],
        "the stamp was borrowed, once"
    );
    let (new, author) = successor_of(&pool, &r).await;
    assert_eq!(
        author, admin,
        "the successor is authored by the calling admin"
    );
    assert_eq!(
        owner_group_of(&pool, new).await,
        server_group,
        "the successor stays in the predecessor's owning group"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Every borrow leaves its own audit row, and names its caller
// ─────────────────────────────────────────────────────────────────────────────

/// The server agent, an author X and an admin A who writes neither X's nor the
/// server agent's group, with A's granted token.
struct BorrowCast {
    server_agent: Uuid,
    server_group: Uuid,
    x: Uuid,
    xg: Uuid,
    a: Uuid,
    token: AuthContext,
}

async fn borrow_cast(pool: &PgPool, server_agent: Uuid) -> BorrowCast {
    let server_group = personal_group_of(pool, server_agent).await;
    let (x, xg) = fixture::seed_agent_with_group(pool, "audit-author-x").await;
    let (a, _) = fixture::seed_agent_with_group(pool, "audit-admin").await;
    let token = human(a, &["claims:write", "claims:admin"]);
    seed_admin_grant(pool, &token).await;
    BorrowCast {
        server_agent,
        server_group,
        x,
        xg,
        a,
        token,
    }
}

async fn consolidate_identity(
    pool: &PgPool,
    server: &EpiGraphMcpFull,
    token: &AuthContext,
    survivor: Uuid,
    dups: &[Uuid],
) -> Result<rmcp::model::CallToolResult, epigraph_mcp::errors::McpError> {
    epigraph_mcp::tools::consolidate::consolidate_claims(
        server,
        &viewer(pool, token.agent_id.expect("agent")).await,
        epigraph_mcp::types::ConsolidateClaimsParams {
            source_claim_ids: std::iter::once(&survivor)
                .chain(dups)
                .map(ToString::to_string)
                .collect(),
            merged_content: String::new(),
            mode: "identity".to_string(),
            survivor_claim_id: Some(survivor.to_string()),
            reason: "restatements".to_string(),
            confidence: None,
        },
        Some(token),
    )
    .await
}

/// The agents of the `event_type` cascade rows whose subject is in `subjects`,
/// `(subject, agent_id, trigger.agent_id)`, ordered by subject.
async fn cascade_agents(
    pool: &PgPool,
    event_type: &str,
    subjects: &[Uuid],
) -> Vec<(Uuid, Option<Uuid>, Option<Uuid>)> {
    sqlx::query_as(
        "SELECT (details->'trigger'->>'subject_id')::uuid, agent_id, \
                (details->'trigger'->>'agent_id')::uuid \
           FROM security_events \
          WHERE event_type = $1 AND (details->'trigger'->>'subject_id')::uuid = ANY ($2) \
          ORDER BY 1, 2",
    )
    .bind(event_type)
    .bind(subjects)
    .fetch_all(pool)
    .await
    .expect("cascade rows")
}

/// A `claims:admin` borrow that marks N sources in one transaction leaves
/// exactly N `claims.admin_borrow` rows, one per source, each naming the
/// calling admin and the lending server agent; every mark's `marked_by`, every
/// deferral and every replayed cascade names the admin too, never the server
/// agent.
///
/// Then a consolidation the SECOND source's act refuses (FA07: its frame
/// binding may not move onto a canonical the stamp cannot write) rolls the
/// batch back: no source is marked and no further audit row survives. That
/// half alone would pass on a server that audits nothing, which the first half
/// excludes.
///
/// Red before: one audit row, for the first source only, and every name the
/// server agent's.
#[sqlx::test(migrations = "../../migrations")]
async fn a_borrowed_consolidation_audits_every_source_and_names_the_caller(pool: PgPool) {
    let (server, server_agent) = app_role_server(&pool).await;
    let w = borrow_cast(&pool, server_agent).await;
    let survivor = claim_of(&pool, w.x, w.server_group, "public", "the survivor").await;
    let mut dups = Vec::new();
    for i in 0..3 {
        dups.push(
            claim_of(
                &pool,
                w.x,
                w.server_group,
                "public",
                &format!("restatement {i}"),
            )
            .await,
        );
    }
    dups.sort_unstable();

    consolidate_identity(&pool, &server, &w.token, survivor, &dups)
        .await
        .expect("claims:admin consolidates on the borrowed stamp");
    let expected: Vec<_> = dups.iter().map(|d| (*d, w.a, w.server_agent)).collect();
    assert_eq!(
        borrows(&pool).await,
        expected,
        "one audit row per borrowed source, naming the calling admin"
    );
    for dup in &dups {
        assert_eq!(
            marked_by(&pool, *dup, survivor).await,
            serde_json::json!(w.a),
            "the mark names the caller"
        );
    }
    let named: Vec<_> = dups.iter().map(|d| (*d, Some(w.a), Some(w.a))).collect();
    assert_eq!(
        cascade_agents(&pool, "cascade.deferred", &dups).await,
        named,
        "each deferral names the caller"
    );
    let report = replay_now(&pool, "borrowed-consolidation").await;
    assert_eq!((report.applied, report.failed), (3, 0), "{report:?}");
    assert_eq!(
        cascade_agents(&pool, "cascade.admin_applied", &dups).await,
        named,
        "each replayed cascade names the caller"
    );

    // The batch that rolls back.
    let foreign = claim_of(&pool, w.x, w.xg, "public", "X's own canonical").await;
    let clean = claim_of(&pool, w.x, w.server_group, "public", "a clean source").await;
    let bound = claim_of(&pool, w.x, w.server_group, "public", "a bound source").await;
    let cite = claim_of(&pool, w.x, w.server_group, "public", "a citing claim").await;
    edge_between(&pool, cite, bound).await;
    let frame: Uuid = sqlx::query_scalar(
        "INSERT INTO frames (name, hypotheses) VALUES ('binary_truth', ARRAY['TRUE','FALSE']) \
         ON CONFLICT (name) DO UPDATE SET name = EXCLUDED.name RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .expect("frame");
    sqlx::query(
        "INSERT INTO claim_frames (claim_id, frame_id, hypothesis_index) VALUES ($1, $2, 1)",
    )
    .bind(bound)
    .bind(frame)
    .execute(&pool)
    .await
    .expect("bind the second source FALSE");
    let err = consolidate_identity(&pool, &server, &w.token, foreign, &[clean, bound])
        .await
        .expect_err("the second source's act refuses the batch");
    assert!(err.message.contains("FA07"), "the act's refusal: {err:?}");
    assert!(is_current(&pool, clean).await && is_current(&pool, bound).await);
    assert_eq!(
        borrows(&pool).await,
        expected,
        "a rolled-back batch leaves no audit row"
    );
}

/// CONTROL: a writer of the group that ALSO holds a live `claims:admin` grant
/// borrows nothing: its consolidation runs on its own stamp, names it, and
/// leaves no `claims.admin_borrow` row.
#[sqlx::test(migrations = "../../migrations")]
async fn an_unborrowed_consolidation_by_an_admin_leaves_no_borrow_row(pool: PgPool) {
    let (server, server_agent) = app_role_server(&pool).await;
    let w = borrow_cast(&pool, server_agent).await;
    add_member(&pool, w.server_group, w.a, "writer").await;
    let survivor = claim_of(&pool, w.x, w.server_group, "public", "the survivor").await;
    let dups = [
        claim_of(&pool, w.x, w.server_group, "public", "restatement 1").await,
        claim_of(&pool, w.x, w.server_group, "public", "restatement 2").await,
    ];
    consolidate_identity(&pool, &server, &w.token, survivor, &dups)
        .await
        .expect("a writer of the group consolidates on its own stamp");
    for dup in dups {
        assert_eq!(
            marked_by(&pool, dup, survivor).await,
            serde_json::json!(w.a)
        );
        assert_eq!(
            cascade_agents(&pool, "cascade.deferred", &[dup]).await,
            vec![(dup, Some(w.a), Some(w.a))]
        );
    }
    assert_eq!(borrows(&pool).await, vec![], "nothing was borrowed");
}

/// The application-role server whose administrative connection is a pool
/// downgraded to `epigraph_maintenance`, not the harness superuser: the audit
/// row must be one the MAINTENANCE role may write.
/// Its agent is NOT yet registered as the 'mcp-server' system agent.
async fn app_role_server_with_maintenance(pool: &PgPool) -> (EpiGraphMcpFull, Uuid) {
    let url = fixture::database_url_for(pool).await;
    let maintenance = fixture::downgraded_pool(pool, "epigraph_maintenance").await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool")
            .with_maintenance_pool(maintenance);
    let plain = fixture::downgraded_pool(pool, "epigraph_app").await;
    let server = build_scoped_test_server(plain, scoped);
    let agent = server.server_agent_id().await.expect("server agent");
    (server, agent)
}

async fn unmark(
    pool: &PgPool,
    server: &EpiGraphMcpFull,
    token: &AuthContext,
    dup: Uuid,
) -> Result<rmcp::model::CallToolResult, epigraph_mcp::errors::McpError> {
    epigraph_mcp::tools::supersede::unmark_duplicate(
        server,
        &viewer(pool, token.agent_id.expect("agent")).await,
        epigraph_mcp::types::UnmarkDuplicateParams {
            claim_id: dup.to_string(),
        },
        Some(token),
    )
    .await
}

/// A borrowed un-mark leaves exactly one `claims.admin_borrow` row, naming the
/// calling admin, committed with the reversal; one whose reversal fails after
/// the row was written leaves none, and the duplicate stays marked. The
/// `undedup` cascade row names the admin too. An un-mark by a writer of the
/// group (no borrow) leaves none.
///
/// The failure is planted at the LAST write of the reversal's transaction (a
/// trigger that refuses its applied row), so everything before it, the borrow's
/// audit row included, had been written.
///
/// While the server's agent is not the registered 'mcp-server' system agent
/// the un-mark is refused by the recorder (`ABR02`) as every borrow is, with
/// nothing un-marked and no row: the audit written with the reversal does not
/// stand in for that refusal.
///
/// Red before: no row after the successful un-mark (the borrow was recorded
/// only on the gate's rolled-back transaction).
#[sqlx::test(migrations = "../../migrations")]
async fn a_borrowed_unmark_audits_its_borrow_with_the_reversal(pool: PgPool) {
    let (server, server_agent) = app_role_server_with_maintenance(&pool).await;
    let w = borrow_cast(&pool, server_agent).await;
    let (h, _) = fixture::seed_agent_with_group(&pool, "audit-writer").await;
    add_member(&pool, w.server_group, h, "writer").await;
    let writer = human(h, &["claims:write"]);
    let canonical = claim_of(&pool, w.x, w.server_group, "public", "the canonical").await;
    let dup = claim_of(&pool, w.x, w.server_group, "public", "the duplicate").await;
    let hv = viewer(&pool, h).await;
    mark_duplicate(&server, &hv, dedup_params(dup, canonical), Some(&writer))
        .await
        .expect("the writer marks it, no borrow");
    assert_eq!(borrows(&pool).await, vec![], "CALIBRATION: no borrow yet");

    let err = unmark(&pool, &server, &w.token, dup)
        .await
        .expect_err("ABR02: the server agent is not registered");
    assert_eq!(
        err.code,
        rmcp::model::ErrorCode::INTERNAL_ERROR,
        "a deployment fault: {err:?}"
    );
    assert!(!is_current(&pool, dup).await, "nothing un-marked");
    assert_eq!(borrows(&pool).await, vec![], "no audit row");
    assert!(register_mcp_server_agent(&pool, server_agent).await);

    sqlx::raw_sql(
        "CREATE FUNCTION public.test_refuse_undedup() RETURNS trigger LANGUAGE plpgsql AS $$ \
         BEGIN RAISE EXCEPTION 'planted failure'; END $$; \
         CREATE TRIGGER test_refuse_undedup BEFORE INSERT ON public.security_events \
         FOR EACH ROW WHEN (NEW.event_type = 'cascade.admin_applied') \
         EXECUTE FUNCTION public.test_refuse_undedup();",
    )
    .execute(&pool)
    .await
    .expect("plant the failure");
    unmark(&pool, &server, &w.token, dup)
        .await
        .expect_err("the reversal's last write fails");
    assert!(!is_current(&pool, dup).await, "the reversal rolled back");
    assert_eq!(
        borrows(&pool).await,
        vec![],
        "a rolled-back un-mark leaves no audit row"
    );
    sqlx::raw_sql("DROP TRIGGER test_refuse_undedup ON public.security_events")
        .execute(&pool)
        .await
        .expect("remove the failure");

    unmark(&pool, &server, &w.token, dup)
        .await
        .expect("the borrowed un-mark lands");
    assert!(
        is_current(&pool, dup).await,
        "the duplicate is current again"
    );
    assert_eq!(
        borrows(&pool).await,
        vec![(dup, w.a, w.server_agent)],
        "one audit row, naming the calling admin"
    );
    let applied = cascade_agents(&pool, "cascade.admin_applied", &[dup]).await;
    assert_eq!(
        applied,
        vec![(dup, Some(h), Some(h)), (dup, Some(w.a), Some(w.a))]
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>(),
        "the mark names the writer and the un-mark the calling admin"
    );

    // CONTROL: the writer's own mark and un-mark borrow nothing.
    mark_duplicate(&server, &hv, dedup_params(dup, canonical), Some(&writer))
        .await
        .expect("marked again");
    unmark(&pool, &server, &writer, dup)
        .await
        .expect("the writer un-marks it");
    assert_eq!(borrows(&pool).await.len(), 1, "no borrow, no row");
}

/// An administrative (maintenance) pool that opens no connection until one is
/// asked for, and whose first connection REVOKES `client`'s `claims:admin`
/// grant, committed through the superuser `pool`. The un-mark asks for that
/// connection once, after its gate and before the transaction it commits on
/// (`admin_cascade_session`), so the grant is gone exactly between the two.
/// The counter says how many connections were opened.
async fn maintenance_that_revokes(
    pool: &PgPool,
    client: Uuid,
) -> (PgPool, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    use sqlx::Executor;
    use std::sync::atomic::{AtomicUsize, Ordering};
    let opened = std::sync::Arc::new(AtomicUsize::new(0));
    let url = fixture::database_url_for(pool).await;
    let (superuser, count) = (pool.clone(), opened.clone());
    let lazy = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .after_connect(move |conn, _meta| {
            let (superuser, count) = (superuser.clone(), count.clone());
            Box::pin(async move {
                conn.execute("SET SESSION AUTHORIZATION epigraph_maintenance")
                    .await?;
                if count.fetch_add(1, Ordering::SeqCst) == 0 {
                    set_admin_grant(&superuser, client, false).await?;
                }
                Ok(())
            })
        })
        .connect_lazy(&url)
        .expect("lazy maintenance pool");
    (lazy, opened)
}

/// Grant or withdraw `claims:admin` on the client's record.
async fn set_admin_grant(pool: &PgPool, client: Uuid, granted: bool) -> Result<(), sqlx::Error> {
    let scopes: &[&str] = if granted { &["claims:admin"] } else { &[] };
    let done = sqlx::query("UPDATE oauth_clients SET granted_scopes = $2 WHERE id = $1")
        .bind(client)
        .bind(scopes)
        .execute(pool)
        .await?;
    assert_eq!(done.rows_affected(), 1, "the client's record");
    Ok(())
}

/// A borrowed un-mark whose caller loses `claims:admin` between the gate and
/// the transaction the un-mark commits on is refused THERE
/// (`BorrowedUnmarkAudit::check`): a denial, the claim still the duplicate it
/// was, no audit row and no un-mark cascade row. POSITIVE CONTROL: the grant
/// back, the same call on the same server lands with its one audit row, so
/// nothing but the refused audit stopped the first.
///
/// Red when `check` answers Ok though the audit row was not written: the
/// un-mark then commits with nothing recorded.
#[sqlx::test(migrations = "../../migrations")]
async fn an_unmark_whose_borrow_audit_is_refused_leaves_the_duplicate(pool: PgPool) {
    use std::sync::atomic::Ordering;
    // This server holds no maintenance pool: the mark defers its cascade.
    let (marker, server_agent) = app_role_server(&pool).await;
    let w = borrow_cast(&pool, server_agent).await;
    let (h, _) = fixture::seed_agent_with_group(&pool, "refused-audit-writer").await;
    add_member(&pool, w.server_group, h, "writer").await;
    let canonical = claim_of(&pool, w.x, w.server_group, "public", "the canonical").await;
    let dup = claim_of(&pool, w.x, w.server_group, "public", "the duplicate").await;
    mark_duplicate(
        &marker,
        &viewer(&pool, h).await,
        dedup_params(dup, canonical),
        Some(&human(h, &["claims:write"])),
    )
    .await
    .expect("the writer marks it, no borrow");

    let (maintenance, opened) = maintenance_that_revokes(&pool, w.token.client_id).await;
    let url = fixture::database_url_for(&pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool")
            .with_maintenance_pool(maintenance);
    let server = build_scoped_test_server(
        fixture::downgraded_pool(&pool, "epigraph_app").await,
        scoped,
    );
    assert_eq!(
        server.server_agent_id().await.expect("server agent"),
        w.server_agent,
        "CALIBRATION: the registered server agent lends the stamp"
    );
    let mark = |pool: PgPool| async move {
        sqlx::query_as::<_, (bool, Option<Uuid>, Option<String>, Option<Uuid>)>(
            "SELECT is_current, supersedes, retired_kind, retired_into FROM claims WHERE id = $1",
        )
        .bind(dup)
        .fetch_one(&pool)
        .await
        .expect("the duplicate")
    };
    let marked = mark(pool.clone()).await;
    assert_eq!(
        marked,
        (
            false,
            Some(canonical),
            Some("identity".to_string()),
            Some(canonical)
        ),
        "CALIBRATION: a marked duplicate"
    );
    assert_eq!(
        opened.load(Ordering::SeqCst),
        0,
        "CALIBRATION: the grant is live when the un-mark starts"
    );

    let err = unmark(&pool, &server, &w.token, dup)
        .await
        .expect_err("the grant is gone when the un-mark's audit is written");
    assert_eq!(
        opened.load(Ordering::SeqCst),
        1,
        "CALIBRATION: the gate passed; the refusal came after the administrative connection \
         opened: {err:?}"
    );
    assert_eq!(err.code, rmcp::model::ErrorCode::INVALID_REQUEST, "{err:?}");
    assert!(err.message.contains("ADM02"), "{err:?}");
    assert_eq!(mark(pool.clone()).await, marked, "still the duplicate");
    assert_eq!(borrows(&pool).await, vec![], "no audit row");
    assert_eq!(
        cascade_agents(&pool, "cascade.admin_applied", &[dup]).await,
        vec![],
        "no un-mark was applied"
    );

    set_admin_grant(&pool, w.token.client_id, true)
        .await
        .expect("grant again");
    unmark(&pool, &server, &w.token, dup)
        .await
        .expect("POSITIVE CONTROL: with the grant live the un-mark lands");
    assert!(is_current(&pool, dup).await, "current again");
    assert_eq!(borrows(&pool).await, vec![(dup, w.a, w.server_agent)]);
}
