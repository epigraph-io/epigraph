//! `withdraw_challenge`: the challenger's MCP route to the one change of a
//! challenge's resolution columns migration 170's guard leaves an application
//! session (backlog bb645296). The HTTP twin is
//! `POST /api/v1/challenges/:id/withdraw`
//! (`epigraph-api/tests/challenge_withdrawal_http.rs`).
//!
//! * the challenger withdraws its own `pending` challenge on both transports
//!   (the server's agent on stdio, the token's own agent over HTTP); the three
//!   other resolution columns stay unchanged, a second withdrawal changes
//!   nothing;
//! * a writer of the row's group who is not the challenger (the claim's own
//!   owner) and a stranger are refused by name, `not_challenger`;
//! * a settled challenge is refused by name, `challenge_settled`, its verdict
//!   untouched;
//! * a challenge on a claim the caller cannot read answers exactly as a random
//!   id;
//! * the parameters carry no challenger and refuse unknown fields.
//!
//! Both pools of the server are `epigraph_app` (a superuser pool would bypass
//! every policy and make each arm vacuous); fixtures are seeded on the harness
//! pool.

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;
use common::*;

use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_mcp::server::EpiGraphMcpFull;
use epigraph_mcp::tools::challenges::{challenge_claim, resolve_challenge, withdraw_challenge};
use epigraph_mcp::types::{ChallengeclaimParams, ResolveChallengeParams, WithdrawChallengeParams};
use rmcp::model::ErrorCode;
use sqlx::PgPool;
use uuid::Uuid;

async fn app_role_server(pool: &PgPool) -> (EpiGraphMcpFull, Uuid, Viewer) {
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
    let viewer = Viewer::resolve(pool, agent).await.expect("viewer");
    (server, agent, viewer)
}

async fn claim_in(pool: &PgPool, agent: Uuid, group: Uuid, vis: &str, content: &str) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, \
                             is_current, visibility, owner_group_id) \
         VALUES ($1, $2, $3, 0.8, $4, true, $5, $6)",
    )
    .bind(id)
    .bind(content)
    .bind(blake3::hash(content.as_bytes()).as_bytes().as_slice())
    .bind(agent)
    .bind(vis)
    .bind(group)
    .execute(pool)
    .await
    .expect("seed claim");
    id
}

/// The holder of `auth` (or the server's agent on stdio) files a challenge on
/// `claim` through the real tool; returns its id.
async fn file(
    server: &EpiGraphMcpFull,
    viewer: &Viewer,
    auth: Option<&epigraph_auth::AuthContext>,
    claim: Uuid,
) -> Uuid {
    let r = challenge_claim(
        server,
        viewer,
        ChallengeclaimParams {
            claim_id: claim.to_string(),
            challenge_type: "factual_error".to_string(),
            explanation: "the cited figure contradicts its own source".to_string(),
        },
        auth,
    )
    .await
    .expect("the challenge lands");
    ok_json(&r)["challenge_id"]
        .as_str()
        .expect("challenge_id")
        .parse()
        .expect("uuid")
}

fn params(id: Uuid) -> WithdrawChallengeParams {
    WithdrawChallengeParams {
        challenge_id: id.to_string(),
    }
}

fn ok_json(r: &rmcp::model::CallToolResult) -> serde_json::Value {
    let text = r
        .content
        .first()
        .and_then(|c| c.as_text())
        .map(|t| t.text.clone())
        .expect("a text result");
    serde_json::from_str(&text).expect("json result")
}

/// `(state, resolved_by, resolved_at IS NOT NULL, resolution_details)`.
async fn resolution(
    pool: &PgPool,
    id: Uuid,
) -> (String, Option<Uuid>, bool, Option<serde_json::Value>) {
    sqlx::query_as(
        "SELECT state::text, resolved_by, resolved_at IS NOT NULL, resolution_details \
           FROM challenges WHERE id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .expect("read challenge")
}

fn pending() -> (String, Option<Uuid>, bool, Option<serde_json::Value>) {
    ("pending".to_string(), None, false, None)
}

fn withdrawn() -> (String, Option<Uuid>, bool, Option<serde_json::Value>) {
    ("withdrawn".to_string(), None, false, None)
}

/// The challenger withdraws its own pending challenge on both transports:
/// stdio, where the server's agent filed it, and HTTP, where the token's agent
/// did. The three other resolution columns stay unchanged, and a second
/// withdrawal changes nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn the_challenger_withdraws_its_own_challenge_on_both_transports(pool: PgPool) {
    let (server, server_agent, _) = app_role_server(&pool).await;
    // The server's agent files as an outsider, so it needs a write group of
    // its own to own the row.
    personal_group_of(&pool, server_agent).await;
    let server_viewer = Viewer::resolve(&pool, server_agent)
        .await
        .expect("the server's viewer, with its personal group");
    let (owner, _owner_token, _owner_viewer) = seed_caller(&pool, &["claims:write"]).await;
    let owner_group = personal_group_of(&pool, owner).await;
    let (_caller, token, caller_viewer) = seed_caller(&pool, &["claims:write"]).await;
    let claim = claim_in(&pool, owner, owner_group, "public", "owner's claim").await;
    let on_stdio = file(&server, &server_viewer, None, claim).await;
    let on_http = file(&server, &caller_viewer, Some(&token), claim).await;

    for (arm, id, viewer, auth) in [
        ("stdio", on_stdio, &server_viewer, None),
        ("http", on_http, &caller_viewer, Some(&token)),
    ] {
        let r = withdraw_challenge(&server, viewer, params(id), auth)
            .await
            .unwrap_or_else(|e| panic!("{arm}: the challenger withdraws: {e:?}"));
        let body = ok_json(&r);
        assert_eq!(body["challenge_id"], id.to_string(), "{arm}");
        assert_eq!(body["claim_id"], claim.to_string(), "{arm}");
        assert_eq!(body["state"], "withdrawn", "{arm}");
        assert_eq!(body["resolved_by"], serde_json::Value::Null, "{arm}");
        assert_eq!(
            resolution(&pool, id).await,
            withdrawn(),
            "{arm}: state withdrawn, the other resolution columns unchanged"
        );
        let again = withdraw_challenge(&server, viewer, params(id), auth)
            .await
            .unwrap_or_else(|e| panic!("{arm}: a second withdrawal changes nothing: {e:?}"));
        assert_eq!(ok_json(&again)["state"], "withdrawn", "{arm}");
    }
}

/// A writer of the challenge row's group who is not the challenger (the
/// claim's own owner, over HTTP) and a stranger (the server's agent, on stdio)
/// are refused by name on an insider's challenge, before and after the
/// challenger withdraws it; nothing they do lands.
#[sqlx::test(migrations = "../../migrations")]
async fn a_group_writer_that_is_not_the_challenger_is_refused(pool: PgPool) {
    let (server, _server_agent, server_viewer) = app_role_server(&pool).await;
    let (owner, owner_token, owner_viewer) = seed_caller(&pool, &["claims:write"]).await;
    let owner_group = personal_group_of(&pool, owner).await;
    let (writer, writer_token, _) = seed_caller(&pool, &["claims:write"]).await;
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'writer')",
    )
    .bind(owner_group)
    .bind(writer)
    .execute(&pool)
    .await
    .expect("seed the writer membership");
    let writer_viewer = Viewer::resolve(&pool, writer)
        .await
        .expect("the writer's viewer, with its new membership");
    // Public, so the stranger on stdio reads the challenge and is refused by
    // the challenger rule, not as "not found".
    let claim = claim_in(
        &pool,
        owner,
        owner_group,
        "public",
        "owner's claim, insider",
    )
    .await;
    let insiders = file(&server, &writer_viewer, Some(&writer_token), claim).await;
    let row_owner: Uuid = sqlx::query_scalar("SELECT owner_group_id FROM challenges WHERE id = $1")
        .bind(insiders)
        .fetch_one(&pool)
        .await
        .expect("read the row's owner");
    assert_eq!(
        row_owner, owner_group,
        "CALIBRATION: the insider's row is the claim group's, which the owner writes"
    );

    let refuse = |who: &'static str, e: rmcp::ErrorData| {
        assert_eq!(e.code, ErrorCode::INVALID_REQUEST, "{who}: {e:?}");
        let data = e.data.clone().expect("the refusal carries data");
        assert_eq!(data["error"], "not_challenger", "{who}: {data}");
        assert_eq!(data["challenge_id"], insiders.to_string(), "{who}: {data}");
        assert!(
            e.message.contains("nothing was written") && !e.message.contains("row-level security"),
            "{who}: a named refusal, not the raw database text: {e:?}"
        );
    };
    for withdrawn_yet in [false, true] {
        if withdrawn_yet {
            withdraw_challenge(
                &server,
                &writer_viewer,
                params(insiders),
                Some(&writer_token),
            )
            .await
            .expect("the challenger withdraws its own challenge");
            assert_eq!(resolution(&pool, insiders).await, withdrawn());
        }
        let e = withdraw_challenge(&server, &owner_viewer, params(insiders), Some(&owner_token))
            .await
            .expect_err("the claim's owner did not file it");
        refuse("the claim's owner over http", e);
        let e = withdraw_challenge(&server, &server_viewer, params(insiders), None)
            .await
            .expect_err("the server's agent did not file it");
        refuse("a stranger on stdio", e);
        let expected = if withdrawn_yet {
            withdrawn()
        } else {
            pending()
        };
        assert_eq!(
            resolution(&pool, insiders).await,
            expected,
            "no refusal wrote anything"
        );
    }

    let named = serde_json::from_value::<WithdrawChallengeParams>(serde_json::json!({
        "challenge_id": insiders,
        "challenger_id": owner,
    }));
    assert!(
        named.is_err(),
        "a caller-named challenger is refused, not silently ignored"
    );
}

/// A settled challenge keeps its verdict: the challenger's withdrawal of an
/// `accepted` or `rejected` challenge is refused by name, nothing written.
#[sqlx::test(migrations = "../../migrations")]
async fn a_settled_challenge_is_not_withdrawn(pool: PgPool) {
    let (server, _agent, _viewer) = app_role_server(&pool).await;
    let (owner, owner_token, owner_viewer) = seed_caller(&pool, &["claims:write"]).await;
    let owner_group = personal_group_of(&pool, owner).await;
    let (_outsider, out_token, out_viewer) = seed_caller(&pool, &["claims:write"]).await;
    let claim = claim_in(
        &pool,
        owner,
        owner_group,
        "public",
        "owner's claim, settled",
    )
    .await;

    for verdict in ["accepted", "rejected"] {
        let id = file(&server, &out_viewer, Some(&out_token), claim).await;
        resolve_challenge(
            &server,
            &owner_viewer,
            ResolveChallengeParams {
                challenge_id: id.to_string(),
                state: verdict.to_string(),
                resolution_details: None,
                reasoning: None,
                evidence: None,
            },
            Some(&owner_token),
        )
        .await
        .unwrap_or_else(|e| panic!("{verdict}: the claim's owner settles it: {e:?}"));
        let before = resolution(&pool, id).await;
        assert_eq!(before.0, verdict, "CALIBRATION: settled through the tool");

        let e = withdraw_challenge(&server, &out_viewer, params(id), Some(&out_token))
            .await
            .expect_err("a settled verdict stands");
        assert_eq!(e.code, ErrorCode::INVALID_REQUEST, "{verdict}: {e:?}");
        assert_eq!(
            e.data.expect("data")["error"],
            "challenge_settled",
            "{verdict}"
        );
        assert_eq!(
            resolution(&pool, id).await,
            before,
            "{verdict}: nothing written"
        );
    }
}

/// A challenge on a claim the caller cannot read answers EXACTLY like a random
/// id on both transports (code, text with the id replaced, data), and nothing
/// is written. Calibration: the same callers on a readable challenge they did
/// not file get `not_challenger`, so the tool reads and refuses by name, and
/// "not found" is told apart from a refusal.
#[sqlx::test(migrations = "../../migrations")]
async fn an_unreadable_challenge_answers_exactly_as_a_nonexistent_one(pool: PgPool) {
    let (server, _agent, viewer) = app_role_server(&pool).await;
    let (author, author_token, author_viewer) = seed_caller(&pool, &["claims:write"]).await;
    let author_group = personal_group_of(&pool, author).await;
    let private = claim_in(&pool, author, author_group, "group", "withdraw hidden").await;
    let public = claim_in(&pool, author, author_group, "public", "withdraw readable").await;
    let hidden = file(&server, &author_viewer, Some(&author_token), private).await;
    let readable = file(&server, &author_viewer, Some(&author_token), public).await;
    let missing = Uuid::new_v4();
    let (_caller, token, caller_viewer) = seed_caller(&pool, &["claims:write"]).await;

    let shape = |e: &rmcp::ErrorData, id: Uuid| {
        (
            e.code,
            e.message.replace(&id.to_string(), "<id>"),
            e.data
                .as_ref()
                .map(|d| d.to_string().replace(&id.to_string(), "<id>")),
        )
    };
    for (arm, v, auth) in [
        ("stdio", &viewer, None),
        ("http", &caller_viewer, Some(&token)),
    ] {
        let on_readable = withdraw_challenge(&server, v, params(readable), auth)
            .await
            .expect_err("a readable challenge the caller did not file");
        assert_eq!(
            on_readable.data.expect("data")["error"],
            "not_challenger",
            "{arm}: CALIBRATION"
        );
        let on_hidden = withdraw_challenge(&server, v, params(hidden), auth)
            .await
            .expect_err("an unreadable challenge");
        let on_missing = withdraw_challenge(&server, v, params(missing), auth)
            .await
            .expect_err("a nonexistent challenge");
        assert_eq!(
            shape(&on_hidden, hidden),
            shape(&on_missing, missing),
            "{arm}: an unreadable challenge answers exactly as a nonexistent one"
        );
        assert!(
            on_missing.message.contains("not found"),
            "{arm}: positive pin on the shared text: {on_missing:?}"
        );
    }
    assert_eq!(
        resolution(&pool, hidden).await,
        pending(),
        "nothing written"
    );
    assert_eq!(resolution(&pool, readable).await, pending());
}
