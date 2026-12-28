#![cfg(feature = "db")]
//! The HTTP twins of MCP WRITE tools (backlog fff61b9e; Explorer spec
//! 2026-09-15 section 8.2) write what the tool writes, author it as the
//! token's agent, and refuse what the tool refuses.
//!
//! | route | MCP tool |
//! |---|---|
//! | `POST /api/v1/ingest/document` | `ingest_document_inline` |
//! | `POST /api/v1/ingest/document/spine` | `ingest_document_spine` |
//!
//! Both surfaces run on ONE `epigraph_app` `ScopedPool`, so row security is
//! live. The router carries an API signing key of its own, different from the
//! MCP server's, so "signed by the API" and "authored by the caller" are each
//! falsifiable. The harness superuser `pool` only seeds and reads state back.
//! Every text here is synthetic.

mod common;

#[path = "viewer_fixture.rs"]
mod fixture;

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Router;
use epigraph_api::edge_signer::{self, ApiEdgeSigner};
use epigraph_api::ingest_walks::IngestWalks;
use epigraph_api::routes::mcp_write_twins::{AUTHOR_WALK_RUNNING, TOO_MANY_WALKS};
use epigraph_api::{create_router, ApiConfig, AppState};
use epigraph_auth::AuthContext;
use epigraph_crypto::AgentSigner;
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_embeddings::{EmbeddingConfig, MockProvider};
use epigraph_mcp::{tools, EpiGraphMcpFull};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

const INLINE: &str = "/api/v1/ingest/document";
const SPINE: &str = "/api/v1/ingest/document/spine";

struct Surfaces {
    router: Router,
    /// The state the router runs on.
    state: AppState,
    server: EpiGraphMcpFull,
    /// The agent the API's own signing key signs for.
    signer: Uuid,
}

/// The router (with a signing key when `keyed`) and the MCP server, both over
/// one app-role `ScopedPool`.
async fn surfaces_keyed(pool: &PgPool, keyed: bool) -> Surfaces {
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(pool)
            .await
            .expect("read epigraph_app");
    assert!(
        !bypassrls,
        "epigraph_app holds BYPASSRLS: tests are vacuous"
    );
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let raw = fixture::downgraded_pool(pool, "epigraph_app").await;

    // The key is an `agent_keys` SIGNING key of an agent whose own public key is
    // another one, as after a rotation: a context that looked its signer up by
    // identity key would name a different agent.
    let key = AgentSigner::from_bytes(&[0x63u8; 32]).expect("API key");
    let mut signer = Uuid::nil();
    let mut edge_signer = None;
    if keyed {
        let (owner, _) = fixture::seed_agent_with_group(pool, "wt-api-signer").await;
        sqlx::query(
            "INSERT INTO agent_keys (agent_id, public_key, key_type, status, valid_from) \
             VALUES ($1, $2, 'signing', 'active', now() - interval '1 minute')",
        )
        .bind(owner)
        .bind(key.public_key().as_slice())
        .execute(pool)
        .await
        .expect("register the API key as a signing key");
        signer = edge_signer::resolve_signer_agent(pool, &key)
            .await
            .expect("the API signer agent");
        assert_eq!(signer, owner, "boot names the key's registered agent");
        edge_signer = Some(Arc::new(ApiEdgeSigner::new(key, signer)));
    }
    let mut state = AppState::with_db(raw.clone(), ApiConfig::default())
        .with_dev_jwt_fallback()
        .with_edge_signer(edge_signer);
    state.scoped = Some(scoped.clone());
    state
        .load_entity_type_cache()
        .await
        .expect("load the entity-type cache");

    let mcp_key = AgentSigner::from_bytes(&[0x5Bu8; 32]).expect("MCP key");
    let embedder =
        epigraph_mcp::embed::McpEmbedder::new(raw.clone(), None).with_scoped_pool(scoped.clone());
    Surfaces {
        router: create_router(state.clone()),
        state,
        server: EpiGraphMcpFull::new(raw, mcp_key, embedder, false).with_scoped_pool(scoped),
        signer,
    }
}

async fn surfaces(pool: &PgPool) -> Surfaces {
    surfaces_keyed(pool, true).await
}

async fn post(
    router: &Router,
    path: &str,
    token: Option<&str>,
    body: &Value,
) -> (StatusCode, Value) {
    let mut req = Request::builder()
        .method("POST")
        .uri(path)
        .header("content-type", "application/json");
    if let Some(t) = token {
        req = req.header("authorization", format!("Bearer {t}"));
    }
    let resp = router
        .clone()
        .oneshot(req.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned())),
    )
}

fn writer(agent: Uuid) -> String {
    common::mint_token_with_agent(&["claims:read", "claims:write"], agent)
}

/// The MCP request context of the token [`writer`] mints.
fn mcp_auth(agent: Uuid) -> AuthContext {
    AuthContext {
        client_id: Uuid::new_v4(),
        agent_id: Some(agent),
        owner_id: None,
        client_type: epigraph_auth::ClientType::Agent,
        scopes: vec!["claims:read".to_string(), "claims:write".to_string()],
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    }
}

/// The MCP tool `path` is the twin of, called as `agent` with `args`: its
/// JSON, or its error message.
async fn tool(
    server: &EpiGraphMcpFull,
    path: &str,
    agent: Uuid,
    args: &Value,
) -> Result<Value, String> {
    let auth = mcp_auth(agent);
    let viewer = tools::viewer::request_viewer(server, Some(&auth))
        .await
        .expect("the MCP viewer");
    let out = if path == INLINE {
        tools::ingestion::ingest_document_inline(
            server,
            &viewer,
            serde_json::from_value(args.clone()).expect("inline params"),
            Some(&auth),
        )
        .await
    } else {
        tools::ingestion::ingest_document_spine(
            server,
            &viewer,
            serde_json::from_value(args.clone()).expect("spine params"),
            Some(&auth),
        )
        .await
    }
    .map_err(|e| e.message.to_string())?;
    let text = out.content[0].as_text().expect("a text block").text.clone();
    Ok(serde_json::from_str(&text).expect("the tool's text is JSON"))
}

/// A request body: a one-paragraph document, with an atom when the route
/// writes atoms, plus `extra`'s parameters.
fn body(path: &str, doi: &str, extra: Value) -> Value {
    let (atoms, generality) = if path == INLINE {
        (json!([format!("Write twin atom {doi}")]), json!([3]))
    } else {
        (json!([]), json!([]))
    };
    let mut out = json!({ "extraction": {
        "source": { "title": format!("Write twin {doi}"), "doi": doi,
                    "source_type": "Paper", "authors": [] },
        "thesis": format!("Write twin thesis {doi}"),
        "thesis_derivation": "TopDown",
        "sections": [{ "title": "S", "paragraphs": [{
            "text": format!("Write twin paragraph {doi}"),
            "atoms": atoms, "generality": generality, "confidence": 0.8
        }]}],
        "relationships": []
    }});
    for (k, v) in extra.as_object().expect("an object of parameters") {
        out[k] = v.clone();
    }
    out
}

/// `(author, signer, owner group, visibility, signed)` of every claim of `doi`.
async fn claims_of(pool: &PgPool, doi: &str) -> Vec<(Uuid, Option<Uuid>, Uuid, String, bool)> {
    sqlx::query_as(
        "SELECT agent_id, signer_id, owner_group_id, visibility::text, signature IS NOT NULL \
           FROM claims WHERE $1 = ANY(labels)",
    )
    .bind(format!("doi:{doi}"))
    .fetch_all(pool)
    .await
    .expect("claims of the document")
}

async fn papers_of(pool: &PgPool, doi: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM papers WHERE doi = $1")
        .bind(doi)
        .fetch_one(pool)
        .await
        .expect("papers")
}

/// `(claims with a vector, belief rows)` of `doi`.
async fn embedded_and_bbas(pool: &PgPool, doi: &str) -> (i64, i64) {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM claims \
                  WHERE $1 = ANY(labels) AND embedding IS NOT NULL), \
                (SELECT count(*) FROM mass_functions m JOIN claims c ON c.id = m.claim_id \
                  WHERE $1 = ANY(c.labels))",
    )
    .bind(format!("doi:{doi}"))
    .fetch_one(pool)
    .await
    .expect("vectors and belief rows")
}

/// Poll `check` until it holds, for at most 30 seconds.
async fn eventually<F, Fut>(what: &str, check: F)
where
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    for _ in 0..300 {
        if check().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("never happened: {what}");
}

/// Hold writes to `table` off until the returned transaction ends.
async fn hold_writes(
    pool: &PgPool,
    table: &'static str,
) -> sqlx::Transaction<'static, sqlx::Postgres> {
    let mut lock = pool.begin().await.expect("a lock transaction");
    sqlx::query(&format!("LOCK TABLE {table} IN EXCLUSIVE MODE"))
        .execute(&mut *lock)
        .await
        .expect("lock");
    lock
}

/// How many sessions of this database wait for a lock on `table`.
async fn waiting_on(pool: &PgPool, table: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM pg_locks \
          WHERE NOT granted AND relation = to_regclass($1) \
            AND database = (SELECT oid FROM pg_database WHERE datname = current_database())",
    )
    .bind(table)
    .fetch_one(pool)
    .await
    .expect("pg_locks")
}

async fn assert_nothing_written(pool: &PgPool, doi: &str, what: &str) {
    assert_eq!(papers_of(pool, doi).await, 0, "{what}: a papers row");
    assert_eq!(claims_of(pool, doi).await, vec![], "{what}: claims");
}

/// The text a refusal carries to the HTTP caller.
fn refusal_text(body: &Value) -> String {
    ["message", "reason"]
        .iter()
        .find_map(|k| body["details"][k].as_str())
        .unwrap_or_else(|| panic!("a refusal carries its text: {body}"))
        .to_string()
}

/// The tool's message without the correlation id its server adds to a database
/// refusal, which is per call and names that server's own log.
fn without_correlation_id(message: &str) -> String {
    match message.split_once(" (correlation id ") {
        Some((head, tail)) => {
            let (_, rest) = tail.split_once(')').expect("the id's parenthesis closes");
            format!("{head}{rest}")
        }
        None => message.to_string(),
    }
}

/// An answer with the two fields that name the caller's own rows blanked.
fn comparable(mut answer: Value) -> Value {
    for field in ["paper_id", "ingested_by"] {
        assert!(answer[field].is_string(), "{field} is reported: {answer}");
        answer[field] = json!("*");
    }
    answer
}

/// A member's team ingest over HTTP: authored by the TOKEN's agent, signed by
/// the API's key, owned by the team, unreadable to a stranger; and the answer
/// is the tool's own for the same document ingested by another team's member.
#[sqlx::test(migrations = "../../migrations")]
async fn a_team_ingest_is_the_callers_signed_by_the_api_and_the_teams_only(pool: PgPool) {
    let s = surfaces(&pool).await;
    let (member, _) = fixture::seed_human_operator(&pool, "wt-member").await;
    let (other, _) = fixture::seed_human_operator(&pool, "wt-other").await;
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "wt-stranger").await;
    let team = fixture::verb_team_group(&pool, "write twin team", member).await;
    let other_team = fixture::verb_team_group(&pool, "write twin other team", other).await;

    for (path, doi, claims) in [
        (INLINE, "10.9999/wt-team-inline", 4),
        (SPINE, "10.9999/wt-team-spine", 3),
    ] {
        let (status, answer) = post(
            &s.router,
            path,
            Some(&writer(member)),
            &body(path, doi, json!({ "visibility": "team", "group_id": team })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{path}: {answer}");
        assert_eq!(answer["ingested_by"], member.to_string(), "{path}");

        let rows = claims_of(&pool, doi).await;
        assert_eq!(rows.len(), claims, "{path}: {rows:?}");
        for row in &rows {
            assert_eq!(
                *row,
                (member, Some(s.signer), team, "group".to_string(), true),
                "{path}: authored by the token's agent, signed by the API, owned by the team"
            );
        }
        // Every edge the ingest wrote is signed by the API's key too.
        let foreign: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM edges e WHERE e.signer_id IS DISTINCT FROM $2 \
               AND (e.source_id IN (SELECT id FROM claims WHERE $1 = ANY(labels)) \
                 OR e.target_id IN (SELECT id FROM claims WHERE $1 = ANY(labels)))",
        )
        .bind(format!("doi:{doi}"))
        .bind(s.signer)
        .fetch_one(&pool)
        .await
        .expect("edges");
        assert_eq!(foreign, 0, "{path}: edges not signed by the API");

        // The stranger is answered as for a document nobody holds; a member is
        // not, so the reading is not vacuous.
        for (who, agent, sees) in [("member", member, true), ("stranger", stranger, false)] {
            let id: Uuid =
                sqlx::query_scalar("SELECT id FROM claims WHERE $1 = ANY(labels) LIMIT 1")
                    .bind(format!("doi:{doi}"))
                    .fetch_one(&pool)
                    .await
                    .expect("a claim");
            let resp = s
                .router
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(format!("/api/v1/claims/{id}/verify"))
                        .header("authorization", format!("Bearer {}", writer(agent)))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let expected = if sees {
                StatusCode::OK
            } else {
                StatusCode::NOT_FOUND
            };
            assert_eq!(resp.status(), expected, "{path}: {who}");
        }

        let by_tool = tool(
            &s.server,
            path,
            other,
            &body(
                path,
                doi,
                json!({ "visibility": "team", "group_id": other_team }),
            ),
        )
        .await
        .expect("the tool ingests the same document for the other team");
        assert_eq!(
            comparable(answer),
            comparable(by_tool),
            "{path}: the route and the tool disagree"
        );
    }
}

/// The refusals a caller can meet, on both surfaces, with one text, and
/// nothing written by either.
#[sqlx::test(migrations = "../../migrations")]
async fn refusals_carry_the_tools_text_and_write_nothing(pool: PgPool) {
    let s = surfaces(&pool).await;
    let (caller, _) = fixture::seed_human_operator(&pool, "wt-refused").await;
    let (admin, _) = fixture::seed_human_operator(&pool, "wt-admin").await;
    let foreign = fixture::verb_team_group(&pool, "not the caller's team", admin).await;
    let read_only = fixture::verb_team_group(&pool, "caller only reads", admin).await;
    fixture::verb_team_group_add(&pool, read_only, caller, "reader").await;

    let bad = StatusCode::BAD_REQUEST;
    for (case, extra, class) in [
        ("visibility", json!({ "visibility": "everyone" }), Some(bad)),
        (
            "workflow",
            json!({ "visibility": "private", "workflow_id": Uuid::new_v4() }),
            None,
        ),
        (
            "foreign",
            json!({ "visibility": "team", "group_id": foreign }),
            None,
        ),
        (
            "reader",
            json!({ "visibility": "team", "group_id": read_only }),
            None,
        ),
        // No licence is recorded, so its text may not be republished (LIC05).
        (
            "licence",
            json!({ "visibility": "public" }),
            Some(StatusCode::FORBIDDEN),
        ),
    ] {
        for path in [INLINE, SPINE] {
            let doi = format!("10.9999/wt-refused-{case}");
            let args = body(path, &doi, extra.clone());
            let refused = tool(&s.server, path, caller, &args)
                .await
                .expect_err("the tool refuses");
            let (status, answer) = post(&s.router, path, Some(&writer(caller)), &args).await;
            match class {
                Some(class) => assert_eq!(status, class, "{case} {path}: {answer}"),
                None => assert!(
                    [bad, StatusCode::FORBIDDEN].contains(&status),
                    "{case} {path}: {status} {answer}"
                ),
            }
            assert_eq!(
                refusal_text(&answer),
                without_correlation_id(&refused),
                "{case} {path}"
            );
            assert_nothing_written(&pool, &doi, &format!("{case} {path}")).await;
        }
    }
}

/// No token is a 401, a token without `claims:write` a 403, and an API with no
/// signing key a 503: each before anything is written.
#[sqlx::test(migrations = "../../migrations")]
async fn no_token_no_scope_and_no_key_write_nothing(pool: PgPool) {
    let keyed = surfaces(&pool).await;
    let keyless = surfaces_keyed(&pool, false).await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "wt-gates").await;
    let reader = common::mint_token_with_agent(&["claims:read"], agent);
    let full = writer(agent);
    for (path, doi) in [
        (INLINE, "10.9999/wt-gates-inline"),
        (SPINE, "10.9999/wt-gates-spine"),
    ] {
        let args = body(path, doi, json!({ "visibility": "private" }));
        for (what, router, token, expected) in [
            ("no token", &keyed.router, None, StatusCode::UNAUTHORIZED),
            (
                "read scope",
                &keyed.router,
                Some(&reader),
                StatusCode::FORBIDDEN,
            ),
            (
                "no key",
                &keyless.router,
                Some(&full),
                StatusCode::SERVICE_UNAVAILABLE,
            ),
        ] {
            let (status, answer) = post(router, path, token.map(String::as_str), &args).await;
            assert_eq!(status, expected, "{path} {what}: {answer}");
            assert_nothing_written(&pool, doi, &format!("{path} {what}")).await;
        }
        // Control: the same body, keyed and scoped, is written.
        let (status, answer) = post(&keyed.router, path, Some(&full), &args).await;
        assert_eq!(status, StatusCode::OK, "{path}: {answer}");
        assert_eq!(papers_of(&pool, doi).await, 1, "{path}");
    }
}

/// `wait: false` is a 202 with the tool's `queued` body, and the walk then
/// lands under the announced id, still the caller's.
#[sqlx::test(migrations = "../../migrations")]
async fn a_queued_ingest_is_accepted_and_lands_as_the_caller(pool: PgPool) {
    let s = surfaces(&pool).await;
    let (caller, home) = fixture::seed_agent_with_group(&pool, "wt-queued").await;
    let doi = "10.9999/wt-queued";
    let args = body(
        INLINE,
        doi,
        json!({ "visibility": "private", "wait": false }),
    );
    let (status, answer) = post(&s.router, INLINE, Some(&writer(caller)), &args).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    assert_eq!(answer["status"], "queued", "{answer}");
    assert_eq!(answer["document_key"], doi, "{answer}");

    let mut rows = Vec::new();
    for _ in 0..120 {
        rows = claims_of(&pool, doi).await;
        if !rows.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    assert_eq!(rows.len(), 4, "the detached walk landed whole: {rows:?}");
    for row in &rows {
        assert_eq!(
            *row,
            (caller, Some(s.signer), home, "group".to_string(), true)
        );
    }
    let paper: Uuid = sqlx::query_scalar("SELECT id FROM papers WHERE doi = $1")
        .bind(doi)
        .fetch_one(&pool)
        .await
        .expect("the paper");
    assert_eq!(answer["paper_id"], paper.to_string());
}

/// A request dropped mid-walk (a client that disconnects, the request
/// timeout) does not cut the walk short. The inline ingest is dropped AFTER
/// its commit, held before its belief rows: its claims still get their belief
/// rows and vectors. The spine is dropped before its commit, and still lands.
#[sqlx::test(migrations = "../../migrations")]
async fn a_dropped_request_does_not_cut_the_walk_short(pool: PgPool) {
    let s = surfaces(&pool).await;
    // The same state with a provider that may store claim vectors (the vectors
    // are synthetic). It shares the walk permits.
    let router = create_router(
        s.state
            .clone()
            .with_embedding_service(Arc::new(MockProvider::new(EmbeddingConfig::openai(1536)))),
    );
    let limit = s.state.ingest_walks.available_permits();
    let (caller, _) = fixture::seed_agent_with_group(&pool, "wt-dropped").await;
    for (path, doi, held, claims, bbas) in [
        // Two atoms and the factor of the relationship between them.
        (INLINE, "10.9999/wt-dropped-inline", "mass_functions", 5, 3),
        (SPINE, "10.9999/wt-dropped-spine", "papers", 3, 0),
    ] {
        let mut args = body(path, doi, json!({ "visibility": "private" }));
        if path == INLINE {
            let atom = "sections[0].paragraphs[0].atoms";
            args["extraction"]["sections"][0]["paragraphs"][0]["atoms"] =
                json!([format!("Atom one {doi}"), format!("Atom two {doi}")]);
            args["extraction"]["sections"][0]["paragraphs"][0]["generality"] = json!([3, 3]);
            args["extraction"]["relationships"] = json!([{
                "source_path": format!("{atom}[0]"),
                "target_path": format!("{atom}[1]"),
                "relationship": "supports"
            }]);
        }
        let lock = hold_writes(&pool, held).await;
        let (router, token) = (router.clone(), writer(caller));
        let request = tokio::spawn(async move { post(&router, path, Some(&token), &args).await });
        eventually("the walk reaches the held table", || async {
            waiting_on(&pool, held).await > 0
        })
        .await;
        // The premise of each arm: the inline walk has committed its claims.
        assert_eq!(
            claims_of(&pool, doi).await.len(),
            if path == INLINE { claims } else { 0 },
            "{path}: what is committed when the request is dropped"
        );
        request.abort();
        assert!(
            request.await.expect_err("aborted").is_cancelled(),
            "{path}: the request was still open"
        );
        assert_eq!(
            s.state.ingest_walks.available_permits(),
            limit - 1,
            "{path}: the walk still counts against the limit"
        );
        lock.rollback().await.expect("release");

        eventually("the walk finishes and embeds", || async {
            embedded_and_bbas(&pool, doi).await == (claims as i64, bbas)
        })
        .await;
        assert_eq!(claims_of(&pool, doi).await.len(), claims, "{path}");
        assert_eq!(s.state.ingest_walks.available_permits(), limit, "{path}");
    }
}

/// An author with no live write authority over its home group is refused with
/// the tool's reason, not a redacted 500: a revoked membership, a read-only
/// one, and a read-only one held by an author who can still write a team.
#[sqlx::test(migrations = "../../migrations")]
async fn an_author_who_cannot_write_its_home_group_is_told_so(pool: PgPool) {
    let s = surfaces(&pool).await;
    let revoke = "UPDATE group_memberships SET revoked_at = now() \
                   WHERE group_id = $1 AND agent_id = $2";
    let demote = "UPDATE group_memberships SET role = 'reader' \
                   WHERE group_id = $1 AND agent_id = $2";
    for (case, sql, in_a_team, says) in [
        (
            "revoked",
            revoke,
            false,
            "no live writable group membership",
        ),
        ("reader", demote, false, "no live writable group membership"),
        ("team-writer", demote, true, "READ-ONLY membership"),
    ] {
        let (author, home) = fixture::seed_human_operator(&pool, &format!("wt-home-{case}")).await;
        if in_a_team {
            fixture::verb_team_group(&pool, "a team the author still writes", author).await;
        }
        let changed = sqlx::query(sql)
            .bind(home)
            .bind(author)
            .execute(&pool)
            .await
            .expect("change the home membership");
        assert_eq!(changed.rows_affected(), 1, "{case}");
        for path in [INLINE, SPINE] {
            let doi = format!("10.9999/wt-home-{case}");
            let args = body(path, &doi, json!({ "visibility": "private" }));
            let refused = tool(&s.server, path, author, &args)
                .await
                .expect_err("the tool refuses");
            let (status, answer) = post(&s.router, path, Some(&writer(author)), &args).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{case} {path}: {answer}");
            let text = refusal_text(&answer);
            assert_eq!(text, without_correlation_id(&refused), "{case} {path}");
            assert!(text.contains(says), "{case} {path}: {text}");
            assert_nothing_written(&pool, &doi, &format!("{case} {path}")).await;
        }
    }
}

/// Queued walks take their permits and no more: past the limit both routes
/// answer 503 with `Retry-After` and write nothing, a malformed request is
/// still told what is wrong, another caller's read is still answered, and the
/// permits come back when the walks end.
#[sqlx::test(migrations = "../../migrations")]
async fn walks_past_the_limit_are_refused_and_reads_still_answer(pool: PgPool) {
    let s = surfaces(&pool).await;
    let limit = s.state.ingest_walks.available_permits();
    assert_eq!(
        limit,
        epigraph_api::state::ingest_walk_limit(s.state.db_pool.options().get_max_connections())
    );
    // One author per walk: an author's second is refused for another reason.
    let mut authors = Vec::new();
    for i in 0..=limit {
        authors.push(
            fixture::seed_agent_with_group(&pool, &format!("wt-limit-{i}"))
                .await
                .0,
        );
    }
    let token = writer(authors[limit]);
    let (reader, _) = fixture::seed_agent_with_group(&pool, "wt-limit-reader").await;
    let private = |wait: bool| json!({ "visibility": "private", "wait": wait });

    let lock = hold_writes(&pool, "papers").await;
    for (i, author) in authors[..limit].iter().enumerate() {
        let args = body(INLINE, &format!("10.9999/wt-limit-{i}"), private(false));
        let (status, answer) = post(&s.router, INLINE, Some(&writer(*author)), &args).await;
        assert_eq!(status, StatusCode::ACCEPTED, "walk {i}: {answer}");
    }
    eventually("every queued walk is running", || async {
        waiting_on(&pool, "papers").await == limit as i64
    })
    .await;

    for (path, wait) in [(INLINE, false), (INLINE, true), (SPINE, true)] {
        let doi = "10.9999/wt-limit-over";
        let request = Request::builder()
            .method("POST")
            .uri(path)
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::from(body(path, doi, private(wait)).to_string()))
            .unwrap();
        let resp = s.router.clone().oneshot(request).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "{path} wait={wait}"
        );
        let after = resp.headers().get("retry-after").expect("Retry-After");
        assert!(
            after.to_str().unwrap().parse::<u32>().unwrap() > 0,
            "{path}: {after:?}"
        );
        let answer = resp.into_body().collect().await.unwrap().to_bytes();
        let answer: Value = serde_json::from_slice(&answer).expect("a JSON body");
        assert_eq!(answer["details"]["service"], TOO_MANY_WALKS, "{answer}");
        assert_nothing_written(&pool, doi, path).await;
    }
    let malformed = body(
        INLINE,
        "10.9999/wt-limit-bad",
        json!({ "visibility": "everyone" }),
    );
    let (status, answer) = post(&s.router, INLINE, Some(&token), &malformed).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");

    let read = Request::builder()
        .uri("/api/v1/claims?limit=1")
        .header("authorization", format!("Bearer {}", writer(reader)))
        .body(Body::empty())
        .unwrap();
    let read = tokio::time::timeout(Duration::from_secs(10), s.router.clone().oneshot(read))
        .await
        .expect("a read is answered while the walks run")
        .unwrap();
    assert_eq!(read.status(), StatusCode::OK);

    lock.rollback().await.expect("release");
    eventually("the permits come back", || async {
        s.state.ingest_walks.available_permits() == limit
    })
    .await;
    for i in 0..limit {
        assert_eq!(papers_of(&pool, &format!("10.9999/wt-limit-{i}")).await, 1);
    }
    let after = body(SPINE, "10.9999/wt-limit-after", private(true));
    let (status, answer) = post(&s.router, SPINE, Some(&token), &after).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
}

/// One author cannot hold a second permit while a walk of its own runs, not
/// even by dropping the request and sending the document again, and another
/// author still gets the free one. The refused author gets in again when its
/// walk ends.
#[sqlx::test(migrations = "../../migrations")]
async fn one_author_runs_one_walk_and_another_author_still_gets_in(pool: PgPool) {
    let mut s = surfaces(&pool).await;
    // The harness pool is small enough to allow one walk, so two are set here:
    // with one, the total would refuse everything below.
    s.state.ingest_walks = IngestWalks::new(2);
    let router = create_router(s.state.clone());
    let (greedy, _) = fixture::seed_agent_with_group(&pool, "wt-fair-greedy").await;
    let (other, _) = fixture::seed_agent_with_group(&pool, "wt-fair-other").await;
    let private = |wait: bool| json!({ "visibility": "private", "wait": wait });
    let (first, second) = ("10.9999/wt-fair-first", "10.9999/wt-fair-second");

    let lock = hold_writes(&pool, "papers").await;
    let request = {
        let (router, token) = (router.clone(), writer(greedy));
        let args = body(INLINE, first, private(true));
        tokio::spawn(async move { post(&router, INLINE, Some(&token), &args).await })
    };
    eventually("the first walk is running", || async {
        waiting_on(&pool, "papers").await == 1
    })
    .await;
    request.abort();
    assert!(request.await.expect_err("aborted").is_cancelled());

    for (path, doi, wait) in [
        (INLINE, first, true),
        (INLINE, second, false),
        (INLINE, second, true),
        (SPINE, second, true),
    ] {
        let args = body(path, doi, private(wait));
        // Bounded: a walk let in here would wait on the held table for good.
        let (status, answer) = tokio::time::timeout(
            Duration::from_secs(20),
            post(&router, path, Some(&writer(greedy)), &args),
        )
        .await
        .unwrap_or_else(|_| panic!("{path} {doi} wait={wait}: a second walk was let in"));
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{path}: {answer}");
        assert_eq!(answer["details"]["service"], AUTHOR_WALK_RUNNING);
        assert_eq!(s.state.ingest_walks.available_permits(), 1, "{path} {doi}");
        assert_nothing_written(&pool, doi, path).await;
    }

    let theirs = body(INLINE, "10.9999/wt-fair-other", private(false));
    let (status, answer) = post(&router, INLINE, Some(&writer(other)), &theirs).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    assert_eq!(s.state.ingest_walks.available_permits(), 0);

    lock.rollback().await.expect("release");
    eventually("both walks end", || async {
        s.state.ingest_walks.available_permits() == 2
    })
    .await;
    for doi in [first, "10.9999/wt-fair-other"] {
        assert_eq!(papers_of(&pool, doi).await, 1, "{doi}");
    }
    let again = body(SPINE, second, private(true));
    let (status, answer) = post(&router, SPINE, Some(&writer(greedy)), &again).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
}
