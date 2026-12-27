//! The review queue over HTTP (migration 417, backlog d24e7189), through the
//! real router with every pool on the application role: a member of a team
//! stages a claim and a link, another writer of the team commits them, and
//! only then does a belief move.
#![cfg(feature = "db")]

#[allow(dead_code)]
mod common;
#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_api::state::{ApiConfig, AppState};
use epigraph_db::{ScopedPool, SessionGucMode};
use reqwest::Method;
use serde_json::{json, Value};
use sqlx::PgPool;
use std::net::SocketAddr;
use uuid::Uuid;

const ALL: &[&str] = &["claims:read", "claims:write", "edges:write"];

/// (belief, plausibility, betp).
type Cache = (Option<f64>, Option<f64>, Option<f64>);

struct World {
    addr: SocketAddr,
    team: Uuid,
    /// Writes for the team; stages.
    author: Uuid,
    /// Writes for the team; reviews.
    colleague: Uuid,
    /// Reads the team's rows only.
    reader: Uuid,
    outsider: Uuid,
}

async fn team(pool: &PgPool) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO groups (id, display_name, did_key, public_key, kind) \
         VALUES ($1, 'review-team', 'did:epigraph:test-team:' || $1::text, $2, 'team')",
    )
    .bind(id)
    .bind(id.as_bytes().repeat(2))
    .execute(pool)
    .await
    .expect("seed team");
    id
}

async fn world(pool: &PgPool) -> World {
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let state = AppState::with_scoped_pool(scoped, ApiConfig::default()).with_dev_jwt_fallback();
    state
        .load_entity_type_cache()
        .await
        .expect("load the entity-type cache");
    let app = epigraph_api::routes::create_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app.into_make_service()).await });

    let (author, _) = fixture::seed_agent_with_group(pool, "review-author").await;
    let (colleague, _) = fixture::seed_agent_with_group(pool, "review-colleague").await;
    let (reader, _) = fixture::seed_agent_with_group(pool, "review-reader").await;
    let (outsider, _) = fixture::seed_agent_with_group(pool, "review-outsider").await;
    let team = team(pool).await;
    for (agent, role) in [
        (author, "writer"),
        (colleague, "writer"),
        (reader, "reader"),
    ] {
        sqlx::query(
            "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
             VALUES ($1, $2, ''::bytea, 0, $3)",
        )
        .bind(team)
        .bind(agent)
        .bind(role)
        .execute(pool)
        .await
        .expect("seed membership");
    }
    World {
        addr,
        team,
        author,
        colleague,
        reader,
        outsider,
    }
}

impl World {
    async fn call(
        &self,
        method: Method,
        path: &str,
        agent: Uuid,
        scopes: &[&str],
        body: Option<Value>,
    ) -> (u16, Value) {
        let mut request = reqwest::Client::new()
            .request(method, format!("http://{}{path}", self.addr))
            .bearer_auth(common::mint_token_with_agent(scopes, agent));
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.expect("request");
        let status = response.status().as_u16();
        let text = response.text().await.expect("body");
        (
            status,
            serde_json::from_str(&text).unwrap_or(Value::String(text)),
        )
    }

    async fn post(&self, path: &str, agent: Uuid, body: Value) -> (u16, Value) {
        self.call(Method::POST, path, agent, ALL, Some(body)).await
    }

    /// A team claim: live, or staged for review.
    async fn claim(&self, text: &str, staged: bool) -> Uuid {
        let path = if staged {
            "/api/v1/candidates/claims"
        } else {
            "/api/v1/claims"
        };
        let body = json!({
            "content": text, "agent_id": self.author, "visibility": "team", "group_id": self.team,
        });
        let (status, out) = self.post(path, self.author, body).await;
        assert_eq!(status, 200, "{path}: {out}");
        assert_eq!(out["owner_group_id"], json!(self.team), "{out}");
        assert_eq!(
            out["candidate_state"],
            if staged {
                json!("candidate")
            } else {
                Value::Null
            }
        );
        id(&out)
    }

    /// `source` supports `target`: live, or staged for review.
    async fn link(&self, source: Uuid, target: Uuid, staged: bool) -> Uuid {
        let (path, body) = if staged {
            (
                "/api/v1/candidates/edges",
                json!({"source_id": source, "target_id": target, "relationship": "supports"}),
            )
        } else {
            (
                "/api/v1/edges",
                json!({
                    "source_id": source, "source_type": "claim",
                    "target_id": target, "target_type": "claim", "relationship": "supports",
                }),
            )
        };
        let (status, out) = self.post(path, self.author, body).await;
        assert_eq!(status, 201, "{path}: {out}");
        id(&out)
    }

    /// `(id, can_decide)` of every candidate `agent` lists, read in pages of
    /// `limit`.
    async fn queue(&self, agent: Uuid, limit: usize) -> Vec<(Uuid, bool)> {
        let mut seen = Vec::new();
        let mut after = String::new();
        loop {
            let path = format!("/api/v1/candidates?limit={limit}{after}");
            let (status, out) = self
                .call(Method::GET, &path, agent, &["claims:read"], None)
                .await;
            assert_eq!(status, 200, "{out}");
            let page = out["items"].as_array().expect("items");
            assert!(page.len() <= limit);
            seen.extend(
                page.iter()
                    .map(|r| (id(r), r["can_decide"].as_bool().expect("can_decide"))),
            );
            match out["next_cursor"].as_str() {
                Some(next) => after = format!("&after={next}"),
                None => return seen,
            }
        }
    }

    async fn decide(&self, kind: &str, agent: Uuid, decision: &str, ids: &[Uuid]) -> Value {
        let (status, out) = self
            .post(
                &format!("/api/v1/candidates/{kind}/decide"),
                agent,
                json!({"ids": ids, "decision": decision, "reason": "reviewed"}),
            )
            .await;
        assert_eq!(status, 200, "{out}");
        out
    }
}

fn id(row: &Value) -> Uuid {
    row["id"]
        .as_str()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("no id in {row}"))
}

/// Give a claim the interval a source needs to move its targets.
async fn believe(pool: &PgPool, claim: Uuid) {
    sqlx::query("UPDATE claims SET belief = 0.7, plausibility = 0.9 WHERE id = $1")
        .bind(claim)
        .execute(pool)
        .await
        .expect("plant the interval");
}

async fn cache(pool: &PgPool, claim: Uuid) -> Cache {
    sqlx::query_as("SELECT belief, plausibility, pignistic_prob FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("read the cache")
}

/// `(state, reason, decided_by)` of a claim or edge.
async fn state(pool: &PgPool, table: &str, id: Uuid) -> (String, Option<String>, Option<Uuid>) {
    sqlx::query_as(&format!(
        "SELECT candidate_state::text, candidate_reason, candidate_decided_by \
           FROM {table} WHERE id = $1"
    ))
    .bind(id)
    .fetch_one(pool)
    .await
    .expect("read the state")
}

async fn count(pool: &PgPool, table: &str) -> i64 {
    sqlx::query_scalar(&format!("SELECT count(*) FROM {table}"))
        .fetch_one(pool)
        .await
        .expect("count")
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_staged_claim_and_link_move_belief_only_once_another_writer_commits_both(pool: PgPool) {
    let w = world(&pool).await;
    let target = w.claim("the pump failed at noon", false).await;
    let source = w.claim("the pressure log drops at noon", true).await;
    believe(&pool, source).await;
    let edge = w.link(source, target, true).await;

    // The queue holds the two rows and not the claim's authorship edge.
    let (authored,): (String,) = sqlx::query_as(
        "SELECT candidate_state::text FROM edges \
          WHERE target_id = $1 AND source_type = 'agent' AND relationship = 'AUTHORED'",
    )
    .bind(source)
    .fetch_one(&pool)
    .await
    .expect("the staged claim's authorship edge");
    assert_eq!(authored, "committed");
    assert_eq!(
        w.queue(w.colleague, 1).await,
        vec![(source, true), (edge, true)]
    );
    assert_eq!(
        w.queue(w.reader, 50).await,
        vec![(source, false), (edge, false)],
        "a reader sees the queue and decides none of it"
    );
    assert!(w.queue(w.outsider, 50).await.is_empty());

    // Neither a reader nor an outsider decides, and neither is told why.
    for agent in [w.reader, w.outsider] {
        for (kind, id) in [("claims", source), ("edges", edge)] {
            let out = w.decide(kind, agent, "commit", &[id]).await;
            assert_eq!(out["decided"], json!([]), "{out}");
            assert_eq!(out["not_decided"], json!([id]), "{out}");
        }
    }
    assert_eq!(state(&pool, "claims", source).await.0, "candidate");
    assert_eq!(state(&pool, "edges", edge).await.0, "candidate");

    // The edge first: its source still waits, so nothing moves.
    let absent = Uuid::new_v4();
    let out = w
        .decide("edges", w.colleague, "commit", &[edge, absent, edge])
        .await;
    assert_eq!(out["decided"], json!([edge]));
    assert_eq!(out["not_decided"], json!([absent]));
    assert_eq!(out["wired_edges"], json!([]));
    assert_eq!(cache(&pool, target).await, (None, None, None));

    // The claim: now its edge has its evidence.
    let out = w.decide("claims", w.colleague, "commit", &[source]).await;
    assert_eq!(out["decided"], json!([source]));
    assert_eq!(out["wired_edges"], json!([edge]));
    assert_eq!(out["refolded_targets"], json!([target]));
    assert_eq!(
        state(&pool, "claims", source).await,
        (
            "committed".into(),
            Some("reviewed".into()),
            Some(w.colleague)
        )
    );

    // The same pair written live ends at the same belief.
    let live_target = w.claim("the pump failed at noon, twin", false).await;
    let live_source = w.claim("the pressure log drops at noon, twin", false).await;
    believe(&pool, live_source).await;
    w.link(live_source, live_target, false).await;
    let live = cache(&pool, live_target).await;
    assert!(live.0.is_some(), "PREMISE: the live link moves its target");
    assert_eq!(cache(&pool, target).await, live);
    assert!(w.queue(w.author, 50).await.is_empty());
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_rejected_link_keeps_its_reason_and_stays_out_of_belief(pool: PgPool) {
    let w = world(&pool).await;
    let target = w.claim("the valve was open", false).await;
    let source = w.claim("the valve sensor read open", false).await;
    believe(&pool, source).await;
    let edge = w.link(source, target, true).await;

    let out = w.decide("edges", w.colleague, "reject", &[edge]).await;
    assert_eq!(out["decided"], json!([edge]));
    assert_eq!(
        state(&pool, "edges", edge).await,
        (
            "rejected".into(),
            Some("reviewed".into()),
            Some(w.colleague)
        )
    );
    // The caller's record, as every edge write route leaves it (the claims
    // above left theirs).
    let calls: Vec<(String, Option<Uuid>)> = sqlx::query_as(
        "SELECT payload->>'tool', actor_id FROM events \
          WHERE event_type = 'tool.invoked' AND payload->>'tool' LIKE '%edge%' \
          ORDER BY graph_version",
    )
    .fetch_all(&pool)
    .await
    .expect("read the call events");
    assert_eq!(
        calls,
        vec![
            ("stage_candidate_edge".to_string(), Some(w.author)),
            ("decide_edges".to_string(), Some(w.colleague)),
        ]
    );
    // Final: a later commit does not take it.
    let out = w.decide("edges", w.colleague, "commit", &[edge]).await;
    assert_eq!(out["not_decided"], json!([edge]));
    assert_eq!(cache(&pool, target).await, (None, None, None));
}

/// The last target's refold fails, so the whole batch is undone, the ids
/// before it included.
#[sqlx::test(migrations = "../../migrations")]
async fn a_batch_that_fails_midway_decides_nothing(pool: PgPool) {
    let w = world(&pool).await;
    let source = w.claim("the boiler tripped", false).await;
    believe(&pool, source).await;
    let mut edges = Vec::new();
    for text in ["the hall went cold", "the alarm rang"] {
        let target = w.claim(text, false).await;
        edges.push((w.link(source, target, true).await, target));
    }
    // The refold that writes this claim's belief is refused.
    let poisoned = edges[1].1;
    sqlx::raw_sql(&format!(
        "CREATE FUNCTION refuse_belief() RETURNS trigger LANGUAGE plpgsql AS \
           $$ BEGIN RAISE EXCEPTION 'refused by the test'; END $$; \
         CREATE TRIGGER refuse_belief BEFORE UPDATE OF belief ON claims FOR EACH ROW \
           WHEN (NEW.id = '{poisoned}') EXECUTE FUNCTION refuse_belief();"
    ))
    .execute(&pool)
    .await
    .expect("install the refusal");

    let ids: Vec<Uuid> = edges.iter().map(|(e, _)| *e).collect();
    let (status, out) = w
        .post(
            "/api/v1/candidates/edges/decide",
            w.colleague,
            json!({"ids": ids, "decision": "commit"}),
        )
        .await;
    assert_eq!(status, 500, "{out}");
    for (edge, target) in &edges {
        assert_eq!(state(&pool, "edges", *edge).await.0, "candidate");
        assert_eq!(cache(&pool, *target).await, (None, None, None));
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_malformed_review_request_is_refused_and_writes_nothing(pool: PgPool) {
    let w = world(&pool).await;
    let a = w.claim("the door was shut", false).await;
    let b = w.claim("the door was locked", false).await;
    let live = w.link(a, b, false).await;
    let before = (count(&pool, "claims").await, count(&pool, "edges").await);

    let too_many: Vec<Uuid> = (0..501).map(|_| Uuid::new_v4()).collect();
    for (body, field) in [
        (json!({"ids": [], "decision": "commit"}), "ids"),
        (json!({"ids": too_many, "decision": "commit"}), "ids"),
        (json!({"ids": [a], "decision": "approve"}), "decision"),
        (json!({"ids": [a], "decision": "reject"}), "reason"),
        (
            json!({"ids": [a], "decision": "commit", "reason": "  "}),
            "reason",
        ),
        (
            json!({"ids": [a], "decision": "commit", "reason": "x".repeat(2001)}),
            "reason",
        ),
    ] {
        for kind in ["claims", "edges"] {
            let path = format!("/api/v1/candidates/{kind}/decide");
            let (status, out) = w.post(&path, w.author, body.clone()).await;
            assert_eq!(status, 400, "{out}");
            assert!(out.to_string().contains(field), "{field}: {out}");
        }
    }
    for query in ["kind=paper", "after=yesterday"] {
        let path = format!("/api/v1/candidates?{query}");
        let (status, out) = w.call(Method::GET, &path, w.author, ALL, None).await;
        assert_eq!(status, 400, "{query}: {out}");
    }

    // A structural link acts as soon as it exists, so it cannot wait.
    let (status, out) = w
        .post(
            "/api/v1/candidates/edges",
            w.author,
            json!({"source_id": b, "target_id": a, "relationship": "decomposes_to"}),
        )
        .await;
    assert_eq!(status, 400, "{out}");
    // Staging never touches a claim or a link that is already there.
    let (status, out) = w
        .post(
            "/api/v1/candidates/edges",
            w.author,
            json!({"source_id": a, "target_id": b, "relationship": "supports"}),
        )
        .await;
    assert_eq!(status, 409, "{out}");
    let (status, out) = w
        .post(
            "/api/v1/candidates/claims",
            w.author,
            json!({"content": "the door was shut", "visibility": "team", "group_id": w.team}),
        )
        .await;
    assert_eq!(status, 409, "{out}");

    assert_eq!(state(&pool, "edges", live).await.0, "committed");
    assert_eq!(state(&pool, "claims", a).await.0, "committed");
    assert_eq!(
        before,
        (count(&pool, "claims").await, count(&pool, "edges").await)
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn each_route_asks_for_its_own_scope(pool: PgPool) {
    let w = world(&pool).await;
    let id = Uuid::new_v4();
    let decide = json!({"ids": [id], "decision": "commit"});
    let link = json!({"source_id": id, "target_id": w.team, "relationship": "supports"});
    let without_edges = &["claims:read", "claims:write"][..];
    let without_claims = &["claims:read", "edges:write"][..];
    for (method, path, scopes, body) in [
        (Method::GET, "", &["claims:write", "edges:write"][..], None),
        (
            Method::POST,
            "/claims/decide",
            without_claims,
            Some(decide.clone()),
        ),
        (Method::POST, "/edges/decide", without_edges, Some(decide)),
        (
            Method::POST,
            "/claims",
            without_claims,
            Some(json!({"content": "x"})),
        ),
        (Method::POST, "/edges", without_edges, Some(link)),
    ] {
        let path = format!("/api/v1/candidates{path}");
        let (status, out) = w.call(method, &path, w.author, scopes, body).await;
        assert_eq!(status, 403, "{path}: {out}");
    }
}

/// The live twin of `World::claim` and `World::link`, with the answer.
impl World {
    async fn live_claim(&self, agent: Uuid, text: &str) -> (u16, Value) {
        let body = json!({
            "content": text, "agent_id": agent, "visibility": "team", "group_id": self.team,
        });
        self.post("/api/v1/claims", agent, body).await
    }

    async fn live_link(
        &self,
        agent: Uuid,
        a: Uuid,
        b: Uuid,
        rel: &str,
        dedup: bool,
    ) -> (u16, Value) {
        let body = json!({
            "source_id": a, "source_type": "claim", "target_id": b, "target_type": "claim",
            "relationship": rel, "if_not_exists": dedup,
        });
        self.post("/api/v1/edges", agent, body).await
    }
}

/// A rejection does not stop the same claim and link from being written live:
/// they are new rows, committed and wired as any live write, beside the
/// rejected ones, whose record stands.
#[sqlx::test(migrations = "../../migrations")]
async fn a_live_write_over_a_rejected_candidate_is_a_fresh_live_write(pool: PgPool) {
    let w = world(&pool).await;
    let target = w.claim("the fan stopped at dusk", false).await;
    let source_text = "the fan log ends at dusk";
    let rejected_claim = w.claim(source_text, true).await;
    w.decide("claims", w.colleague, "reject", &[rejected_claim])
        .await;

    let (status, out) = w.live_claim(w.author, source_text).await;
    assert_eq!(status, 200, "{out}");
    let source = id(&out);
    assert_ne!(source, rejected_claim);
    assert_eq!(out["owner_group_id"], json!(w.team), "{out}");
    assert_eq!(state(&pool, "claims", source).await.0, "committed");
    believe(&pool, source).await;

    let rejection = (
        "rejected".to_string(),
        Some("reviewed".to_string()),
        Some(w.colleague),
    );
    // One link per relationship shape: directed, and stored once per pair.
    for (relationship, dedup) in [
        ("supports", false),
        ("supports", true),
        ("contradicts", true),
    ] {
        let twin = w
            .claim(&format!("a twin for {relationship} {dedup}"), false)
            .await;
        let target = if dedup {
            w.claim(&format!("a target for {relationship}"), false)
                .await
        } else {
            target
        };
        let (status, out) = w
            .post(
                "/api/v1/candidates/edges",
                w.author,
                json!({"source_id": source, "target_id": target, "relationship": relationship}),
            )
            .await;
        assert_eq!(status, 201, "{out}");
        let staged = id(&out);
        w.decide("edges", w.colleague, "reject", &[staged]).await;

        let (status, out) = w
            .live_link(w.colleague, source, target, relationship, dedup)
            .await;
        assert_eq!(status, 201, "{relationship} {dedup}: {out}");
        let live = id(&out);
        assert_ne!(live, staged);
        assert_eq!(state(&pool, "edges", live).await.0, "committed");
        assert_eq!(state(&pool, "edges", staged).await, rejection);
        assert_eq!(out["owned_by_caller"], json!(true), "{out}");

        // It moves its target as the same link does where nothing was staged.
        let (status, out) = w
            .live_link(w.colleague, source, twin, relationship, dedup)
            .await;
        assert_eq!(status, 201, "{out}");
        let fresh = cache(&pool, twin).await;
        assert!(
            fresh.0.is_some(),
            "PREMISE: {relationship} moves its target"
        );
        assert_eq!(cache(&pool, target).await, fresh, "{relationship} {dedup}");
    }
    assert_eq!(state(&pool, "claims", rejected_claim).await, rejection);
}

/// A live write of what is waiting commits nothing and names the candidate to
/// a caller who can read it. One who cannot gets the answer it would get if
/// nothing were waiting.
#[sqlx::test(migrations = "../../migrations")]
async fn a_live_write_over_a_waiting_candidate_is_refused_with_its_id(pool: PgPool) {
    let w = world(&pool).await;
    let a = w.claim("the lamp was lit", false).await;
    let b = w.claim("the room was bright", false).await;
    let text = "the switch was on";
    let claim = w.claim(text, true).await;
    let edge = w.link(a, b, true).await;
    let before = (count(&pool, "claims").await, count(&pool, "edges").await);

    let mut answers = vec![(claim, w.live_claim(w.author, text).await)];
    for dedup in [false, true] {
        let answer = w.live_link(w.colleague, a, b, "supports", dedup).await;
        answers.push((edge, answer));
    }
    for (candidate, (status, out)) in answers {
        assert_eq!(status, 409, "{out}");
        let said = out.to_string();
        assert!(said.contains(&candidate.to_string()), "{said}");
        assert!(said.contains("waiting for review"), "{said}");
    }
    assert_eq!(state(&pool, "claims", claim).await.0, "candidate");
    assert_eq!(state(&pool, "edges", edge).await.0, "candidate");
    assert_eq!(cache(&pool, b).await, (None, None, None));
    assert_eq!(
        before,
        (count(&pool, "claims").await, count(&pool, "edges").await)
    );

    let mut heard = Vec::new();
    for text in [text, "nothing like this is waiting"] {
        let body = json!({"content": text, "agent_id": w.outsider});
        let (status, out) = w.post("/api/v1/claims", w.outsider, body).await;
        assert!(!out.to_string().contains(&claim.to_string()), "{out}");
        assert_eq!(state(&pool, "claims", id(&out)).await.0, "committed");
        heard.push(status);
    }
    assert_eq!(heard, [200, 200]);
}

/// Every row a reader returns that is not committed says so, and a committed
/// row does not.
#[sqlx::test(migrations = "../../migrations")]
async fn readers_mark_what_is_not_committed(pool: PgPool) {
    /// `candidate_state` of the row with this id.
    fn mark(rows: &Value, wanted: Uuid) -> Value {
        rows.as_array()
            .expect("rows")
            .iter()
            .find(|r| id(r) == wanted)
            .unwrap_or_else(|| panic!("no {wanted} in {rows}"))
            .get("candidate_state")
            .cloned()
            .unwrap_or(Value::Null)
    }
    let w = world(&pool).await;
    let target = w.claim("the bell rang at six", false).await;
    let source = w.claim("the bell rope was pulled at six", false).await;
    let waiting = w.claim("the bell was tolled by hand", true).await;
    let rejected = w.claim("the bell has no clapper", true).await;
    w.decide("claims", w.colleague, "reject", &[rejected]).await;
    let staged = w.link(source, target, true).await;
    let live = w.link(waiting, target, false).await;
    for claim in [target, waiting, rejected] {
        sqlx::query("UPDATE claims SET labels = ARRAY['bell'] WHERE id = $1")
            .bind(claim)
            .execute(&pool)
            .await
            .expect("label");
    }

    let read = |path: String| {
        let w = &w;
        async move {
            let (status, out) = w
                .call(Method::GET, &path, w.reader, &["claims:read"], None)
                .await;
            assert_eq!(status, 200, "{path}: {out}");
            out
        }
    };
    let listed = read("/api/v1/claims?limit=50".into()).await["claims"].clone();
    let labelled = read("/api/v1/claims/by-labels?labels=bell".into()).await;
    let ids = [target, waiting, rejected];
    let (status, batch) = w
        .post("/api/v1/claims/batch-get", w.reader, json!({"ids": ids}))
        .await;
    assert_eq!(status, 200, "{batch}");
    for (claim, state) in [
        (target, Value::Null),
        (waiting, json!("candidate")),
        (rejected, json!("rejected")),
    ] {
        let one = read(format!("/api/v1/claims/{claim}")).await;
        assert_eq!(mark(&json!([one]), claim), state);
        assert_eq!(mark(&listed, claim), state);
        assert_eq!(mark(&labelled, claim), state);
        assert_eq!(mark(&batch["claims"], claim), state);
    }
    let edges = read(format!("/api/v1/edges?target_id={target}")).await;
    let near = read(format!("/api/v1/claims/{target}/neighborhood")).await;
    for rows in [&edges, &near["edges"]] {
        assert_eq!(mark(rows, staged), json!("candidate"));
        assert_eq!(mark(rows, live), Value::Null);
    }
    for (link, state) in [(staged, json!("candidate")), (live, Value::Null)] {
        let one = read(format!("/api/v1/edges/{link}")).await;
        assert_eq!(mark(&json!([one]), link), state);
    }

    // The decision itself left the record every write call leaves.
    w.decide("edges", w.colleague, "commit", &[staged]).await;
    let calls: Vec<(String, Option<Uuid>)> = sqlx::query_as(
        "SELECT payload->>'tool', actor_id FROM events \
          WHERE event_type = 'tool.invoked' AND payload->>'tool' LIKE 'decide%' ORDER BY 1",
    )
    .fetch_all(&pool)
    .await
    .expect("call records");
    let by = Some(w.colleague);
    assert_eq!(
        calls,
        [("decide_claims".into(), by), ("decide_edges".into(), by)]
    );
}

/// The readers that rank by meaning and those that answer a belief mark what is
/// not committed as the claim reads above do.
#[sqlx::test(migrations = "../../migrations")]
async fn search_and_belief_readers_mark_what_is_not_committed(pool: PgPool) {
    /// `candidate_state` of each of `claims`, in rows keyed by `claim_id`.
    fn marks(rows: &Value, claims: &[Uuid]) -> Vec<Value> {
        let state = |claim: &Uuid| {
            rows.as_array()
                .unwrap_or_else(|| panic!("no rows in {rows}"))
                .iter()
                .find(|r| r["claim_id"] == json!(claim))
                .unwrap_or_else(|| panic!("no {claim} in {rows}"))["candidate_state"]
                .clone()
        };
        claims.iter().map(state).collect()
    }
    let w = world(&pool).await;
    let claims = [
        w.claim("the bell rang at six", false).await,
        w.claim("the bell was tolled by hand", true).await,
        w.claim("the bell has no clapper", true).await,
    ];
    w.decide("claims", w.colleague, "reject", &claims[2..])
        .await;
    let expected = vec![Value::Null, json!("candidate"), json!("rejected")];

    let vector = format!("[{}]", vec!["0.1"; 1536].join(","));
    let theme: Uuid = sqlx::query_scalar(
        "INSERT INTO claim_themes (label, description, centroid) \
         VALUES ('bells', 'test', $1::vector) RETURNING id",
    )
    .bind(&vector)
    .fetch_one(&pool)
    .await
    .expect("theme");
    let perspective: Uuid = sqlx::query_scalar(
        "INSERT INTO perspectives (name, owner_agent_id) VALUES ('bells', $1) RETURNING id",
    )
    .bind(w.reader)
    .fetch_one(&pool)
    .await
    .expect("perspective");
    let frame: Uuid = sqlx::query_scalar(
        "INSERT INTO frames (name, hypotheses) VALUES ('bells', ARRAY['h0','h1']) RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .expect("frame");
    for (sql, theme_or_frame) in [
        (
            "UPDATE claims SET truth_value = 0.9, embedding = $3::vector, theme_id = $2 \
              WHERE id = ANY($1)",
            theme,
        ),
        (
            "INSERT INTO claim_frames (claim_id, frame_id, hypothesis_index) \
             SELECT unnest($1::uuid[]), $2, 0 WHERE $3 <> ''",
            frame,
        ),
        (
            "INSERT INTO mass_functions (claim_id, frame_id, source_agent_id, masses) \
             SELECT c.id, $2, c.agent_id, '{\"0\": 0.6, \"0,1\": 0.4}'::jsonb FROM claims c \
              WHERE c.id = ANY($1) AND $3 <> ''",
            frame,
        ),
        (
            "INSERT INTO ds_combined_beliefs (claim_id, frame_id, scope_type, belief, \
                                              plausibility, pignistic_prob) \
             SELECT unnest($1::uuid[]), $2, 'global', 0.6, 1.0, 0.8 WHERE $3 <> ''",
            frame,
        ),
        (
            "INSERT INTO ds_bayesian_divergence (claim_id, frame_id, pignistic_prob, \
                                                 bayesian_posterior, kl_divergence) \
             SELECT unnest($1::uuid[]), $2, 0.8, 0.5, 0.2 WHERE $3 <> ''",
            frame,
        ),
    ] {
        sqlx::query(sql)
            .bind(claims.to_vec())
            .bind(theme_or_frame)
            .bind(&vector)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("{sql}: {e}"));
    }

    let read = |path: String| {
        let w = &w;
        async move {
            let (status, out) = w
                .call(Method::GET, &path, w.reader, &["claims:read"], None)
                .await;
            assert_eq!(status, 200, "{path}: {out}");
            out
        }
    };
    let rag = read("/api/v1/query/rag?query=bells&limit=20".into()).await;
    assert_eq!(marks(&rag["results"], &claims), expected, "rag");
    // A link that waits is not among the links a result counts.
    let (status, out) = w
        .post(
            "/api/v1/candidates/edges",
            w.author,
            json!({"source_id": claims[0], "target_id": claims[1], "relationship": "cites"}),
        )
        .await;
    assert_eq!(status, 201, "{out}");
    let again = read("/api/v1/query/rag?query=bells&limit=20".into()).await;
    let links = |page: &Value| {
        let rows = page["results"].as_array().expect("results");
        let row = rows.iter().find(|r| r["claim_id"] == json!(claims[0]));
        row.expect("the first claim")["edge_count"].clone()
    };
    assert!(links(&rag).is_u64(), "PREMISE: {rag}");
    assert_eq!(links(&again), links(&rag), "a waiting link is not counted");
    for diverse in [false, true] {
        let (status, found) = w
            .post(
                "/api/v1/search/semantic",
                w.reader,
                json!({"query": "bells", "limit": 20, "diverse": diverse}),
            )
            .await;
        assert_eq!(status, 200, "{found}");
        assert_eq!(
            found["centroid_dim_used"].is_u64(),
            diverse,
            "PREMISE: which search ran: {found}"
        );
        assert_eq!(marks(&found["results"], &claims), expected, "{diverse}");
    }
    let top = read("/api/v1/divergence/top?limit=10".into()).await;
    assert_eq!(marks(&top, &claims), expected, "top divergence");

    for route in [
        "belief".to_string(),
        "divergence".to_string(),
        "belief/scoped?scope=global".to_string(),
        "belief/all-scopes".to_string(),
        format!("belief/lensed?frame_id={frame}&perspective_id={perspective}"),
        format!("compare-methods?frame_id={frame}&hypothesis_index=0"),
    ] {
        let mut got = Vec::new();
        for claim in claims {
            let one = read(format!("/api/v1/claims/{claim}/{route}")).await;
            assert!(one.is_object(), "{route}: {one}");
            got.push(one["candidate_state"].clone());
        }
        assert_eq!(got, expected, "{route}");
    }
}

/// A candidate that waits for another group's review does not stop a live
/// write: claim and link are written, the answer does not name the candidate,
/// and committing it afterwards names the live row it repeats.
#[sqlx::test(migrations = "../../migrations")]
async fn a_live_write_does_not_wait_for_another_groups_review(pool: PgPool) {
    let w = world(&pool).await;
    let public = |text: String, agent: Uuid| json!({"content": text, "agent_id": agent, "visibility": "public"});
    let mut pairs = Vec::new();
    for (relationship, dedup) in [
        ("supports", false),
        ("supports", true),
        ("contradicts", true),
    ] {
        let mut ends = Vec::new();
        for end in ["source", "target"] {
            // The world's claims: from one anybody may state a link of their
            // own, where an owned one takes links only from its owner
            // (migration 482).
            let text = format!("the {end} for {relationship} {dedup}");
            let claim: Uuid = sqlx::query_scalar(
                "INSERT INTO claims (content, content_hash, truth_value, agent_id, visibility, \
                                     owner_group_id) \
                 VALUES ($1, sha256(convert_to($1, 'UTF8')), 0.6, $2, 'public', $3) RETURNING id",
            )
            .bind(&text)
            .bind(w.author)
            .bind(Uuid::nil())
            .fetch_one(&pool)
            .await
            .expect("seed a claim of the world's");
            ends.push(claim);
        }
        pairs.push((relationship, dedup, ends[0], ends[1]));
    }

    // (kind, staged, live)
    let mut written = Vec::new();
    for (relationship, dedup, a, b) in pairs {
        let (status, out) = w
            .post(
                "/api/v1/candidates/edges",
                w.outsider,
                json!({"source_id": a, "target_id": b, "relationship": relationship}),
            )
            .await;
        assert_eq!(status, 201, "{out}");
        let staged = id(&out);
        let (status, out) = w.live_link(w.author, a, b, relationship, dedup).await;
        assert_eq!(status, 201, "{relationship} {dedup}: {out}");
        assert!(!out.to_string().contains(&staged.to_string()), "{out}");
        written.push(("edges", staged, id(&out)));
    }

    // The staged claim names the live writer as its author.
    let text = "the gate was open".to_string();
    let (status, out) = w
        .post(
            "/api/v1/candidates/claims",
            w.outsider,
            public(text.clone(), w.author),
        )
        .await;
    assert_eq!(status, 200, "{out}");
    let staged = id(&out);
    let (status, out) = w
        .post("/api/v1/claims", w.author, public(text, w.author))
        .await;
    assert_eq!(status, 200, "{out}");
    assert!(!out.to_string().contains(&staged.to_string()), "{out}");
    written.push(("claims", staged, id(&out)));

    for (kind, staged, live) in written {
        assert_ne!(staged, live);
        assert_eq!(state(&pool, kind, live).await.0, "committed", "{kind}");
        assert_eq!(state(&pool, kind, staged).await.0, "candidate", "{kind}");
        let out = w.decide(kind, w.outsider, "commit", &[staged]).await;
        assert_eq!(out["decided"], json!([staged]), "{out}");
        assert_eq!(
            out["live_twins"],
            json!([{"id": staged, "live_id": live}]),
            "{out}"
        );
        assert_eq!(state(&pool, kind, live).await.0, "committed", "{kind}");
    }
}

/// `POST /claims/:id/supersede` and a superseding `evolve_step` refuse a claim
/// that waits for review or was rejected: 409 with its id, nothing written.
/// Once committed it is superseded.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_that_is_not_committed_is_not_superseded(pool: PgPool) {
    let w = world(&pool).await;
    for route in ["supersede", "evolve"] {
        let act = |claim: Uuid| {
            let w = &w;
            let content = format!("in place of {claim}");
            async move {
                let (path, body) = if route == "supersede" {
                    (
                        format!("/api/v1/claims/{claim}/supersede"),
                        json!({"content": content, "truth_value": 0.6, "reason": "reworded"}),
                    )
                } else {
                    (
                        format!("/api/v1/workflows/steps/{claim}/evolve"),
                        json!({"parent_id": claim, "content": content, "edge_type": "supersedes"}),
                    )
                };
                w.post(&path, w.author, body).await
            }
        };
        let waiting = w.claim(&format!("a waiting text for {route}"), true).await;
        let rejected = w.claim(&format!("a rejected text for {route}"), true).await;
        w.decide("claims", w.colleague, "reject", &[rejected]).await;
        let before = (count(&pool, "claims").await, count(&pool, "edges").await);
        for (claim, why) in [
            (waiting, "waiting for review"),
            (rejected, "was rejected in review"),
        ] {
            let (status, out) = act(claim).await;
            assert_eq!(status, 409, "{route}: {out}");
            let said = out.to_string();
            assert!(said.contains(&claim.to_string()), "{route}: {out}");
            assert!(said.contains(why), "{route}: {out}");
        }
        let after = (count(&pool, "claims").await, count(&pool, "edges").await);
        assert_eq!(after, before, "{route}");

        w.decide("claims", w.colleague, "commit", &[waiting]).await;
        let (status, out) = act(waiting).await;
        assert!(status == 200 || status == 201, "{route}: {status} {out}");
    }
}

/// The flat workflow routes, the match queue, a claim's history and
/// verification, and the evidence search mark a claim that is not committed.
#[sqlx::test(migrations = "../../migrations")]
async fn listing_and_history_readers_mark_what_is_not_committed(pool: PgPool) {
    let w = world(&pool).await;
    let claims = [
        w.claim("ring the bell at six", false).await,
        w.claim("ring the bell by hand", true).await,
        w.claim("ring the bell with no clapper", true).await,
    ];
    w.decide("claims", w.colleague, "reject", &claims[2..])
        .await;
    let expected = [Value::Null, json!("candidate"), json!("rejected")];
    let marks = |rows: &Value, key: &str, field: &str| {
        claims
            .iter()
            .map(|claim| {
                let rows = rows.as_array().unwrap_or_else(|| panic!("no rows: {rows}"));
                let row = rows.iter().find(|r| r[key] == json!(claim));
                row.unwrap_or_else(|| panic!("no {claim} in {rows:?}"))[field].clone()
            })
            .collect::<Vec<_>>()
    };
    let read = |path: String| {
        let w = &w;
        async move {
            let (status, out) = w
                .call(
                    Method::GET,
                    &path,
                    w.reader,
                    &["claims:read", "evidence:read"],
                    None,
                )
                .await;
            assert_eq!(status, 200, "{path}: {out}");
            out
        }
    };

    sqlx::query("UPDATE claims SET labels = ARRAY['workflow'] WHERE id = ANY($1)")
        .bind(claims.to_vec())
        .execute(&pool)
        .await
        .expect("label the plans");
    for (a, b) in [
        (claims[0], claims[1]),
        (claims[1], claims[2]),
        (claims[0], claims[2]),
    ] {
        sqlx::query(
            "INSERT INTO match_candidates (claim_a, claim_b, score, features, status) \
             VALUES (LEAST($1, $2), GREATEST($1, $2), 0.9, '{}', 'pending')",
        )
        .bind(a)
        .bind(b)
        .execute(&pool)
        .await
        .expect("seed a match candidate");
    }
    let vector = format!("[{}]", vec!["0.1"; 1536].join(","));
    sqlx::query(
        "INSERT INTO evidence (claim_id, content_hash, evidence_type, raw_content, embedding, \
                               visibility, owner_group_id) \
         SELECT id, content_hash, 'observation', 'seen', $2::vector, visibility, owner_group_id \
           FROM claims WHERE id = ANY($1)",
    )
    .bind(claims.to_vec())
    .bind(&vector)
    .execute(&pool)
    .await
    .expect("seed evidence");

    for path in [
        "/api/v1/workflows?min_truth=0.0&limit=20",
        "/api/v1/workflows/search?goal=bell&min_truth=0.0&limit=20",
    ] {
        let found = read(path.into()).await;
        let rows = marks(&found["workflows"], "workflow_id", "candidate_state");
        assert_eq!(rows, expected, "{path}");
    }
    let found = read("/api/v1/search/evidence?query=bell&limit=20".into()).await;
    let rows = marks(&found["results"], "claim_id", "claim_candidate_state");
    assert_eq!(rows, expected, "evidence search");

    let pairs = read("/api/v1/match_candidates?limit=20".into()).await;
    let pairs = pairs.as_array().expect("pairs");
    assert_eq!(pairs.len(), 3, "PREMISE: every pair is listed");
    for pair in pairs {
        for side in ["claim_a", "claim_b"] {
            let at = claims.iter().position(|c| pair[side] == json!(c));
            assert_eq!(
                pair[format!("{side}_candidate_state")],
                expected[at.unwrap_or_else(|| panic!("{side} of {pair}"))],
                "{side} of {pair}"
            );
        }
    }

    for (claim, state) in claims.iter().zip(&expected) {
        let plan = read(format!("/api/v1/workflows/{claim}")).await;
        assert_eq!(plan["candidate_state"], *state, "{plan}");
        let verified = read(format!("/api/v1/claims/{claim}/verify")).await;
        assert_eq!(verified["candidate_state"], *state, "{verified}");
        let history = read(format!("/api/v1/claims/{claim}/history")).await;
        let versions = history["versions"].as_array().expect("versions");
        assert_eq!(versions.len(), 1, "{history}");
        assert_eq!(versions[0]["candidate_state"], *state, "{history}");
    }
}
