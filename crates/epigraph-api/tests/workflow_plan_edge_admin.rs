//! The generic edge tools change a workflow's `executes` edge only for a live
//! ADMIN of the PLAN's owner group (ruling a0d4b610, backlog 8aa55f85):
//! `PATCH` / `DELETE /api/v1/edges/:id` and MCP `patch_edge` / `delete_edge`.
//! Taking a step out of a plan is a retirement, whichever door it uses.
//!
//! Every case runs on both transports and twice over: on the APPLICATION ROLE,
//! where row security also applies, and on the SUPERUSER harness, where row
//! security admits every write and the repo guard is the only check.
//!
//! Pinned:
//! * a group-private plan: a writer of its group is refused `WEX02` (its token
//!   carrying `claims:admin` or not), so is a writer who administers another
//!   group; its admin is admitted;
//! * a PUBLIC plan whose step was restricted into another group: the edge is
//!   that other group's, the authority is still the plan's group's. An admin
//!   of the edge's group who writes the plan's is refused, an admin of the
//!   plan's group who writes the edge's is admitted;
//! * a plan row the caller cannot read: the answer an unknown edge gets, and
//!   no word of the plan;
//! * a RETRACTED executes edge is guarded too (a new `valid_to` would put its
//!   step back in the plan), and so is one stored as `EXECUTES`;
//! * a public edge of a public plan stays refused `WEX01`, for an admin too;
//! * no other relationship of a workflow is gated: a writer still patches and
//!   retracts a private plan's `variant_of` edge;
//! * closing any edge with a workflow at either end asks for `claims:write`
//!   beside `edges:write`, also when an end is gone or not readable to the
//!   edge's owner; a patch of properties, and an edge between two claims, do
//!   not. A caller whose edge types are not known closes nothing without it.
#![cfg(feature = "db")]

#[allow(dead_code)]
mod common;

#[path = "viewer_fixture.rs"]
mod fixture;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_db::{ScopedPool, SessionGucMode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

#[derive(Clone, Copy, Debug)]
enum Harness {
    AppRole,
    Superuser,
}

const SCOPES: &[&str] = &["claims:read", "claims:write", "edges:write"];
const ADMIN_SCOPES: &[&str] = &["claims:read", "claims:write", "edges:write", "claims:admin"];

/// Both transports over one harness.
struct Doors {
    router: axum::Router,
    mcp: epigraph_mcp::server::EpiGraphMcpFull,
}

/// What a door answered: `Ok`, or the refusal's `(kind, text)`.
type Answer = Result<(), (Refusal, String)>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Refusal {
    Forbidden,
    NotFound,
    Other,
}

#[derive(Clone, Copy, Debug)]
enum Act {
    Patch,
    /// A patch of `valid_to` to a future instant: schedules a retirement of an
    /// edge in force, puts a retracted one back in force.
    Window,
    Retract,
}

/// What an admitted caller does, in order.
const ACTS: [Act; 2] = [Act::Patch, Act::Retract];
/// What a refused caller tries.
const REFUSED_ACTS: [Act; 3] = [Act::Patch, Act::Window, Act::Retract];
const FUTURE: &str = "2999-01-01T00:00:00Z";

async fn scoped(pool: &PgPool, harness: Harness) -> ScopedPool {
    match harness {
        Harness::Superuser => fixture::scoped_pool(pool).await,
        Harness::AppRole => {
            let bypassrls: bool = sqlx::query_scalar(
                "SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'",
            )
            .fetch_one(pool)
            .await
            .expect("read epigraph_app");
            assert!(!bypassrls, "epigraph_app holds BYPASSRLS: vacuous");
            let url = fixture::database_url_for(pool).await;
            ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
                .await
                .expect("app-role ScopedPool")
        }
    }
}

impl Doors {
    async fn open(pool: &PgPool, harness: Harness) -> Self {
        let state = AppState::with_scoped_pool(scoped(pool, harness).await, ApiConfig::default())
            .with_dev_jwt_fallback();
        state
            .load_entity_type_cache()
            .await
            .expect("load the entity-type cache");
        let plain = match harness {
            Harness::Superuser => pool.clone(),
            Harness::AppRole => fixture::downgraded_pool(pool, "epigraph_app").await,
        };
        let sp = scoped(pool, harness).await;
        let signer = epigraph_crypto::AgentSigner::from_bytes(&[0x5E; 32]).expect("signer");
        let embedder =
            epigraph_mcp::embed::McpEmbedder::new(plain.clone(), None).with_scoped_pool(sp.clone());
        Self {
            router: epigraph_api::routes::create_router(state),
            mcp: epigraph_mcp::server::EpiGraphMcpFull::new(plain, signer, embedder, false)
                .with_scoped_pool(sp),
        }
    }

    async fn rest(&self, act: Act, edge: Uuid, agent: Uuid, scopes: &[&str]) -> Answer {
        let (method, body) = match act {
            Act::Patch => (
                Method::PATCH,
                Body::from(json!({"properties": {"plan_index": 7}}).to_string()),
            ),
            Act::Window => (
                Method::PATCH,
                Body::from(json!({"valid_to": FUTURE}).to_string()),
            ),
            Act::Retract => (Method::DELETE, Body::empty()),
        };
        let req = Request::builder()
            .method(method)
            .uri(format!("/api/v1/edges/{edge}"))
            .header(
                header::AUTHORIZATION,
                format!("Bearer {}", common::mint_token_with_agent(scopes, agent)),
            )
            .header(header::CONTENT_TYPE, "application/json")
            .body(body)
            .expect("request");
        let resp = self.router.clone().oneshot(req).await.expect("router");
        let status = resp.status();
        let bytes = resp.into_body().collect().await.expect("body").to_bytes();
        if status.is_success() {
            return Ok(());
        }
        let kind = match status {
            StatusCode::FORBIDDEN => Refusal::Forbidden,
            StatusCode::NOT_FOUND => Refusal::NotFound,
            _ => Refusal::Other,
        };
        Err((
            kind,
            format!("{status} {}", String::from_utf8_lossy(&bytes)),
        ))
    }

    async fn mcp(&self, act: Act, edge: Uuid, agent: Uuid, scopes: &[&str]) -> Answer {
        let auth = epigraph_auth::AuthContext {
            client_id: Uuid::new_v4(),
            agent_id: Some(agent),
            owner_id: Some(agent),
            client_type: epigraph_auth::ClientType::Agent,
            scopes: scopes.iter().map(|s| (*s).to_string()).collect(),
            jti: Uuid::new_v4(),
            family_id: None,
            elevation_claim: None,
            delegated_by: None,
            elevation: None,
            admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        };
        let viewer = epigraph_mcp::tools::viewer::request_viewer(&self.mcp, Some(&auth))
            .await
            .expect("the caller's viewer");
        let edge_id = edge.to_string();
        let out = match act {
            Act::Patch | Act::Window => {
                let window = matches!(act, Act::Window);
                epigraph_mcp::tools::edge_mutation::do_patch_edge(
                    &self.mcp,
                    &viewer,
                    epigraph_mcp::types::PatchEdgeParams {
                        edge_id,
                        valid_to: window.then(|| FUTURE.to_string()),
                        properties: (!window).then(|| json!({"plan_index": 7})),
                    },
                    Some(&auth),
                )
                .await
            }
            Act::Retract => {
                epigraph_mcp::tools::edge_mutation::do_delete_edge(
                    &self.mcp,
                    &viewer,
                    epigraph_mcp::types::DeleteEdgeParams { edge_id },
                    Some(&auth),
                )
                .await
            }
        };
        match out {
            Ok(r) => {
                assert_ne!(r.is_error, Some(true), "{r:?}");
                Ok(())
            }
            Err(e) => {
                let data = e.data.clone().unwrap_or(Value::Null);
                let kind = if data["kind"] == "forbidden" {
                    Refusal::Forbidden
                } else if e.message.contains("not found") {
                    Refusal::NotFound
                } else {
                    Refusal::Other
                };
                Err((kind, format!("{} {data}", e.message)))
            }
        }
    }

    /// Every door and every act of `REFUSED_ACTS` refuse `agent` on `edge` as `kind` with
    /// `needle`, and the edge is left as it was. Returns the texts.
    async fn refuse(
        &self,
        pool: &PgPool,
        what: &str,
        edge: Uuid,
        agent: Uuid,
        scopes: &[&str],
        (kind, needle): (Refusal, &str),
    ) -> Vec<String> {
        let before = state_of(pool, edge).await;
        let mut texts = Vec::new();
        for act in REFUSED_ACTS {
            for (door, answer) in [
                ("REST", self.rest(act, edge, agent, scopes).await),
                ("MCP", self.mcp(act, edge, agent, scopes).await),
            ] {
                let (got, text) =
                    answer.expect_err(&format!("{what}: {door} {act:?} must be refused"));
                assert_eq!(got, kind, "{what}: {door} {act:?}: {text}");
                assert!(text.contains(needle), "{what}: {door} {act:?}: {text}");
                texts.push(text);
            }
        }
        assert_eq!(state_of(pool, edge).await, before, "{what}: untouched");
        texts
    }

    /// Both doors patch, then retract, one of `edges` each for `agent`.
    async fn admit(&self, pool: &PgPool, what: &str, edges: [Uuid; 2], agent: Uuid) {
        for act in ACTS {
            self.rest(act, edges[0], agent, SCOPES)
                .await
                .unwrap_or_else(|e| panic!("{what}: REST {act:?}: {e:?}"));
            self.mcp(act, edges[1], agent, SCOPES)
                .await
                .unwrap_or_else(|e| panic!("{what}: MCP {act:?}: {e:?}"));
        }
        for e in edges {
            let (index, valid_to) = state_of(pool, e).await;
            assert_eq!(index, Some(7), "{what}: patched");
            assert!(valid_to.is_some(), "{what}: then retracted");
        }
    }
}

/// An edge's `plan_index` and its `valid_to` (harness read): the instant, not
/// whether it is set, so a reopened edge does not read as an untouched one.
async fn state_of(
    pool: &PgPool,
    edge: Uuid,
) -> (Option<i64>, Option<chrono::DateTime<chrono::Utc>>) {
    sqlx::query_as("SELECT (properties->>'plan_index')::bigint, valid_to FROM edges WHERE id = $1")
        .bind(edge)
        .fetch_one(pool)
        .await
        .expect("edge state")
}

async fn plan(pool: &PgPool, visibility: &str, group: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO workflows (id, canonical_name, goal, visibility, owner_group_id) \
         VALUES ($1, $2, 'a goal', $3::text, $4)",
    )
    .bind(id)
    .bind(format!("plan-edge-{id}"))
    .bind(visibility)
    .bind(group)
    .execute(pool)
    .await
    .expect("the plan row");
    id
}

/// `plan -executes-> a new step claim`, the step in `(visibility, group)`;
/// insists on the edge tenancy the write-time stamp gives it.
async fn step(
    pool: &PgPool,
    plan: Uuid,
    author: Uuid,
    (visibility, group): (&str, Uuid),
    edge_tenancy: (&str, Uuid),
) -> Uuid {
    let id = Uuid::new_v4();
    let hash: Vec<u8> = id.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id) \
         VALUES ($1, $2, $3, 0.8, $4, true, $5::text, $6)",
    )
    .bind(id)
    .bind(format!("a step {id}"))
    .bind(&hash)
    .bind(author)
    .bind(visibility)
    .bind(group)
    .execute(pool)
    .await
    .expect("the step claim");
    edge(pool, plan, (id, "claim"), "executes", edge_tenancy).await
}

async fn edge(
    pool: &PgPool,
    plan: Uuid,
    (target, target_type): (Uuid, &str),
    relationship: &str,
    tenancy: (&str, Uuid),
) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO edges (id, source_id, source_type, target_id, target_type, relationship, \
                            properties) \
         VALUES ($1, $2, 'workflow', $3, $4, $5, '{\"plan_index\": 0, \"level\": 2}'::jsonb)",
    )
    .bind(id)
    .bind(plan)
    .bind(target)
    .bind(target_type)
    .bind(relationship)
    .execute(pool)
    .await
    .expect("the edge");
    let got: (String, Uuid) =
        sqlx::query_as("SELECT visibility::text, owner_group_id FROM edges WHERE id = $1")
            .bind(id)
            .fetch_one(pool)
            .await
            .expect("edge tenancy");
    assert_eq!(
        (got.0.as_str(), got.1),
        tenancy,
        "PREMISE: the edge's tenancy"
    );
    id
}

const WEX02: (Refusal, &str) = (Refusal::Forbidden, "WEX02");
const HIDDEN: (Refusal, &str) = (Refusal::NotFound, "not found");

async fn a_plans_executes_edge_needs_the_plans_admin(pool: PgPool, harness: Harness) {
    let doors = Doors::open(&pool, harness).await;
    let (adm, _) = fixture::seed_human_operator(&pool, "plan-edge-admin").await;
    let (writer, _) = fixture::seed_human_operator(&pool, "plan-edge-writer").await;
    let (other, _) = fixture::seed_human_operator(&pool, "plan-edge-other").await;
    let team = fixture::verb_team_group(&pool, "Synthetic plan team", adm).await;
    fixture::verb_team_group_add(&pool, team, writer, "writer").await;
    // `other` administers a second team; of the plan's it is first nothing,
    // then a writer.
    let second = fixture::verb_team_group(&pool, "Synthetic second team", other).await;
    fixture::verb_team_group_add(&pool, second, adm, "writer").await;

    // ── a group-private plan ──
    let private = plan(&pool, "group", team).await;
    let own = ("group", team);
    let e1 = step(&pool, private, adm, own, own).await;
    let e2 = step(&pool, private, adm, own, own).await;
    let who = format!("{harness:?} private plan");
    for (label, scopes) in [("writer", SCOPES), ("claims:admin writer", ADMIN_SCOPES)] {
        doors
            .refuse(&pool, &format!("{who}, {label}"), e1, writer, scopes, WEX02)
            .await;
    }
    doors
        .refuse(
            &pool,
            &format!("{who}, a stranger"),
            e1,
            other,
            SCOPES,
            HIDDEN,
        )
        .await;
    fixture::verb_team_group_add(&pool, team, other, "writer").await;
    doors
        .refuse(
            &pool,
            &format!("{who}, another team's admin who writes this one"),
            e1,
            other,
            SCOPES,
            WEX02,
        )
        .await;
    doors
        .admit(&pool, &format!("{who}, admin"), [e1, e2], adm)
        .await;
    // Retracted by the admin: a writer does not put the step back.
    doors
        .refuse(
            &pool,
            &format!("{who}, writer over a retracted edge"),
            e1,
            writer,
            SCOPES,
            WEX02,
        )
        .await;
    // Stored in another letter case (a legacy shape), it is the same edge.
    let shouted = step(&pool, private, adm, own, own).await;
    let mut tx = pool.begin().await.expect("tx");
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *tx)
        .await
        .expect("no triggers");
    sqlx::query("UPDATE edges SET relationship = 'EXECUTES' WHERE id = $1")
        .bind(shouted)
        .execute(&mut *tx)
        .await
        .expect("a legacy spelling");
    tx.commit().await.expect("commit");
    doors
        .refuse(
            &pool,
            &format!("{who}, writer over an `EXECUTES` edge"),
            shouted,
            writer,
            SCOPES,
            WEX02,
        )
        .await;

    // ── no other relationship of the plan is gated ──
    let sibling = plan(&pool, "group", team).await;
    let v1 = edge(&pool, private, (sibling, "workflow"), "variant_of", own).await;
    let sibling = plan(&pool, "group", team).await;
    let v2 = edge(&pool, private, (sibling, "workflow"), "variant_of", own).await;
    doors
        .admit(
            &pool,
            &format!("{harness:?} variant_of, writer"),
            [v1, v2],
            writer,
        )
        .await;

    // ── a public plan of `team` over steps private to `second` ──
    // The edges are `second`'s: `other` administers them and only writes the
    // plan's group; `adm` administers the plan's group and only writes theirs.
    let public = plan(&pool, "public", team).await;
    let theirs = ("group", second);
    let e1 = step(&pool, public, other, theirs, theirs).await;
    let e2 = step(&pool, public, other, theirs, theirs).await;
    let who = format!("{harness:?} public plan, private step");
    doors
        .refuse(
            &pool,
            &format!("{who}, the EDGE group's admin"),
            e1,
            other,
            SCOPES,
            WEX02,
        )
        .await;
    doors
        .admit(
            &pool,
            &format!("{who}, the PLAN group's admin"),
            [e1, e2],
            adm,
        )
        .await;

    // ── a public edge of a public plan stays WEX01, for an admin too ──
    let open = step(&pool, public, adm, ("public", team), ("public", team)).await;
    doors
        .refuse(
            &pool,
            &format!("{harness:?} public plan, public step"),
            open,
            adm,
            SCOPES,
            (Refusal::Forbidden, "WEX01"),
        )
        .await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_plans_executes_edge_needs_the_plans_admin_app_role(pool: PgPool) {
    a_plans_executes_edge_needs_the_plans_admin(pool, Harness::AppRole).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_plans_executes_edge_needs_the_plans_admin_superuser(pool: PgPool) {
    a_plans_executes_edge_needs_the_plans_admin(pool, Harness::Superuser).await;
}

/// An edge the caller can read and write over a plan row it cannot read (a
/// shape only a legacy or hand-written row has, since 368 re-meets a
/// re-tenanted plan's edges): the answer is an unknown edge's, word for word,
/// and names neither the plan nor its group.
async fn an_unreadable_plan_is_not_disclosed(pool: PgPool, harness: Harness) {
    let doors = Doors::open(&pool, harness).await;
    let (adm, _) = fixture::seed_human_operator(&pool, "plan-edge-hidden-admin").await;
    let (owner, _) = fixture::seed_human_operator(&pool, "plan-edge-hidden-owner").await;
    let mine = fixture::verb_team_group(&pool, "Synthetic edge team", adm).await;
    let hidden = fixture::verb_team_group(&pool, "Synthetic hidden team", owner).await;
    let wf = plan(&pool, "group", mine).await;
    let e = step(&pool, wf, adm, ("group", mine), ("group", mine)).await;
    let mut tx = pool.begin().await.expect("tx");
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *tx)
        .await
        .expect("no triggers: 368 would move the edge too");
    sqlx::query("UPDATE workflows SET owner_group_id = $2 WHERE id = $1")
        .bind(wf)
        .bind(hidden)
        .execute(&mut *tx)
        .await
        .expect("move the plan row alone");
    tx.commit().await.expect("commit");
    let owner_group: Uuid = sqlx::query_scalar("SELECT owner_group_id FROM edges WHERE id = $1")
        .bind(e)
        .fetch_one(&pool)
        .await
        .expect("edge");
    assert_eq!(owner_group, mine, "PREMISE: the edge stayed behind");

    let what = format!("{harness:?} hidden plan");
    let texts = doors.refuse(&pool, &what, e, adm, SCOPES, HIDDEN).await;
    let ghost = Uuid::new_v4();
    let mut unknown = Vec::new();
    for act in REFUSED_ACTS {
        for a in [
            doors.rest(act, ghost, adm, SCOPES).await,
            doors.mcp(act, ghost, adm, SCOPES).await,
        ] {
            unknown.push(a.expect_err("an unknown edge").1);
        }
    }
    for (got, want) in texts.iter().zip(&unknown) {
        assert_eq!(
            got.replace(&e.to_string(), "EDGE"),
            want.replace(&ghost.to_string(), "EDGE"),
            "{what}: the unknown edge's answer"
        );
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_unreadable_plan_is_not_disclosed_app_role(pool: PgPool) {
    an_unreadable_plan_is_not_disclosed(pool, Harness::AppRole).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_unreadable_plan_is_not_disclosed_superuser(pool: PgPool) {
    an_unreadable_plan_is_not_disclosed(pool, Harness::Superuser).await;
}

const EDGES_ONLY: &[&str] = &["claims:read", "edges:write"];
const NO_CLAIMS_WRITE: (Refusal, &str) = (Refusal::Forbidden, "claims:write");

/// The doors that close an edge for `edges:write`: MCP `delete_edge` is not
/// one, its scope is `claims:admin`.
async fn closers(doors: &Doors, edge: Uuid, agent: Uuid, scopes: &[&str]) -> [(String, Answer); 3] {
    [
        (
            "PATCH".into(),
            doors.rest(Act::Window, edge, agent, scopes).await,
        ),
        (
            "patch_edge".into(),
            doors.mcp(Act::Window, edge, agent, scopes).await,
        ),
        (
            "DELETE".into(),
            doors.rest(Act::Retract, edge, agent, scopes).await,
        ),
    ]
}

/// Closing a workflow's reference takes `claims:write` beside `edges:write`. The
/// stranger's answers come first: a caller that cannot read the edge is told
/// "not found", never which scope the edge would ask for.
#[sqlx::test(migrations = "../../migrations")]
async fn closing_an_edge_of_a_workflow_asks_for_claims_write_as_well(pool: PgPool) {
    let doors = Doors::open(&pool, Harness::AppRole).await;
    let (writer, _) = fixture::seed_human_operator(&pool, "close-ref-writer").await;
    let (stranger, _) = fixture::seed_human_operator(&pool, "close-ref-stranger").await;
    let team = fixture::verb_team_group(&pool, "Synthetic close team", writer).await;
    let own = ("group", team);
    let (a, b) = (
        plan(&pool, "group", team).await,
        plan(&pool, "group", team).await,
    );
    let claim = fixture::seed_group_claim(&pool, writer, team, "a step that invokes").await;
    let other = fixture::seed_group_claim(&pool, writer, team, "another claim").await;

    let from_claim = |target: Uuid, target_type: &'static str, relationship: &'static str| {
        let pool = &pool;
        async move {
            sqlx::query_scalar::<_, Uuid>(
                "INSERT INTO edges (source_id, source_type, target_id, target_type, \
                                    relationship) \
                 VALUES ($1, 'claim', $2, $3, $4) RETURNING id",
            )
            .bind(claim)
            .bind(target)
            .bind(target_type)
            .bind(relationship)
            .fetch_one(pool)
            .await
            .expect("the edge")
        }
    };
    let ended = [
        (
            "depends_on",
            edge(&pool, a, (b, "workflow"), "depends_on", own).await,
        ),
        (
            "related_to",
            edge(&pool, a, (b, "workflow"), "related_to", own).await,
        ),
        // Only the target is a workflow.
        ("invokes", from_claim(b, "workflow", "invokes").await),
    ];
    for (relationship, e) in ended {
        let before = state_of(&pool, e).await;
        assert!(before.1.is_none(), "PREMISE: {relationship} is in force");
        for (agent, scopes, want) in [
            (stranger, EDGES_ONLY, HIDDEN),
            (writer, EDGES_ONLY, NO_CLAIMS_WRITE),
        ] {
            for (door, answer) in closers(&doors, e, agent, scopes).await {
                let (kind, text) =
                    answer.expect_err(&format!("{relationship}: {door} must be refused"));
                assert_eq!(kind, want.0, "{relationship}: {door}: {text}");
                assert!(text.contains(want.1), "{relationship}: {door}: {text}");
            }
        }
        assert_eq!(
            state_of(&pool, e).await,
            before,
            "{relationship}: untouched"
        );

        // Properties alone close nothing.
        for (door, answer) in [
            ("PATCH", doors.rest(Act::Patch, e, writer, EDGES_ONLY).await),
            (
                "patch_edge",
                doors.mcp(Act::Patch, e, writer, EDGES_ONLY).await,
            ),
        ] {
            answer.unwrap_or_else(|x| panic!("{relationship}: {door} of properties: {x:?}"));
        }
        // With both scopes the edge is closed.
        for act in [Act::Window, Act::Retract] {
            // A retraction closes an edge that has no end yet.
            sqlx::query("UPDATE edges SET valid_to = NULL WHERE id = $1")
                .bind(e)
                .execute(&pool)
                .await
                .expect("reopen");
            doors
                .rest(act, e, writer, SCOPES)
                .await
                .unwrap_or_else(|x| panic!("{relationship}: REST {act:?}, both scopes: {x:?}"));
            assert!(state_of(&pool, e).await.1.is_some(), "{relationship}");
        }
        doors
            .mcp(Act::Window, e, writer, SCOPES)
            .await
            .unwrap_or_else(|x| panic!("{relationship}: patch_edge, both scopes: {x:?}"));
    }

    // Between two claims `edges:write` is enough, on each door.
    for door in 0..3 {
        let e = from_claim(other, "claim", "supports").await;
        let answer = match door {
            0 => doors.rest(Act::Window, e, writer, EDGES_ONLY).await,
            1 => doors.mcp(Act::Window, e, writer, EDGES_ONLY).await,
            _ => doors.rest(Act::Retract, e, writer, EDGES_ONLY).await,
        };
        answer.unwrap_or_else(|x| panic!("two claims, door {door}: {x:?}"));
        assert!(state_of(&pool, e).await.1.is_some(), "door {door}");
        sqlx::query("DELETE FROM edges WHERE id = $1")
            .bind(e)
            .execute(&pool)
            .await
            .ok();
    }
}

/// An edge of `team` whose far end its writer cannot read, or that is gone: it
/// closes for `claims:write` beside `edges:write` when an end is a workflow, at
/// either end, and for `edges:write` when none is. A stranger closes none, and
/// is told of an edge it cannot read what it is told of an unknown one.
async fn a_far_end_changes_no_scope(pool: PgPool, harness: Harness) {
    let doors = Doors::open(&pool, harness).await;
    let (writer, _) = fixture::seed_human_operator(&pool, "far-writer").await;
    let (stranger, _) = fixture::seed_human_operator(&pool, "far-stranger").await;
    let (other, _) = fixture::seed_human_operator(&pool, "far-other").await;
    let team = fixture::verb_team_group(&pool, "Synthetic far team", writer).await;
    let theirs = fixture::verb_team_group(&pool, "Synthetic far others", other).await;
    let near = (
        plan(&pool, "group", team).await,
        fixture::seed_group_claim(&pool, writer, team, "a near claim").await,
    );
    let hidden = (
        plan(&pool, "group", theirs).await,
        fixture::seed_group_claim(&pool, other, theirs, "a hidden claim").await,
    );
    let mut wrong = Vec::new();
    let mut seen = 0;
    for (what, source, target, of_workflow) in [
        (
            "workflow to hidden workflow",
            (near.0, "workflow"),
            (hidden.0, "workflow"),
            true,
        ),
        (
            "workflow to no workflow",
            (near.0, "workflow"),
            (Uuid::new_v4(), "workflow"),
            true,
        ),
        (
            "claim to hidden workflow",
            (near.1, "claim"),
            (hidden.0, "workflow"),
            true,
        ),
        (
            "workflow to hidden claim",
            (near.0, "workflow"),
            (hidden.1, "claim"),
            true,
        ),
        (
            "claim to hidden claim",
            (near.1, "claim"),
            (hidden.1, "claim"),
            false,
        ),
    ] {
        for visibility in ["public", "group"] {
            // No writer makes some of these, so the triggers are off.
            let mut tx = pool.begin().await.expect("begin");
            sqlx::query("SET LOCAL session_replication_role = replica")
                .execute(&mut *tx)
                .await
                .expect("triggers off");
            let e: Uuid = sqlx::query_scalar(
                "INSERT INTO edges (source_id, source_type, target_id, target_type, \
                                    relationship, visibility, owner_group_id, writer_group_id) \
                 VALUES ($1, $2, $3, $4, 'related_to', $5::text, $6, $6) RETURNING id",
            )
            .bind(source.0)
            .bind(source.1)
            .bind(target.0)
            .bind(target.1)
            .bind(visibility)
            .bind(team)
            .fetch_one(&mut *tx)
            .await
            .expect("the edge");
            tx.commit().await.expect("commit");

            let mut check = |who: &str, door: &str, answer: Answer, closed: bool, ok: bool| {
                seen += 1;
                if !ok {
                    wrong.push(format!(
                        "{visibility} {what}: {who}, {door}: closed={closed} {answer:?}"
                    ));
                }
            };
            // On the superuser harness row security does not back the owner
            // rule up, so only what the scope decides is asked there.
            if of_workflow || matches!(harness, Harness::AppRole) {
                for (door, answer) in closers(&doors, e, stranger, EDGES_ONLY).await {
                    let closed = state_of(&pool, e).await.1.is_some();
                    let hides = visibility == "public"
                        || matches!(&answer, Err((Refusal::NotFound, t)) if !t.contains("claims:write"));
                    let ok = answer.is_err() && !closed && hides;
                    check("stranger", &door, answer, closed, ok);
                }
            }
            for (who, scopes, admitted) in [
                ("owner without claims:write", EDGES_ONLY, !of_workflow),
                ("owner with both", SCOPES, true),
            ] {
                for (door, mcp, act) in [
                    ("PATCH", false, Act::Window),
                    ("patch_edge", true, Act::Window),
                    ("DELETE", false, Act::Retract),
                ] {
                    sqlx::query("UPDATE edges SET valid_to = NULL WHERE id = $1")
                        .bind(e)
                        .execute(&pool)
                        .await
                        .expect("reopen");
                    let answer = if mcp {
                        doors.mcp(act, e, writer, scopes).await
                    } else {
                        doors.rest(act, e, writer, scopes).await
                    };
                    let closed = state_of(&pool, e).await.1.is_some();
                    let ok = if admitted {
                        answer.is_ok() && closed
                    } else {
                        !closed
                            && matches!(&answer, Err((k, t))
                                if *k == NO_CLAIMS_WRITE.0 && t.contains(NO_CLAIMS_WRITE.1))
                    };
                    check(who, door, answer, closed, ok);
                }
                for (door, answer) in [
                    (
                        "PATCH of properties",
                        doors.rest(Act::Patch, e, writer, scopes).await,
                    ),
                    (
                        "patch_edge of properties",
                        doors.mcp(Act::Patch, e, writer, scopes).await,
                    ),
                ] {
                    let ok = answer.is_ok();
                    check(who, door, answer, false, ok);
                }
            }
            // One edge of a kind between two ends at a time.
            let mut tx = pool.begin().await.expect("begin");
            sqlx::query("SET LOCAL session_replication_role = replica")
                .execute(&mut *tx)
                .await
                .expect("triggers off");
            sqlx::query("DELETE FROM edges WHERE id = $1")
                .bind(e)
                .execute(&mut *tx)
                .await
                .expect("delete");
            tx.commit().await.expect("commit");
        }
    }
    assert!(seen >= 124, "CALIBRATION: {seen} answers");
    assert!(
        wrong.is_empty(),
        "{} of {seen} wrong:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_far_end_changes_no_scope_app_role(pool: PgPool) {
    a_far_end_changes_no_scope(pool, Harness::AppRole).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_far_end_changes_no_scope_superuser(pool: PgPool) {
    a_far_end_changes_no_scope(pool, Harness::Superuser).await;
}
