#![cfg(feature = "db")]
//! Supersede SPEC §11 phase 1, K1 and K2, through the HTTP routes: the edges
//! `POST /api/v1/claims/:id/supersede` and `POST /api/v1/claims/:id/dedup`
//! leave on the claim they retire.
//!
//! K1 (ruling R-133, which generalises R-113(2)): an agent's `AUTHORED` /
//! `asserts` edge, and a supersession act edge, stay on the retired claim.
//! K2: a retracted edge stays on the retired claim.
//!
//! Handlers are invoked directly with the caller's `ViewerExtractor`, as
//! `own_claim_authority_http.rs` does. The `AppState`'s pools are the
//! application role; the inline cascade and the deferred replay run on a
//! NOSUPERUSER `epigraph_maintenance` login (SPEC §12). There is no
//! consolidate HTTP route; its twin is MCP `consolidate_claims`
//! (`crates/epigraph-mcp/tests/retired_edges_stay_mcp.rs`).

mod viewer_fixture;

use axum::extract::{Path, State};
use axum::Json;
use epigraph_api::middleware::bearer::AuthContext;
use epigraph_api::middleware::bearer::RequireScopeWrite;
use epigraph_api::middleware::bearer::ViewerExtractor;
use epigraph_api::middleware::ClientType;
use epigraph_api::routes::versioning::{
    mark_duplicate, supersede_claim, DedupRequest, SupersedeRequest,
};
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use sqlx::PgPool;
use uuid::Uuid;
use viewer_fixture::{database_url_for, downgraded_pool, seed_agent_with_group};

/// `(source_id, target_id, still in force)` of one edge.
type Ends = (Uuid, Uuid, bool);

/// Both pools on the application role; with `inline`, the `ScopedPool`'s
/// maintenance pool is a NOSUPERUSER `epigraph_maintenance` login, so the
/// routes run the cascade in the request.
async fn app_role_state(pool: &PgPool, inline: bool) -> AppState {
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(pool)
            .await
            .expect("read epigraph_app");
    assert!(!bypassrls, "epigraph_app holds BYPASSRLS: vacuous");
    let url = database_url_for(pool).await;
    let mut scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    if inline {
        scoped = scoped.with_maintenance_pool(downgraded_pool(pool, "epigraph_maintenance").await);
    }
    let raw = downgraded_pool(pool, "epigraph_app").await;
    let mut state = AppState::with_db(raw, ApiConfig::default());
    state.scoped = Some(scoped);
    state.admin_cascade = inline;
    state
        .load_entity_type_cache()
        .await
        .expect("load the entity-type cache");
    state
}

async fn viewer(pool: &PgPool, agent: Uuid) -> Viewer {
    Viewer::resolve(pool, agent).await.expect("resolve")
}

fn human(agent: Uuid) -> RequireScopeWrite {
    RequireScopeWrite::check(AuthContext {
        client_id: Uuid::new_v4(),
        agent_id: Some(agent),
        owner_id: Some(Uuid::new_v4()),
        client_type: ClientType::Human,
        scopes: vec!["claims:write".to_string()],
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    })
    .expect("the token holds claims:write")
}

async fn claim_of(pool: &PgPool, agent: Uuid, group: Uuid, content: &str) -> Uuid {
    let id = Uuid::new_v4();
    let hash: Vec<u8> = id.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id) \
         VALUES ($1, $2, $3, 0.5, $4, true, 'public', $5)",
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

/// An edge written on the harness, with `properties` (`{}` when `None`).
async fn edge(
    pool: &PgPool,
    (source, source_type): (Uuid, &str),
    (target, target_type): (Uuid, &str),
    relationship: &str,
    properties: Option<serde_json::Value>,
) -> Uuid {
    let properties = properties.unwrap_or_else(|| serde_json::json!({}));
    let mut tx = pool.begin().await.expect("begin");
    // An act-marked fixture is seeded as the supersede act writes its edge:
    // declared (migration 399 refuses the key otherwise).
    if properties
        .get(epigraph_db::SUPERSEDE_ACT_PROPERTY)
        .is_some()
    {
        sqlx::query("SELECT pg_catalog.set_config($1, 'on', true)")
            .bind(epigraph_db::SUPERSEDE_ACT_SETTING)
            .execute(&mut *tx)
            .await
            .expect("declare the supersede act");
    }
    let id = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            properties) \
         VALUES ($1, $2, $3, $4, $5, $6) RETURNING id",
    )
    .bind(source)
    .bind(source_type)
    .bind(target)
    .bind(target_type)
    .bind(relationship)
    .bind(properties)
    .fetch_one(&mut *tx)
    .await
    .unwrap_or_else(|e| panic!("seed {relationship} edge: {e}"));
    tx.commit().await.expect("commit");
    id
}

async fn ends(pool: &PgPool, ids: &[Uuid]) -> Vec<Ends> {
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        out.push(
            sqlx::query_as(
                "SELECT source_id, target_id, valid_to IS NULL FROM edges WHERE id = $1",
            )
            .bind(id)
            .fetch_one(pool)
            .await
            .expect("edge"),
        );
    }
    out
}

/// `author` supersedes `old` through the route; returns the successor and
/// asserts the cascade status.
async fn supersede_via_http(
    state: &AppState,
    pool: &PgPool,
    author: Uuid,
    old: Uuid,
    status: &str,
) -> Uuid {
    let (code, Json(resp)) = supersede_claim(
        ViewerExtractor(viewer(pool, author).await),
        State(state.clone()),
        human(author),
        Path(old),
        Json(SupersedeRequest {
            content: format!("a correction of {old}"),
            truth_value: 0.6,
            reason: "retired-edges http".to_string(),
            cause: None,
        }),
    )
    .await
    .expect("the author's supersede");
    assert_eq!(code.as_u16(), 201);
    let cascade = serde_json::to_value(&resp.cascade).expect("cascade");
    assert_eq!(cascade["status"], status, "{cascade}");
    resp.new_claim_id
}

/// The `properties` a supersession act edge carries.
fn act_marker() -> serde_json::Value {
    serde_json::json!({
        "tool": "supersede_claim",
        "was_created": true,
        epigraph_db::SUPERSEDE_ACT_PROPERTY: "supersede_claim",
    })
}

/// The deferred-cascade replay, on a NOSUPERUSER maintenance login.
async fn replay_now(pool: &PgPool) -> epigraph_engine::admin_cascade::ReplayReport {
    let url = database_url_for(pool).await;
    let maintenance = downgraded_pool(pool, "epigraph_maintenance").await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("ScopedPool")
            .with_maintenance_pool(maintenance);
    let mut session = scoped
        .maintenance_session(epigraph_db::visibility::SystemReason::BeliefRecomputation)
        .await
        .expect("maintenance session");
    let (conn, admin_viewer) = session.split();
    epigraph_engine::admin_cascade::replay_deferred(
        conn,
        admin_viewer,
        "k2-http",
        50,
        epigraph_engine::admin_cascade::DEFAULT_MAX_FAILURES,
    )
    .await
    .expect("replay")
}

/// The cascade status a route reports on a state built with `inline`.
fn status(inline: bool) -> &'static str {
    if inline {
        "applied"
    } else {
        "deferred"
    }
}

/// On a deferred state, replay the one cascade the route just deferred, and
/// check it applied (backlog 89a1d071 part 4: K1's transport tests ran the
/// cascade inline only). Inline, nothing is deferred.
async fn settle(pool: &PgPool, inline: bool) {
    if !inline {
        let report = replay_now(pool).await;
        assert_eq!((report.applied, report.failed), (1, 0), "{report:?}");
    }
}

/// Retract edge `id` (set `valid_to`) on the harness, and check it took.
async fn retract(pool: &PgPool, id: Uuid) {
    let retracted: bool = sqlx::query_scalar(
        "UPDATE edges SET valid_to = now() - interval '1 hour' WHERE id = $1 \
         RETURNING valid_to IS NOT NULL",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .expect("retract the edge");
    assert!(retracted, "fixture: edge {id} is retracted");
}

// ── K1: agent authorship and act edges ──────────────────────────────────────

struct Authorship {
    authored: Uuid,
    asserts: Uuid,
    control: Uuid,
}

/// Another agent's `AUTHORED` and a third agent's `asserts` into `x`, and a
/// third claim's `supports` (the control every act moves).
async fn seed_authorship(pool: &PgPool, author: Uuid, group: Uuid, x: Uuid) -> Authorship {
    let (w1, _) = seed_agent_with_group(pool, "k1-http-authored-by").await;
    let (w2, _) = seed_agent_with_group(pool, "k1-http-asserted-by").await;
    let y = claim_of(pool, author, group, "k1 http third claim").await;
    Authorship {
        authored: edge(pool, (w1, "agent"), (x, "claim"), "AUTHORED", None).await,
        asserts: edge(pool, (w2, "agent"), (x, "claim"), "asserts", None).await,
        control: edge(pool, (y, "claim"), (x, "claim"), "supports", None).await,
    }
}

/// The supersede route twice, cascade inline: the second act retires a
/// successor carrying the first act's REAL act edge. R-133 (SPEC SF-23).
#[sqlx::test(migrations = "../../migrations")]
async fn http_supersede_leaves_agent_authorship_and_act_edges_on_the_retired_claim(pool: PgPool) {
    http_supersede_k1(&pool, true).await;
}

/// As above with no maintenance connection: each cascade is deferred, then
/// replayed on the maintenance login.
#[sqlx::test(migrations = "../../migrations")]
async fn http_supersede_deferred_replay_leaves_agent_authorship_and_act_edges(pool: PgPool) {
    http_supersede_k1(&pool, false).await;
}

async fn http_supersede_k1(pool: &PgPool, inline: bool) {
    let pool = pool.clone();
    let state = app_role_state(&pool, inline).await;
    let (author, group) = seed_agent_with_group(&pool, "k1-http-supersede").await;
    let first = claim_of(&pool, author, group, "k1 http first version").await;
    let x = supersede_via_http(&state, &pool, author, first, status(inline)).await;
    settle(&pool, inline).await;
    let act_edge: Uuid = sqlx::query_scalar(
        "SELECT id FROM edges WHERE source_id = $1 AND target_id = $2 \
           AND relationship = 'AUTHORED' AND properties ? $3",
    )
    .bind(author)
    .bind(x)
    .bind(epigraph_db::SUPERSEDE_ACT_PROPERTY)
    .fetch_one(&pool)
    .await
    .expect("the first act's act edge on its successor");
    let a = seed_authorship(&pool, author, group, x).await;
    let kept = [a.authored, a.asserts, act_edge];
    let before = ends(&pool, &kept).await;

    let n = supersede_via_http(&state, &pool, author, x, status(inline)).await;
    settle(&pool, inline).await;

    assert_eq!(
        ends(&pool, &[a.control]).await[0].1,
        n,
        "the control supports edge followed the successor: the cascade ran"
    );
    assert_eq!(
        ends(&pool, &kept).await,
        before,
        "agent AUTHORED, agent asserts and the act edge stay on the retired claim"
    );
}

/// The dedup route, cascade inline. A supersession successor cannot be marked
/// (its `supersedes` is set), so the act edge is harness-written in the act's
/// shape. R-133 (SPEC SF-23).
#[sqlx::test(migrations = "../../migrations")]
async fn http_dedup_leaves_agent_authorship_and_act_edges_on_the_duplicate(pool: PgPool) {
    http_dedup_k1(&pool, true).await;
}

/// As above with no maintenance connection: deferred, then replayed.
#[sqlx::test(migrations = "../../migrations")]
async fn http_dedup_deferred_replay_leaves_agent_authorship_and_act_edges(pool: PgPool) {
    http_dedup_k1(&pool, false).await;
}

async fn http_dedup_k1(pool: &PgPool, inline: bool) {
    let pool = pool.clone();
    let state = app_role_state(&pool, inline).await;
    let (author, group) = seed_agent_with_group(&pool, "k1-http-dedup").await;
    let dup = claim_of(&pool, author, group, "k1 http duplicate").await;
    let canonical = claim_of(&pool, author, group, "k1 http canonical").await;
    let a = seed_authorship(&pool, author, group, dup).await;
    let act_edge = edge(
        &pool,
        (author, "agent"),
        (dup, "claim"),
        "AUTHORED",
        Some(act_marker()),
    )
    .await;
    let kept = [a.authored, a.asserts, act_edge];
    let before = ends(&pool, &kept).await;

    let Json(resp) = mark_duplicate(
        ViewerExtractor(viewer(&pool, author).await),
        State(state),
        human(author),
        Path(dup),
        Json(DedupRequest {
            canonical_id: canonical,
            reason: None,
        }),
    )
    .await
    .expect("the author's dedup");
    let cascade = serde_json::to_value(&resp.cascade).expect("cascade");
    assert_eq!(cascade["status"], status(inline), "{cascade}");
    settle(&pool, inline).await;

    let control = ends(&pool, &[a.control]).await[0];
    assert_eq!(
        (control.1, control.2),
        (canonical, true),
        "the control supports edge followed the canonical: the repair ran"
    );
    assert_eq!(
        ends(&pool, &kept).await,
        before,
        "agent AUTHORED, agent asserts and the act edge stay on the duplicate"
    );
}

// ── K2: retracted edges ─────────────────────────────────────────────────────

/// A retracted incoming and a retracted outgoing edge on the predecessor, and
/// their live twins (the controls, which move).
struct Retracted {
    x: Uuid,
    y: Uuid,
    z: Uuid,
    incoming: Uuid,
    outgoing: Uuid,
    live_in: Uuid,
    live_out: Uuid,
}

async fn seed_retracted(pool: &PgPool, author: Uuid, group: Uuid) -> Retracted {
    let x = claim_of(pool, author, group, "k2 http predecessor").await;
    let y = claim_of(pool, author, group, "k2 http supporter").await;
    let z = claim_of(pool, author, group, "k2 http supported claim").await;
    let incoming = edge(pool, (y, "claim"), (x, "claim"), "supports", None).await;
    let outgoing = edge(pool, (x, "claim"), (z, "claim"), "supports", None).await;
    retract(pool, incoming).await;
    retract(pool, outgoing).await;
    Retracted {
        x,
        y,
        z,
        incoming,
        outgoing,
        live_in: edge(pool, (y, "claim"), (x, "claim"), "corroborates", None).await,
        live_out: edge(pool, (x, "claim"), (z, "claim"), "corroborates", None).await,
    }
}

async fn assert_retracted_stayed(pool: &PgPool, r: &Retracted, before: &[Ends], n: Uuid) {
    assert_eq!(
        ends(pool, &[r.live_in, r.live_out]).await,
        vec![(r.y, n, true), (n, r.z, true)],
        "the live controls followed the successor: the cascade ran"
    );
    assert_eq!(
        ends(pool, &[r.incoming, r.outgoing]).await,
        before,
        "the retracted incoming and outgoing edges stay on the predecessor"
    );
}

/// The supersede, cascade inline.
#[sqlx::test(migrations = "../../migrations")]
async fn http_supersede_inline_leaves_retracted_edges_on_the_predecessor(pool: PgPool) {
    let state = app_role_state(&pool, true).await;
    let (author, group) = seed_agent_with_group(&pool, "k2-http-inline").await;
    let r = seed_retracted(&pool, author, group).await;
    let before = ends(&pool, &[r.incoming, r.outgoing]).await;

    let n = supersede_via_http(&state, &pool, author, r.x, "applied").await;

    assert_retracted_stayed(&pool, &r, &before, n).await;
}

/// The supersede with no maintenance connection: deferred, then replayed on
/// the maintenance login.
#[sqlx::test(migrations = "../../migrations")]
async fn http_supersede_deferred_replay_leaves_retracted_edges_on_the_predecessor(pool: PgPool) {
    let state = app_role_state(&pool, false).await;
    let (author, group) = seed_agent_with_group(&pool, "k2-http-deferred").await;
    let r = seed_retracted(&pool, author, group).await;
    let before = ends(&pool, &[r.incoming, r.outgoing]).await;

    let n = supersede_via_http(&state, &pool, author, r.x, "deferred").await;
    let report = replay_now(&pool).await;
    assert_eq!((report.applied, report.failed), (1, 0), "{report:?}");

    assert_retracted_stayed(&pool, &r, &before, n).await;
}

/// Migration 470: the dedup's repair would re-point an edge declared private
/// to two groups onto a canonical private to a third. The repair is refused
/// and rolls back whole, inline and on the replay; the caller's status names
/// the code and nothing else of the refusal.
#[sqlx::test(migrations = "../../migrations")]
async fn http_dedup_names_the_refusal_of_a_declared_edge_re_point(pool: PgPool) {
    for inline in [true, false] {
        let state = app_role_state(&pool, inline).await;
        let (author, group) = seed_agent_with_group(&pool, "ten09-http").await;
        let (_, h) = seed_agent_with_group(&pool, "ten09-http-h").await;
        let (_, k) = seed_agent_with_group(&pool, "ten09-http-k").await;
        let dup = claim_of(&pool, author, group, "ten09 http duplicate").await;
        let other = claim_of(&pool, author, group, "ten09 http other end").await;
        let canonical = claim_of(&pool, author, group, "ten09 http canonical").await;
        sqlx::query("UPDATE claims SET visibility = 'group' WHERE id = $1")
            .bind(canonical)
            .execute(&pool)
            .await
            .expect("a private canonical");
        let edge: Uuid = sqlx::query_scalar(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                                visibility, owner_group_id, co_owner_group_id) \
             VALUES ($1, 'claim', $2, 'claim', 'supports', 'group', $3, $4) RETURNING id",
        )
        .bind(dup)
        .bind(other)
        .bind(h)
        .bind(k)
        .fetch_one(&pool)
        .await
        .expect("a declared edge");

        let Json(resp) = mark_duplicate(
            ViewerExtractor(viewer(&pool, author).await),
            State(state),
            human(author),
            Path(dup),
            Json(DedupRequest {
                canonical_id: canonical,
                reason: None,
            }),
        )
        .await
        .expect("the author's own act commits");
        let cascade = serde_json::to_value(&resp.cascade).expect("cascade");
        if inline {
            assert_eq!(cascade["status"], "failed", "{cascade}");
            let reason = cascade["reason"].as_str().expect("a reason");
            assert!(reason.contains("(TEN09)"), "{reason}");
            for hidden in [edge, h, k] {
                assert!(!cascade.to_string().contains(&hidden.to_string()));
            }
            assert!(!reason.contains("epigraph tenancy"), "{reason}");
        } else {
            assert_eq!(cascade["status"], "deferred", "{cascade}");
            let report = replay_now(&pool).await;
            assert_eq!(report.applied, 0, "{report:?}");
            assert!(report.failed >= 1, "{report:?}");
        }
        assert_eq!(ends(&pool, &[edge]).await, [(dup, other, true)]);
        let tuple: (Uuid, Option<Uuid>) =
            sqlx::query_as("SELECT owner_group_id, co_owner_group_id FROM edges WHERE id = $1")
                .bind(edge)
                .fetch_one(&pool)
                .await
                .expect("tuple");
        assert_eq!(tuple, (h, Some(k)), "the declaration is intact");
    }
}
