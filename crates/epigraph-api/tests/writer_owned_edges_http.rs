//! Migration 120 (operator decision D8) through the HTTP edge write routes, on
//! the APPLICATION ROLE.
//!
//! Before batch W12b the five edge write handlers ran on the unstamped raw
//! pool: every HTTP-created edge between two public claims landed world-owned
//! (administrative from birth), and on the application role the owner's own
//! patch and retract matched zero rows. They now run on a transaction stamped
//! with the caller's viewer (`AppState::write_as`).
//!
//! # The instrument
//!
//! BOTH pools of the `AppState` are downgraded to `epigraph_app`: the stamped
//! `ScopedPool` (`connect_downgraded_for_tests`) that the converted handlers
//! write through, and the raw `db_pool` their post-commit side effects use. A
//! superuser pool bypasses every policy, so on one "the patch changed 0 rows"
//! and "the patch changed 1 row" would be indistinguishable. Handlers are
//! invoked directly, with the caller's `ViewerExtractor`.

mod viewer_fixture;

use axum::extract::{Path, State};
use axum::response::IntoResponse;
use axum::Extension;
use axum::Json;
use epigraph_api::errors::ApiError;
use epigraph_api::middleware::bearer::AuthContext;
use epigraph_api::middleware::bearer::ViewerExtractor;
use epigraph_api::middleware::ClientType;
use epigraph_api::routes::conventions::{forget_convention, share_skill, ShareSkillRequest};
use epigraph_api::routes::edges::{
    create_edge, create_hierarchical_edge, delete_edge, patch_edge, relate_claims,
    CreateEdgeRequest, LinkHierarchicalRequest, PatchEdgeRequest, RelateClaimsRequest,
};
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use http_body_util::BodyExt;
use sqlx::PgPool;
use uuid::Uuid;
use viewer_fixture::{
    database_url_for, downgraded_pool, seed_agent_with_group, seed_edge, seed_group_claim,
    seed_public_claim, world_group,
};

async fn app_role_state(pool: &PgPool) -> AppState {
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(pool)
            .await
            .expect("read epigraph_app");
    assert!(
        !bypassrls,
        "epigraph_app holds BYPASSRLS: every arm here is vacuous"
    );
    let url = database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let raw = downgraded_pool(pool, "epigraph_app").await;
    let mut state = AppState::with_db(raw, ApiConfig::default());
    state.scoped = Some(scoped);
    state
        .load_entity_type_cache()
        .await
        .expect("load the entity-type cache");
    state
}

/// The shape of a deployment still serving on a privileged DSN (before the
/// application-role move): the raw `db_pool` is the harness superuser, so a
/// handler's unstamped statements land; the stamped `ScopedPool` is the
/// application role, so an edge written through `AppState::write_as` is held
/// to the caller's own writable groups and proves the stamp.
async fn privileged_raw_state(pool: &PgPool) -> AppState {
    let url = database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let mut state = AppState::with_db(pool.clone(), ApiConfig::default());
    state.scoped = Some(scoped);
    state
        .load_entity_type_cache()
        .await
        .expect("load the entity-type cache");
    state
}

async fn viewer(pool: &PgPool, agent: Uuid) -> Viewer {
    Viewer::resolve(pool, agent).await.expect("resolve")
}

/// The `AuthContext` `bearer_auth_middleware` attaches for `agent`'s token with
/// `scopes`. The converted handlers take `ViewerExtractor`, which refuses a
/// request without one, so they check the scope unconditionally.
fn auth_with(agent: Uuid, scopes: &[&str]) -> Option<Extension<AuthContext>> {
    Some(Extension(AuthContext {
        client_id: agent,
        agent_id: Some(agent),
        owner_id: Some(agent),
        client_type: ClientType::Service,
        scopes: scopes.iter().map(|s| (*s).to_string()).collect(),
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    }))
}

fn auth(agent: Uuid) -> Option<Extension<AuthContext>> {
    auth_with(agent, &["edges:write"])
}

/// `(owner, visibility, co_owner, writer_group_id, valid_to IS NULL, properties)`.
type Row = (
    Uuid,
    String,
    Option<Uuid>,
    Option<Uuid>,
    bool,
    serde_json::Value,
);

async fn row(pool: &PgPool, e: Uuid) -> Row {
    sqlx::query_as(
        "SELECT owner_group_id, visibility::text, co_owner_group_id, writer_group_id, \
                valid_to IS NULL, properties FROM edges WHERE id = $1",
    )
    .bind(e)
    .fetch_one(pool)
    .await
    .expect("edge row")
}

fn create_body(source: Uuid, target: Uuid) -> CreateEdgeRequest {
    CreateEdgeRequest {
        source_id: source,
        target_id: target,
        source_type: "claim".to_string(),
        target_type: "claim".to_string(),
        relationship: "supports".to_string(),
        properties: None,
        labels: None,
        valid_from: None,
        valid_to: None,
        if_not_exists: false,
    }
}

fn note(n: &str) -> PatchEdgeRequest {
    PatchEdgeRequest {
        valid_to: None,
        properties: Some(serde_json::json!({ "note": n })),
    }
}

/// The status and JSON body an `ApiError` renders.
async fn rendered(e: ApiError) -> (u16, serde_json::Value) {
    let resp = e.into_response();
    let status = resp.status().as_u16();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
    )
}

async fn assert_not_owner(e: ApiError, rule: &str) {
    let (status, body) = rendered(e).await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["error"], "not_owner", "{body}");
    assert_eq!(body["rule"], rule, "{body}");
    assert_eq!(body["retryable"], false, "{body}");
}

/// Test 12: the owner creates, patches and retracts over HTTP on the
/// application role, one row each, and the edge is its writer group's. A
/// bystander who can read it gets `403 not_owner` naming the rule, with nothing
/// written; a world edge names the administrative rule; an edge the bystander
/// cannot read is still a 404.
#[sqlx::test(migrations = "../../migrations")]
async fn the_owner_writes_its_edge_over_http_and_a_bystander_is_refused_by_name(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (author, _) = seed_agent_with_group(&pool, "author").await;
    let (w, w_g) = seed_agent_with_group(&pool, "http-writer-w").await;
    let (z, _) = seed_agent_with_group(&pool, "http-bystander-z").await;
    let a = seed_public_claim(&pool, author, "w12b http public a").await;
    let b = seed_public_claim(&pool, author, "w12b http public b").await;
    let c = seed_public_claim(&pool, author, "w12b http public c").await;
    let world_edge = seed_edge(&pool, b, c).await;
    assert_eq!(row(&pool, world_edge).await.0, world_group(&pool).await);
    let w_private = seed_group_claim(&pool, w, w_g, "w12b http W-private").await;
    let hidden = seed_edge(&pool, w_private, a).await;

    // A token without `edges:write` cannot create (403), and nothing is
    // written. The other handlers are checked on W's OWN edge below.
    let edges_before: i64 = sqlx::query_scalar("SELECT count(*) FROM edges")
        .fetch_one(&pool)
        .await
        .expect("count");
    let no_scope = create_edge(
        ViewerExtractor(viewer(&pool, w).await),
        State(state.clone()),
        auth_with(w, &["claims:read"]),
        Json(create_body(a, b)),
    )
    .await
    .expect_err("no edges:write scope");
    assert!(
        matches!(no_scope, ApiError::Forbidden { .. }),
        "{no_scope:?}"
    );
    let edges_after: i64 = sqlx::query_scalar("SELECT count(*) FROM edges")
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(edges_after, edges_before, "nothing written");

    // W creates: 201, its own, the author record set.
    let (status, Json(created)) = create_edge(
        ViewerExtractor(viewer(&pool, w).await),
        State(state.clone()),
        auth(w),
        Json(create_body(a, b)),
    )
    .await
    .expect("the owner creates its edge over HTTP on the application role");
    assert_eq!(status.as_u16(), 201);
    assert!(created.owned_by_caller);
    let edge = created.edge.id;
    let r = row(&pool, edge).await;
    assert_eq!(
        (r.0, r.1.as_str(), r.2, r.3, r.4),
        (w_g, "public", None, Some(w_g), true)
    );

    // The scope check is unconditional in every converted handler: W, whose
    // edge this is and who may otherwise patch, retract and relate, is
    // refused 403 by each without `edges:write`, and nothing is written.
    let no_scope = || auth_with(w, &["claims:read"]);
    let edges_before: i64 = sqlx::query_scalar("SELECT count(*) FROM edges")
        .fetch_one(&pool)
        .await
        .expect("count");
    let refused = patch_edge(
        ViewerExtractor(viewer(&pool, w).await),
        State(state.clone()),
        no_scope(),
        Path(edge),
        Json(note("without the scope")),
    )
    .await
    .expect_err("patch without edges:write");
    assert!(matches!(refused, ApiError::Forbidden { .. }), "{refused:?}");
    let refused = delete_edge(
        ViewerExtractor(viewer(&pool, w).await),
        State(state.clone()),
        no_scope(),
        Path(edge),
    )
    .await
    .expect_err("delete without edges:write");
    assert!(matches!(refused, ApiError::Forbidden { .. }), "{refused:?}");
    let refused = relate_claims(
        ViewerExtractor(viewer(&pool, w).await),
        State(state.clone()),
        no_scope(),
        Path(a),
        Json(RelateClaimsRequest {
            target_claim_id: b,
            properties: None,
        }),
    )
    .await
    .expect_err("relate without edges:write");
    assert!(matches!(refused, ApiError::Forbidden { .. }), "{refused:?}");
    let r = row(&pool, edge).await;
    assert!(
        r.4 && r.5 == serde_json::json!({}),
        "W's edge is untouched: {r:?}"
    );
    let edges_after: i64 = sqlx::query_scalar("SELECT count(*) FROM edges")
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(edges_after, edges_before, "relate wrote no edge");

    // Z: refused by name, nothing written.
    let refused = patch_edge(
        ViewerExtractor(viewer(&pool, z).await),
        State(state.clone()),
        auth(z),
        Path(edge),
        Json(note("by z")),
    )
    .await
    .expect_err("not Z's to patch");
    assert_not_owner(refused, "owned_by_another_writer").await;
    let refused = delete_edge(
        ViewerExtractor(viewer(&pool, z).await),
        State(state.clone()),
        auth(z),
        Path(edge),
    )
    .await
    .expect_err("not Z's to delete");
    assert_not_owner(refused, "owned_by_another_writer").await;
    let r = row(&pool, edge).await;
    assert!(
        r.4 && r.5 == serde_json::json!({}),
        "nothing written: {r:?}"
    );

    // A world edge: administrative. An invisible edge: 404.
    let refused = delete_edge(
        ViewerExtractor(viewer(&pool, z).await),
        State(state.clone()),
        auth(z),
        Path(world_edge),
    )
    .await
    .expect_err("admin-only");
    assert_not_owner(refused, "administrative_edge").await;
    let missing = delete_edge(
        ViewerExtractor(viewer(&pool, z).await),
        State(state.clone()),
        auth(z),
        Path(hidden),
    )
    .await
    .expect_err("invisible to Z");
    assert_eq!(rendered(missing).await.0, 404);

    // W patches and retracts its own: one row each.
    let Json(patched) = patch_edge(
        ViewerExtractor(viewer(&pool, w).await),
        State(state.clone()),
        auth(w),
        Path(edge),
        Json(note("by w")),
    )
    .await
    .expect("the owner patches its edge");
    assert_eq!(patched.properties["note"], "by w");
    let status = delete_edge(
        ViewerExtractor(viewer(&pool, w).await),
        State(state.clone()),
        auth(w),
        Path(edge),
    )
    .await
    .expect("the owner retracts its edge");
    assert_eq!(status.as_u16(), 204);
    let r = row(&pool, edge).await;
    assert!(!r.4, "retracted");
    assert_eq!(r.5["note"], "by w");
}

/// The other two converted write routes own their edges by the caller too, and
/// a caller that may not write the meet of a mixed edge is refused (403) with
/// nothing written.
#[sqlx::test(migrations = "../../migrations")]
async fn hierarchical_and_relate_are_the_callers_and_a_mixed_edge_is_decided_by_its_group(
    pool: PgPool,
) {
    let state = app_role_state(&pool).await;
    let (author, _) = seed_agent_with_group(&pool, "author").await;
    let (w, w_g) = seed_agent_with_group(&pool, "http-writer-w").await;
    let (owner, g) = seed_agent_with_group(&pool, "group-owner").await;
    let (reader, _) = seed_agent_with_group(&pool, "reader-of-g").await;
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'reader')",
    )
    .bind(g)
    .bind(reader)
    .execute(&pool)
    .await
    .expect("reader membership");
    let a = seed_public_claim(&pool, author, "w12b http public a").await;
    let b = seed_public_claim(&pool, author, "w12b http public b").await;
    let private = seed_group_claim(&pool, owner, g, "w12b http G-private").await;
    let link = |pool: PgPool, state: AppState| async move {
        create_hierarchical_edge(
            ViewerExtractor(viewer(&pool, w).await),
            State(state),
            auth(w),
            Json(LinkHierarchicalRequest {
                source_claim_id: a,
                target_claim_id: b,
                relationship: "decomposes_to".to_string(),
                properties: None,
            }),
        )
        .await
    };

    // Migration 407: `b` is a world-owned ROOT and W does not write the world
    // group, so W may not attach above it. The route answers the refusal as
    // 403 with the database's DCR01 text, and writes nothing.
    let refused = link(pool.clone(), state.clone())
        .await
        .expect_err("W may not attach above a root of a group it does not write");
    let (status, body) = rendered(refused).await;
    assert_eq!(status, 403, "{body}");
    assert!(body.to_string().contains("DCR01"), "{body}");
    assert_eq!(edges_between(&pool, a, b).await, 0, "nothing written");

    // Once `b` has a public parent it is no root, and the link is W's.
    seed_public_parent(&pool, author, b).await;
    let (_, Json(h)) = link(pool.clone(), state.clone())
        .await
        .expect("hierarchical link");
    assert!(h.created && h.owned_by_caller);
    assert_eq!(row(&pool, h.edge_id).await.0, w_g);

    let (_, Json(rel)) = relate_claims(
        ViewerExtractor(viewer(&pool, w).await),
        State(state.clone()),
        auth(w),
        Path(a),
        Json(RelateClaimsRequest {
            target_claim_id: b,
            properties: None,
        }),
    )
    .await
    .expect("relate");
    let ids: Vec<Uuid> = serde_json::from_value(rel["edge_ids"].clone()).expect("edge ids");
    assert_eq!(ids.len(), 2);
    for id in ids {
        let r = row(&pool, id).await;
        assert_eq!(
            (r.0, r.3),
            (w_g, Some(w_g)),
            "both RELATES_TO edges are W's"
        );
    }

    let before: i64 = sqlx::query_scalar("SELECT count(*) FROM edges")
        .fetch_one(&pool)
        .await
        .expect("count");
    let refused = create_edge(
        ViewerExtractor(viewer(&pool, reader).await),
        State(state.clone()),
        auth(reader),
        Json(create_body(a, private)),
    )
    .await
    .expect_err("a reader of G may not write an edge the meet gives to G");
    assert_eq!(rendered(refused).await.0, 403);
    let after: i64 = sqlx::query_scalar("SELECT count(*) FROM edges")
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(after, before, "nothing written");
}

/// Brief 4.4: a registered handler that already holds a viewer writes its
/// in-scope edge on a transaction stamped with the caller's viewer.
/// `share_skill` (claim -> claim SHARED_BY) and `forget_convention`
/// (evidence -> claim REFUTES) write everything on one `AppState::write_as`
/// transaction. The edge is the caller's team's (its copy is the source) or the
/// caller's, and the caller (not a
/// bystander) can retract it on the application role.
#[sqlx::test(migrations = "../../migrations")]
async fn a_viewer_holding_handlers_edge_is_the_callers(pool: PgPool) {
    let state = privileged_raw_state(&pool).await;
    let app = app_role_state(&pool).await;
    let (author, _) = seed_agent_with_group(&pool, "author").await;
    let (w, w_g) = seed_agent_with_group(&pool, "http-sharer-w").await;
    let (z, _) = seed_agent_with_group(&pool, "http-bystander-z").await;
    let workflow = seed_public_claim(&pool, author, "w12b http shared workflow").await;
    sqlx::query("UPDATE claims SET labels = ARRAY['workflow'] WHERE id = $1")
        .bind(workflow)
        .execute(&pool)
        .await
        .expect("label the workflow");
    let convention = seed_public_claim(&pool, author, "w12b http convention").await;

    // share_skill: the copy is the team's, and so is its SHARED_BY edge, which
    // starts at the copy (migration 482).
    let team: Uuid = sqlx::query_scalar(
        "WITH g AS (INSERT INTO groups (display_name, did_key, public_key, kind) \
                    VALUES ('w12b sharers', 'did:epigraph:test-team:' || $1::text, \
                            decode(repeat('ab', 32), 'hex'), 'team') RETURNING id) \
         INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         SELECT g.id, $1, ''::bytea, 0, 'writer' FROM g RETURNING group_id",
    )
    .bind(w)
    .fetch_one(&pool)
    .await
    .expect("a team W writes");
    let (status, Json(shared)) = share_skill(
        write_scope(),
        ViewerExtractor(viewer(&pool, w).await),
        State(state.clone()),
        Json(ShareSkillRequest {
            workflow_id: workflow,
            group_id: Some(team),
        }),
    )
    .await
    .expect("W shares the workflow");
    assert_eq!(status.as_u16(), 201);
    let r = row(&pool, shared.edge_id).await;
    assert_eq!(
        (r.0, r.1.as_str(), r.2, r.3, r.4),
        (team, "public", None, Some(w_g), true),
        "the team's SHARED_BY edge, written by the caller, not an administrative one"
    );
    let refused = delete_edge(
        ViewerExtractor(viewer(&pool, z).await),
        State(app.clone()),
        auth(z),
        Path(shared.edge_id),
    )
    .await
    .expect_err("not Z's to retract");
    assert_not_owner(refused, "owned_by_another_writer").await;
    assert!(row(&pool, shared.edge_id).await.4, "still in force");
    let status = delete_edge(
        ViewerExtractor(viewer(&pool, w).await),
        State(app.clone()),
        auth(w),
        Path(shared.edge_id),
    )
    .await
    .expect("W retracts the edge it wrote");
    assert_eq!(status.as_u16(), 204);
    assert!(!row(&pool, shared.edge_id).await.4, "retracted");

    // forget_convention: the REFUTES edge is W's.
    let Json(forgotten) = forget_convention(
        ViewerExtractor(viewer(&pool, w).await),
        State(state.clone()),
        auth_with(w, &["claims:admin"]),
        Path(convention),
    )
    .await
    .expect("W forgets the convention");
    assert_eq!(forgotten.claim_id, convention);
    let refutes: Vec<(Uuid, String, Option<Uuid>, Option<Uuid>)> = sqlx::query_as(
        "SELECT owner_group_id, visibility::text, co_owner_group_id, writer_group_id \
           FROM edges WHERE target_id = $1 AND relationship = 'refutes'",
    )
    .bind(convention)
    .fetch_all(&pool)
    .await
    .expect("REFUTES edges");
    assert_eq!(
        refutes,
        vec![(w_g, "public".to_string(), None, Some(w_g))],
        "exactly one REFUTES edge, the caller's"
    );
}

/// `W`'s own `asserts` edge to `claim` with `properties`, as `POST /api/v1/edges`
/// takes it.
fn asserts_body(w: Uuid, claim: Uuid, properties: serde_json::Value) -> CreateEdgeRequest {
    CreateEdgeRequest {
        source_id: w,
        target_id: claim,
        source_type: "agent".to_string(),
        target_type: "claim".to_string(),
        relationship: "asserts".to_string(),
        properties: Some(properties),
        labels: None,
        valid_from: None,
        valid_to: None,
        if_not_exists: false,
    }
}

/// Edges into `claim` whose properties carry the act marker.
async fn marked_into(pool: &PgPool, claim: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM edges WHERE target_id = $1 AND properties ? 'supersede_act'",
    )
    .bind(claim)
    .fetch_one(pool)
    .await
    .expect("count marked edges")
}

/// `properties.supersede_act` marks a supersession's own `AUTHORED` edge (its
/// acting agent), which the arming census and the edge migration key on, so
/// only the act writes it: `POST /api/v1/edges` refuses a body carrying it
/// (400, nothing written). The same agent-sourced shape without the marker
/// (W's own `asserts`: `AUTHORED` itself is the act's alone since backlog
/// 5fb527c4 and refused by name), even
/// spelling a supersession `tool`, is written (201), so the refusal is the
/// key's.
#[sqlx::test(migrations = "../../migrations")]
async fn an_http_edge_create_cannot_carry_the_supersede_act_marker(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (w, _) = seed_agent_with_group(&pool, "http-act-marker-w").await;
    let plain = seed_public_claim(&pool, w, "act marker calibration target").await;
    let forged = seed_public_claim(&pool, w, "act marker forged target").await;

    let (status, _) = create_edge(
        ViewerExtractor(viewer(&pool, w).await),
        State(state.clone()),
        auth(w),
        Json(asserts_body(
            w,
            plain,
            serde_json::json!({"tool": "supersede_claim", "was_created": true}),
        )),
    )
    .await
    .expect("CALIBRATION: W writes its own edge spelling a supersession tool");
    assert_eq!(status.as_u16(), 201);

    let refused = create_edge(
        ViewerExtractor(viewer(&pool, w).await),
        State(state.clone()),
        auth(w),
        Json(asserts_body(
            w,
            forged,
            serde_json::json!({
                "tool": "supersede_claim",
                "was_created": true,
                "supersede_act": "supersede_claim",
            }),
        )),
    )
    .await
    .expect_err("the act marker is reserved");
    let (status, body) = rendered(refused).await;
    assert_eq!(status, 400, "{body}");
    assert!(
        body.to_string().contains("supersede_act") && body.to_string().contains("reserved"),
        "the refusal names the reserved key: {body}"
    );
    let written: i64 = sqlx::query_scalar("SELECT count(*) FROM edges WHERE target_id = $1")
        .bind(forged)
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(written, 0, "nothing written");
}

/// `properties.ingest_written` is the document ingest's proof that it wrote an
/// `authored` / `asserts` edge, the only edges a provenance read counts. Over
/// HTTP it is refused like the act marker: a create carrying it (here the
/// caller's own asserts edge, which is otherwise writable) is a 400 naming
/// the key, with nothing written, and so is a patch adding it to the caller's
/// own edge. (The database refuses it to every writer as well; this is the
/// readable refusal.)
#[sqlx::test(migrations = "../../migrations")]
async fn an_http_edge_write_cannot_carry_the_ingest_written_marker(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (w, w_g) = seed_agent_with_group(&pool, "http-ingest-marker-w").await;
    let claim = seed_group_claim(&pool, w, w_g, "ingest marker patch target").await;
    let forged = seed_public_claim(&pool, w, "ingest marker forged target").await;

    let refused = create_edge(
        ViewerExtractor(viewer(&pool, w).await),
        State(state.clone()),
        auth(w),
        Json(asserts_body(
            w,
            forged,
            serde_json::json!({"ingest_written": "ingest_document"}),
        )),
    )
    .await
    .expect_err("the ingest marker is reserved");
    let (status, body) = rendered(refused).await;
    assert_eq!(status, 400, "{body}");
    assert!(
        body.to_string().contains("ingest_written") && body.to_string().contains("reserved"),
        "the refusal names the reserved key: {body}"
    );
    let written: i64 = sqlx::query_scalar("SELECT count(*) FROM edges WHERE target_id = $1")
        .bind(forged)
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(written, 0, "nothing written");

    let (_, Json(created)) = create_edge(
        ViewerExtractor(viewer(&pool, w).await),
        State(state.clone()),
        auth(w),
        Json(asserts_body(
            w,
            claim,
            serde_json::json!({"tool": "submit_claim"}),
        )),
    )
    .await
    .expect("CALIBRATION: W writes its own asserts edge");
    let refused = patch_edge(
        ViewerExtractor(viewer(&pool, w).await),
        State(state.clone()),
        auth(w),
        Path(created.edge.id),
        Json(PatchEdgeRequest {
            valid_to: None,
            properties: Some(serde_json::json!({"ingest_written": "ingest_document"})),
        }),
    )
    .await
    .expect_err("the ingest marker is reserved on a patch");
    let (status, body) = rendered(refused).await;
    assert_eq!(status, 400, "{body}");
    assert!(
        row(&pool, created.edge.id)
            .await
            .5
            .get("ingest_written")
            .is_none(),
        "nothing merged"
    );
}

/// `PATCH /api/v1/edges/:id` refuses a merge carrying `properties.supersede_act`
/// (400, the edge unchanged), on W's own `asserts` edge (to a claim of W's
/// group), which W may patch otherwise (the calibration merge, spelling a supersession `tool`, lands).
#[sqlx::test(migrations = "../../migrations")]
async fn an_http_edge_patch_cannot_set_the_supersede_act_marker(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (w, w_g) = seed_agent_with_group(&pool, "http-act-marker-patch-w").await;
    // A claim of W's own group, so W's asserts edge to it is W's to patch (an
    // agent -> public-claim edge is world-owned, administrative).
    let claim = seed_group_claim(&pool, w, w_g, "act marker patch target").await;
    let (_, Json(created)) = create_edge(
        ViewerExtractor(viewer(&pool, w).await),
        State(state.clone()),
        auth(w),
        Json(asserts_body(
            w,
            claim,
            serde_json::json!({"tool": "submit_claim", "was_created": true}),
        )),
    )
    .await
    .expect("W writes its asserts edge");
    let edge = created.edge.id;

    let Json(patched) = patch_edge(
        ViewerExtractor(viewer(&pool, w).await),
        State(state.clone()),
        auth(w),
        Path(edge),
        Json(PatchEdgeRequest {
            valid_to: None,
            properties: Some(serde_json::json!({"tool": "supersede_claim"})),
        }),
    )
    .await
    .expect("CALIBRATION: W patches its own edge");
    assert_eq!(patched.properties["tool"], "supersede_claim");

    let refused = patch_edge(
        ViewerExtractor(viewer(&pool, w).await),
        State(state.clone()),
        auth(w),
        Path(edge),
        Json(PatchEdgeRequest {
            valid_to: None,
            properties: Some(serde_json::json!({"supersede_act": "supersede_claim"})),
        }),
    )
    .await
    .expect_err("the act marker is reserved");
    let (status, body) = rendered(refused).await;
    assert_eq!(status, 400, "{body}");
    assert!(
        body.to_string().contains("supersede_act") && body.to_string().contains("reserved"),
        "the refusal names the reserved key: {body}"
    );
    let props = row(&pool, edge).await.5;
    assert_eq!(
        props["tool"], "supersede_claim",
        "the calibration merge landed"
    );
    assert_eq!(
        marked_into(&pool, claim).await,
        0,
        "nothing merged: {props}"
    );
}

/// The `claims:write` scope the write handlers now take as their first
/// extractor (backlog f00d75ab). A direct handler call stands in for the
/// bearer middleware, so it supplies the scope the route checks.
fn write_scope() -> epigraph_api::middleware::bearer::RequireScopeWrite {
    let principal = uuid::Uuid::new_v4();
    epigraph_api::middleware::bearer::RequireScopeWrite(
        epigraph_api::middleware::bearer::AuthContext {
            client_id: principal,
            agent_id: Some(principal),
            owner_id: Some(principal),
            client_type: epigraph_api::middleware::ClientType::Service,
            scopes: vec!["claims:write".to_string()],
            jti: uuid::Uuid::new_v4(),
            family_id: None,
            elevation_claim: None,
            elevation: None,
            admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
            delegated_by: None,
        },
    )
}

/// Give `child` a public `decomposes_to` parent, written on the owner pool
/// (a bypass session), so `child` is no ROOT. Migration 407 refuses a
/// non-privileged `decomposes_to` edge onto a root claim whose group the
/// writer does not write, and `seed_public_claim` claims are world-owned,
/// which no session writes.
async fn seed_public_parent(pool: &PgPool, agent: Uuid, child: Uuid) -> Uuid {
    let parent = seed_public_claim(pool, agent, &format!("public parent of {child}")).await;
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', 'decomposes_to')",
    )
    .bind(parent)
    .bind(child)
    .execute(pool)
    .await
    .expect("seed a public parent edge");
    parent
}

/// Edges between `a` and `b` in either direction, in force or not.
async fn edges_between(pool: &PgPool, a: Uuid, b: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM edges \
          WHERE (source_id = $1 AND target_id = $2) OR (source_id = $2 AND target_id = $1)",
    )
    .bind(a)
    .bind(b)
    .fetch_one(pool)
    .await
    .expect("count edges")
}

/// `err` is the refusal `POST /api/v1/edges` answers for `properties`: a 400
/// on the `properties` field with exactly the shared refusal text.
fn assert_reserved_refusal(err: ApiError, properties: &serde_json::Value, route: &str) {
    let expected = epigraph_db::reserved_edge_property_refusal(properties)
        .unwrap_or_else(|| panic!("CALIBRATION: {properties} carries a reserved key"));
    match err {
        ApiError::ValidationError { field, reason } => {
            assert_eq!(field, "properties", "{route}: {properties}");
            assert_eq!(reason, expected, "{route}: {properties}");
        }
        other => panic!("{route}: {properties} answered {other:?}, not the reserved-key refusal"),
    }
}

/// `POST /api/v1/edges/hierarchical` and `POST /api/v1/claims/:id/relate`
/// write caller-supplied edge `properties` too, so they refuse every key of
/// `epigraph_db::RESERVED_EDGE_PROPERTIES` exactly as `POST /api/v1/edges`
/// does (400 on `properties`, the same text), with nothing written. Before,
/// both passed the body straight to the edge writer: a `supersede_act` marker
/// (which the supersede cascade keys on to leave an edge on the claim it
/// retires) or an ingest-record key landed on the caller's own edge.
/// CALIBRATION: the same routes write an ordinary property spelling a
/// supersession `tool`, so the refusal is about the reserved KEY.
#[sqlx::test(migrations = "../../migrations")]
async fn hierarchical_and_relate_refuse_every_reserved_edge_property(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (w, _) = seed_agent_with_group(&pool, "http-reserved-keys-w").await;
    let hierarchical = |a: Uuid, b: Uuid, properties: serde_json::Value| {
        let state = state.clone();
        let pool = pool.clone();
        async move {
            create_hierarchical_edge(
                ViewerExtractor(viewer(&pool, w).await),
                State(state),
                auth(w),
                Json(LinkHierarchicalRequest {
                    source_claim_id: a,
                    target_claim_id: b,
                    relationship: "decomposes_to".to_string(),
                    properties: Some(properties),
                }),
            )
            .await
            .map(|_| ())
        }
    };
    let relate = |a: Uuid, b: Uuid, properties: serde_json::Value| {
        let state = state.clone();
        let pool = pool.clone();
        async move {
            relate_claims(
                ViewerExtractor(viewer(&pool, w).await),
                State(state),
                auth(w),
                Path(a),
                Json(RelateClaimsRequest {
                    target_claim_id: b,
                    properties: Some(properties),
                }),
            )
            .await
            .map(|_| ())
        }
    };

    // CALIBRATION: an ordinary property lands through both routes.
    let ordinary = serde_json::json!({"tool": "supersede_claim"});
    let a = seed_public_claim(&pool, w, "reserved keys calibration a").await;
    let b = seed_public_claim(&pool, w, "reserved keys calibration b").await;
    // `b` must not be a world-owned ROOT, or migration 407 refuses the
    // calibration for a reason that is not about the property.
    seed_public_parent(&pool, w, b).await;
    hierarchical(a, b, ordinary.clone())
        .await
        .expect("CALIBRATION: hierarchical writes an ordinary property");
    assert_eq!(
        edges_between(&pool, a, b).await,
        1,
        "CALIBRATION: hierarchical"
    );
    let c = seed_public_claim(&pool, w, "reserved keys calibration c").await;
    relate(a, c, ordinary)
        .await
        .expect("CALIBRATION: relate writes an ordinary property");
    assert_eq!(edges_between(&pool, a, c).await, 2, "CALIBRATION: relate");

    for key in epigraph_db::RESERVED_EDGE_PROPERTIES {
        let properties = serde_json::json!({ *key: "supersede_claim", "note": "forged" });
        let a = seed_public_claim(&pool, w, &format!("reserved {key} source")).await;
        let b = seed_public_claim(&pool, w, &format!("reserved {key} target")).await;

        let err = hierarchical(a, b, properties.clone())
            .await
            .expect_err(&format!("hierarchical: {key} is reserved"));
        assert_reserved_refusal(err, &properties, "hierarchical");
        assert_eq!(
            edges_between(&pool, a, b).await,
            0,
            "hierarchical {key}: nothing written"
        );

        let err = relate(a, b, properties.clone())
            .await
            .expect_err(&format!("relate: {key} is reserved"));
        assert_reserved_refusal(err, &properties, "relate");
        assert_eq!(
            edges_between(&pool, a, b).await,
            0,
            "relate {key}: nothing written"
        );
    }
}
