//! The REST edge and match-candidate routes under migration 482 (backlog
//! 63018764; ruling 88a74b48): a link between two public claims is written,
//! patched and retired by the writers of its SOURCE claim's group. A caller
//! outside it gets a 403 whose text starts with `LNK01`, never a 500, and
//! nothing is written; a refused promote leaves its candidate pending.
//!
//! The handlers run on the APPLICATION role. The database rule itself is
//! pinned in `crates/epigraph-db/tests/claim_link_source_owned_482.rs`.

mod viewer_fixture;

use axum::extract::{Path, State};
use axum::response::IntoResponse;
use axum::{Extension, Json};
use epigraph_api::errors::ApiError;
use epigraph_api::middleware::bearer::{AuthContext, ViewerExtractor};
use epigraph_api::middleware::ClientType;
use epigraph_api::routes::cross_source::{decide_candidate, DecideCandidateRequest};
use epigraph_api::routes::edges::{
    create_edge, delete_edge, patch_edge, relate_claims, CreateEdgeRequest, PatchEdgeRequest,
    RelateClaimsRequest,
};
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use http_body_util::BodyExt;
use sqlx::PgPool;
use uuid::Uuid;
use viewer_fixture::{
    database_url_for, downgraded_pool, seed_human_operator, verb_team_group, verb_team_group_add,
};

async fn app_role_state(pool: &PgPool) -> AppState {
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(pool)
            .await
            .expect("read epigraph_app");
    assert!(!bypassrls, "PREMISE: row security binds epigraph_app");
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

async fn viewer(pool: &PgPool, agent: Uuid) -> ViewerExtractor {
    ViewerExtractor(Viewer::resolve(pool, agent).await.expect("resolve"))
}

fn auth(agent: Uuid) -> Option<Extension<AuthContext>> {
    Some(Extension(AuthContext {
        client_id: agent,
        agent_id: Some(agent),
        owner_id: Some(agent),
        client_type: ClientType::Service,
        scopes: vec!["edges:write".to_string(), "claims:write".to_string()],
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    }))
}

async fn public_claim(pool: &PgPool, id: Uuid, author: Uuid, group: Uuid, content: &str) -> Uuid {
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id) \
         VALUES ($1, $2, $3, 0.7, $4, true, 'public', $5)",
    )
    .bind(id)
    .bind(content)
    .bind(id.as_bytes().repeat(2))
    .bind(author)
    .bind(group)
    .execute(pool)
    .await
    .expect("seed a public claim");
    id
}

struct Cast {
    writer: Uuid,
    mate: Uuid,
    outsider: Uuid,
    team: Uuid,
    /// Public, the team's; its id sorts before `theirs`.
    ours: Uuid,
    /// Public, the outsider's.
    theirs: Uuid,
}

async fn cast(pool: &PgPool) -> Cast {
    let (admin, _) = seed_human_operator(pool, "482-admin").await;
    let (writer, _) = seed_human_operator(pool, "482-writer").await;
    let (mate, _) = seed_human_operator(pool, "482-mate").await;
    let (outsider, outsider_g) = seed_human_operator(pool, "482-outsider").await;
    let team = verb_team_group(pool, "482 http team", admin).await;
    for agent in [writer, mate] {
        verb_team_group_add(pool, team, agent, "writer").await;
    }
    let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
    Cast {
        writer,
        mate,
        outsider,
        team,
        ours: public_claim(pool, a.min(b), writer, team, "482 http: the team's").await,
        theirs: public_claim(
            pool,
            a.max(b),
            outsider,
            outsider_g,
            "482 http: the outsider's",
        )
        .await,
    }
}

fn create_body(source: Uuid, target: Uuid) -> Json<CreateEdgeRequest> {
    Json(CreateEdgeRequest {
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
    })
}

fn note() -> Json<PatchEdgeRequest> {
    Json(PatchEdgeRequest {
        valid_to: None,
        properties: Some(serde_json::json!({ "note": "patched" })),
    })
}

async fn edges(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM edges")
        .fetch_one(pool)
        .await
        .expect("count")
}

/// A 403 that carries `LNK01` and names no group.
async fn assert_lnk01(e: ApiError, team: Uuid, what: &str) {
    let resp = e.into_response();
    let status = resp.status().as_u16();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let body = String::from_utf8_lossy(&bytes).into_owned();
    assert_eq!(status, 403, "{what}: {body}");
    assert!(body.contains("LNK01"), "{what}: {body}");
    for hidden in [team.to_string().as_str(), "482 http team"] {
        assert!(!body.contains(hidden), "{what}: {body}");
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_teams_writers_hold_its_public_links_over_http_and_an_outsider_does_not(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let c = cast(&pool).await;

    let before = edges(&pool).await;
    let refused = create_edge(
        viewer(&pool, c.outsider).await,
        State(state.clone()),
        auth(c.outsider),
        create_body(c.ours, c.theirs),
    )
    .await
    .expect_err("an outsider links from the team's claim");
    assert_lnk01(refused, c.team, "create").await;
    // `relate` states both directions in one transaction, so an outsider on
    // either end is refused whole.
    let refused = relate_claims(
        viewer(&pool, c.outsider).await,
        State(state.clone()),
        auth(c.outsider),
        Path(c.theirs),
        Json(RelateClaimsRequest {
            target_claim_id: c.ours,
            properties: None,
        }),
    )
    .await
    .expect_err("one of the two directions is the team's");
    assert_lnk01(refused, c.team, "relate").await;
    assert_eq!(edges(&pool).await, before, "nothing was written");

    let (status, Json(made)) = create_edge(
        viewer(&pool, c.writer).await,
        State(state.clone()),
        auth(c.writer),
        create_body(c.ours, c.theirs),
    )
    .await
    .expect("a team writer links from the team's claim");
    assert_eq!(status.as_u16(), 201);
    let edge = made.edge.id;
    let owner: (Uuid, String) =
        sqlx::query_as("SELECT owner_group_id, visibility::text FROM edges WHERE id = $1")
            .bind(edge)
            .fetch_one(&pool)
            .await
            .expect("the edge");
    assert_eq!(owner, (c.team, "public".to_string()));

    for (what, status) in [
        (
            "patch",
            patch_edge(
                viewer(&pool, c.outsider).await,
                State(state.clone()),
                auth(c.outsider),
                Path(edge),
                note(),
            )
            .await
            .map(|_| ())
            .expect_err("patch")
            .into_response()
            .status(),
        ),
        (
            "delete",
            delete_edge(
                viewer(&pool, c.outsider).await,
                State(state.clone()),
                auth(c.outsider),
                Path(edge),
            )
            .await
            .map(|_| ())
            .expect_err("delete")
            .into_response()
            .status(),
        ),
    ] {
        assert_eq!(status.as_u16(), 403, "the target's owner: {what}");
    }
    let _patched = patch_edge(
        viewer(&pool, c.mate).await,
        State(state.clone()),
        auth(c.mate),
        Path(edge),
        note(),
    )
    .await
    .expect("a teammate patches a link another member wrote");
    let _deleted = delete_edge(
        viewer(&pool, c.mate).await,
        State(state.clone()),
        auth(c.mate),
        Path(edge),
    )
    .await
    .expect("a teammate retires a link another member wrote");

    // From their own claim, the outsider links as before.
    let _own = create_edge(
        viewer(&pool, c.outsider).await,
        State(state.clone()),
        auth(c.outsider),
        create_body(c.theirs, c.ours),
    )
    .await
    .expect("an outsider links from its own claim");
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_outsiders_promote_over_http_is_refused_and_the_candidate_stays_pending(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let c = cast(&pool).await;
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO match_candidates (claim_a, claim_b, score, features, status) \
         VALUES ($1, $2, 0.9, '{}'::jsonb, 'pending') RETURNING id",
    )
    .bind(c.ours)
    .bind(c.theirs)
    .fetch_one(&pool)
    .await
    .expect("candidate");
    let promote = |agent: Uuid, v: ViewerExtractor| {
        decide_candidate(
            v,
            State(state.clone()),
            auth(agent),
            Path(id),
            Json(DecideCandidateRequest {
                verdict: "promote".into(),
            }),
        )
    };
    let decision = || async {
        sqlx::query_as::<_, (String, Option<Uuid>)>(
            "SELECT status, decided_by FROM match_candidates WHERE id = $1",
        )
        .bind(id)
        .fetch_one(&pool)
        .await
        .expect("the candidate")
    };

    let before = edges(&pool).await;
    let refused = promote(c.outsider, viewer(&pool, c.outsider).await)
        .await
        .expect_err("the source is the team's claim");
    assert_lnk01(refused, c.team, "promote").await;
    assert_eq!(decision().await, ("pending".to_string(), None));
    assert_eq!(edges(&pool).await, before);

    let _done = promote(c.mate, viewer(&pool, c.mate).await)
        .await
        .unwrap_or_else(|e| panic!("a team writer promotes: {e:?}"));
    assert_eq!(decision().await, ("promoted".to_string(), Some(c.mate)));
    let owner: Uuid = sqlx::query_scalar(
        "SELECT owner_group_id FROM edges WHERE source_id = $1 AND target_id = $2 \
            AND properties->>'source' = 'cross_source_matcher'",
    )
    .bind(c.ours)
    .bind(c.theirs)
    .fetch_one(&pool)
    .await
    .expect("the matcher edge");
    assert_eq!(owner, c.team);
}
