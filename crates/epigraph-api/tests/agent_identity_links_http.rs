#![cfg(feature = "db")]
//! `POST /api/v1/admin/agents/:id/identity-links` and `DELETE
//! .../identity-links/:link_id` (backlog 9e24553e), and the REST card surfaces
//! they change, `GET /api/v1/agents/:id` and `GET /api/v1/agents/search`
//! (backlog 22e299fa).
//!
//! Through the full router (bearer middleware, viewer extractor, stamped
//! transactions) with both pools on the APPLICATION ROLE, as in
//! `agents_profile_visibility_http.rs`: on the superuser pool every gate is
//! satisfied by `epigraph_bypass()`. Pinned here: a `claims:write` token is
//! refused 403; an admin's link then unlink round-trips (201, 200, then 409);
//! linking two humans is 400 with the definer's AIL05; a `claims:admin` token
//! whose principal is no instance admin is 403 AIL01; a link of another human
//! is 404 and stays live; the human's profile lists the record, and the search
//! folds the record into one card, under the caller's viewer. All names are
//! invented.

mod common;
mod viewer_fixture;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use epigraph_api::create_router;
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_db::{ScopedPool, SessionGucMode};
use http_body_util::BodyExt;
use serde_json::Value;
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;
use viewer_fixture::{database_url_for, downgraded_pool};

const ADMIN: &str = epigraph_core::canonical_scopes::CLAIMS_ADMIN;

async fn app_scoped(pool: &PgPool) -> ScopedPool {
    let url = database_url_for(pool).await;
    ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
        .await
        .expect("app-role ScopedPool")
}

async fn app_role_state(pool: &PgPool) -> AppState {
    let scoped = app_scoped(pool).await;
    let raw = downgraded_pool(pool, "epigraph_app").await;
    let mut state = AppState::with_db(raw, ApiConfig::default()).with_dev_jwt_fallback();
    state.scoped = Some(scoped);
    state
}

async fn call(
    state: &AppState,
    caller: Uuid,
    scopes: &[&str],
    method: Method,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let token = common::mint_token_with_agent(scopes, caller);
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"));
    let body = match body {
        Some(b) => {
            req = req.header(header::CONTENT_TYPE, "application/json");
            Body::from(b.to_string())
        }
        None => Body::empty(),
    };
    let resp = create_router(state.clone())
        .oneshot(req.body(body).expect("request"))
        .await
        .expect("response");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    (
        status,
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into())),
    )
}

async fn post_link(
    state: &AppState,
    caller: Uuid,
    scopes: &[&str],
    human: Uuid,
    record: Uuid,
) -> (StatusCode, Value) {
    call(
        state,
        caller,
        scopes,
        Method::POST,
        &format!("/api/v1/admin/agents/{human}/identity-links"),
        Some(serde_json::json!({"ingest_agent_id": record, "reason": "the same person"})),
    )
    .await
}

async fn delete_link(
    state: &AppState,
    caller: Uuid,
    scopes: &[&str],
    human: Uuid,
    link: &str,
) -> (StatusCode, Value) {
    call(
        state,
        caller,
        scopes,
        Method::DELETE,
        &format!("/api/v1/admin/agents/{human}/identity-links/{link}?reason=linked%20in%20error"),
        None,
    )
    .await
}

async fn get(state: &AppState, caller: Uuid, uri: &str) -> (StatusCode, Value) {
    call(state, caller, &["claims:read"], Method::GET, uri, None).await
}

/// A registered human named `name`, its profile opted in to `'public'`.
async fn public_human(pool: &PgPool, name: &str) -> Uuid {
    let (a, _) = viewer_fixture::seed_human_operator(pool, name).await;
    sqlx::query(
        "UPDATE agents SET display_name = $2, profile_visibility = 'public', \
                profile_public_consented_at = now() WHERE id = $1",
    )
    .bind(a)
    .bind(name)
    .execute(pool)
    .await
    .expect("name and opt in");
    a
}

async fn admin(pool: &PgPool) -> Uuid {
    let a = public_human(pool, "Admin Custodian").await;
    viewer_fixture::make_custodian(pool, a).await;
    a
}

async fn ingest_edge(
    pool: &PgPool,
    writer: Uuid,
    src: (Uuid, &str),
    tgt: (Uuid, &str),
    rel: &str,
    props: Option<Value>,
) {
    let scoped = app_scoped(pool).await;
    let v = epigraph_db::Viewer::resolve(pool, writer)
        .await
        .expect("viewer");
    let mut tx = scoped.begin_as(&v).await.expect("stamped tx");
    let (_, created) = epigraph_db::create_ingest_written_edge_if_absent_conn(
        &mut tx,
        None,
        "ingest_document",
        writer,
        src.0,
        src.1,
        tgt.0,
        tgt.1,
        rel,
        props,
    )
    .await
    .unwrap_or_else(|e| panic!("ingest {rel} edge: {e}"));
    tx.commit().await.expect("commit");
    assert!(created, "CALIBRATION: a new {rel} edge");
}

/// An author record with a name-derived key, ONE paper, and three claims the
/// paper asserts and the record is attributed (two public, one private to
/// the ingester's group), plus a second paper whose authorship is private to
/// that group. Returns `(record, ingester)`.
async fn ingested_author(pool: &PgPool, name: &str) -> (Uuid, Uuid) {
    let record = Uuid::new_v4();
    let (_, key) = epigraph_crypto::did_key::did_key_for_author(None, name);
    sqlx::query(
        "INSERT INTO agents (id, public_key, display_name, key_kind) \
         VALUES ($1, $2, $3, 'seed-derived')",
    )
    .bind(record)
    .bind(key.as_slice())
    .bind(name)
    .execute(pool)
    .await
    .expect("author record");
    let (ing, ing_group) = viewer_fixture::seed_agent_with_group(pool, "ingester").await;
    let paper = Uuid::new_v4();
    sqlx::query("INSERT INTO papers (id, doi, title) VALUES ($1, $2, 'A Fixture Paper')")
        .bind(paper)
        .bind(format!("10.9999/ail.http.{paper}"))
        .execute(pool)
        .await
        .expect("paper");
    ingest_edge(
        pool,
        ing,
        (record, "agent"),
        (paper, "paper"),
        "authored",
        Some(serde_json::json!({"position": 0, "role": "author"})),
    )
    .await;
    let claims = [
        viewer_fixture::seed_public_claim(pool, ing, "a first public finding").await,
        viewer_fixture::seed_public_claim(pool, ing, "a second public finding").await,
        viewer_fixture::seed_group_claim(pool, ing, ing_group, "a private finding").await,
    ];
    for c in claims {
        ingest_edge(pool, ing, (paper, "paper"), (c, "claim"), "asserts", None).await;
        ingest_edge(
            pool,
            ing,
            (record, "agent"),
            (c, "claim"),
            "asserts",
            Some(serde_json::json!({"role": "author", "source": "document_attribution"})),
        )
        .await;
    }
    // A second paper whose authorship is private to the ingester's group: a
    // viewer outside it counts one paper, not two.
    let hidden = Uuid::new_v4();
    sqlx::query("INSERT INTO papers (id, doi, title) VALUES ($1, $2, 'A Hidden Paper')")
        .bind(hidden)
        .bind(format!("10.9999/ail.http.hidden.{hidden}"))
        .execute(pool)
        .await
        .expect("hidden paper");
    ingest_edge(
        pool,
        ing,
        (record, "agent"),
        (hidden, "paper"),
        "authored",
        Some(serde_json::json!({"position": 0, "role": "author"})),
    )
    .await;
    // 070's trigger stamps an INSERT from its endpoints; force it private.
    sqlx::query(
        "UPDATE edges SET visibility = 'group', owner_group_id = $3, co_owner_group_id = NULL \
          WHERE source_id = $1 AND target_id = $2 AND relationship = 'authored'",
    )
    .bind(record)
    .bind(hidden)
    .bind(ing_group)
    .execute(pool)
    .await
    .expect("force the authorship private");
    (record, ing)
}

async fn live(pool: &PgPool, link: &str) -> bool {
    sqlx::query_scalar(
        "SELECT revoked_at IS NULL FROM agent_identity_links WHERE id = $1::text::uuid",
    )
    .bind(link)
    .fetch_one(pool)
    .await
    .expect("link row")
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_admin_routes_gate_round_trip_and_refuse_by_kind(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let adm = admin(&pool).await;
    let person = public_human(&pool, "Cato Rennick").await;
    let other = public_human(&pool, "Dalia Wynn").await;
    let (record, _) = ingested_author(&pool, "Cato Rennick").await;

    // A claims:write token is refused 403 on both routes, before any read.
    let (status, body) = post_link(
        &state,
        adm,
        &["claims:read", "claims:write"],
        person,
        record,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let (status, body) = delete_link(
        &state,
        adm,
        &["claims:read", "claims:write"],
        person,
        &Uuid::new_v4().to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    // A claims:admin token whose principal is no instance admin: 403 AIL01.
    let (status, body) = post_link(&state, other, &[ADMIN], person, record).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.to_string().contains("AIL01"), "{body}");

    // Two humans: 400 with the definer's code.
    let (status, body) = post_link(&state, adm, &[ADMIN], person, other).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(body.to_string().contains("AIL05"), "{body}");

    // The round trip.
    let (status, body) = post_link(&state, adm, &[ADMIN], person, record).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["ingest_agent_id"], record.to_string());
    assert_eq!(body["human_agent_id"], person.to_string());
    let link = body["link_id"].as_str().expect("link_id").to_string();
    let (status, body) = post_link(&state, adm, &[ADMIN], person, record).await;
    assert_eq!(status, StatusCode::CONFLICT, "already linked: {body}");
    assert!(body.to_string().contains("AIL06"), "{body}");

    // Another human's path: 404, and the link stays live.
    let (status, body) = delete_link(&state, adm, &[ADMIN], other, &link).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert!(live(&pool, &link).await, "a refused unlink changes nothing");

    let (status, body) = delete_link(&state, adm, &[ADMIN], person, &link).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["link_id"], link);
    assert!(!live(&pool, &link).await, "unlinked");
    let (status, body) = delete_link(&state, adm, &[ADMIN], person, &link).await;
    assert_eq!(status, StatusCode::CONFLICT, "already unlinked: {body}");
    assert!(body.to_string().contains("AIL08"), "{body}");
    // An unknown link: the definer's 400 AIL07 (decided before the path's
    // human is compared).
    let (status, body) =
        delete_link(&state, adm, &[ADMIN], person, &Uuid::new_v4().to_string()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "unknown link: {body}");
    assert!(body.to_string().contains("AIL07"), "{body}");
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_profile_and_search_show_a_linked_record_under_its_human(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let adm = admin(&pool).await;
    let person = public_human(&pool, "Elio Sarne").await;
    let (record, ing) = ingested_author(&pool, "Elio Sarne").await;
    let (outsider, _) = viewer_fixture::seed_agent_with_group(&pool, "outsider").await;
    let search = "/api/v1/agents/search?name=Elio%20Sarne";
    let results = |body: &Value| body["results"].as_array().expect("results").clone();

    let (status, body) = get(&state, outsider, search).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(results(&body).len(), 2, "unlinked: two cards");
    let (_, body) = get(&state, outsider, &format!("/api/v1/agents/{person}")).await;
    assert!(
        body.get("linked_identities").is_none(),
        "no links, no field: {body}"
    );

    let (status, linked) = post_link(&state, adm, &[ADMIN], person, record).await;
    assert_eq!(status, StatusCode::CREATED, "{linked}");

    let (status, body) = get(&state, outsider, &format!("/api/v1/agents/{person}")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["linked_identities"][0]["agent_id"], record.to_string());
    assert_eq!(body["linked_identities"][0]["link_id"], linked["link_id"]);

    // The search: one card, its counts under the caller's viewer.
    for (who, papers, claims) in [(ing, 2, 3), (outsider, 1, 2)] {
        let (status, body) = get(&state, who, search).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let r = results(&body);
        assert_eq!(r.len(), 1, "one person: {body}");
        assert_eq!(r[0]["id"], person.to_string());
        assert_eq!(r[0]["linked_identities"][0]["agent_id"], record.to_string());
        assert_eq!(
            r[0]["counts"]["authored_papers"], papers,
            "each reader counts only the papers it can read"
        );
        assert_eq!(
            r[0]["counts"]["asserted_claims"], claims,
            "each reader counts only what it can read"
        );
    }

    let (status, _) = delete_link(
        &state,
        adm,
        &[ADMIN],
        person,
        linked["link_id"].as_str().expect("link_id"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (_, body) = get(&state, outsider, search).await;
    assert_eq!(results(&body).len(), 2, "after unlink the cards split");
    let (_, body) = get(&state, outsider, &format!("/api/v1/agents/{person}")).await;
    assert!(body.get("linked_identities").is_none(), "{body}");
}

/// `PUT /api/v1/admin/agents/:id/author-name` (migration 556). What the
/// database admits is in `epigraph-db/tests/author_name_correction_556.rs`.
#[sqlx::test(migrations = "../../migrations")]
async fn an_admin_corrects_an_author_name_over_http(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let adm = admin(&pool).await;
    let ordinary = public_human(&pool, "Edda Marr").await;
    let (record, writer) = ingested_author(&pool, "Cato Rennikc").await;
    // `ingested_author` writes the authorship as an ingest before the author
    // records did; this one is recorded.
    let paper: Uuid = sqlx::query_scalar(
        "INSERT INTO papers (doi, title) VALUES ('10.9999/ail.http.name', 'A Named Paper') \
         RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .expect("paper");
    let scoped = app_scoped(&pool).await;
    let v = epigraph_db::Viewer::resolve(&pool, writer)
        .await
        .expect("viewer");
    let mut tx = scoped.begin_as(&v).await.expect("stamped tx");
    epigraph_db::create_ingest_author_edge_if_absent_conn(
        &mut tx,
        None,
        "ingest_document",
        writer,
        record,
        paper,
        None,
        Some(&epigraph_db::AuthorRecord::Name {
            name: "cato rennikc".to_string(),
        }),
    )
    .await
    .expect("the recorded authorship");
    tx.commit().await.expect("commit");

    let put = |caller: Uuid, scopes: &'static [&'static str], id: Uuid, name: &'static str| {
        let state = &state;
        async move {
            call(
                state,
                caller,
                scopes,
                Method::PUT,
                &format!("/api/v1/admin/agents/{id}/author-name"),
                Some(serde_json::json!({"name": name, "reason": "misspelt"})),
            )
            .await
        }
    };
    let name = || async {
        get(&state, ordinary, &format!("/api/v1/agents/{record}"))
            .await
            .1["display_name"]
            .clone()
    };
    const WRITE: &[&str] = &["claims:read", "claims:write", "agents:write"];
    for (caller, scopes, id, to, status, says) in [
        (
            adm,
            WRITE,
            record,
            "Cato Rennick",
            StatusCode::FORBIDDEN,
            ADMIN,
        ),
        (
            ordinary,
            &[ADMIN][..],
            record,
            "Cato Rennick",
            StatusCode::FORBIDDEN,
            "AIL01",
        ),
        (
            adm,
            &[ADMIN][..],
            record,
            " ",
            StatusCode::BAD_REQUEST,
            "AIL02",
        ),
        (
            adm,
            &[ADMIN][..],
            Uuid::nil(),
            "Cato Rennick",
            StatusCode::BAD_REQUEST,
            "AIL02",
        ),
    ] {
        let (got, body) = put(caller, scopes, id, to).await;
        assert_eq!(got, status, "{says}: {body}");
        assert!(body.to_string().contains(says), "{says}: {body}");
        assert_eq!(name().await, "Cato Rennikc", "{says}: unchanged");
    }
    let (status, body) = put(adm, &[ADMIN], record, "Cato Rennick").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body,
        serde_json::json!({"agent_id": record, "old_name": "Cato Rennikc",
                           "new_name": "Cato Rennick"})
    );
    assert_eq!(name().await, "Cato Rennick", "every reader sees it");
}
