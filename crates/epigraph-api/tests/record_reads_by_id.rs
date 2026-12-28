//! `GET /api/v1/{edges,papers,experiments,analyses}/:id`: one record by id,
//! through the router (backlog 11855c7e).
//!
//! * Whoever may read the record gets it; anyone else gets the answer an id
//!   no record has gets, status, headers and body.
//! * What the record names (an analysis's inputs and conclusions, a merged
//!   paper's survivor, an `authored` edge's spelling of a name) is only what
//!   that caller may read.
//!
//! The readability arms run on two states: `app role`, both pools on the
//! application role with row security in force, and `predicate only`, a
//! stamped pool on the harness role, where the in-query predicate alone
//! decides.
#![cfg(feature = "db")]

#[allow(dead_code)]
mod common;
mod viewer_fixture;

use axum::{body::Body, http::Request, Router};
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_db::{ScopedPool, SessionGucMode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;
use viewer_fixture::{
    database_url_for, downgraded_pool, scoped_pool, seed_agent_with_group, seed_evidence,
    seed_group_claim, seed_public_claim, world_group,
};

async fn routers(pool: &PgPool) -> [(&'static str, Router); 2] {
    let raw = downgraded_pool(pool, "epigraph_app").await;
    let privileged: bool = sqlx::query_scalar(
        "SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user",
    )
    .fetch_one(&raw)
    .await
    .expect("role");
    assert!(
        !privileged,
        "the application role must be under row security"
    );
    let url = database_url_for(pool).await;
    let mut app_role = AppState::with_db(raw.clone(), ApiConfig::default()).with_dev_jwt_fallback();
    app_role.scoped = Some(
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool"),
    );
    let mut predicate_only = AppState::with_db(raw, ApiConfig::default()).with_dev_jwt_fallback();
    predicate_only.scoped = Some(scoped_pool(pool).await);
    [
        ("app role", epigraph_api::routes::create_router(app_role)),
        (
            "predicate only",
            epigraph_api::routes::create_router(predicate_only),
        ),
    ]
}

/// Status, the caching headers and the body of `GET path` as `agent`.
async fn get(app: &Router, agent: Uuid, path: &str) -> (u16, String, String) {
    let token = common::mint_token_with_agent(&["claims:read"], agent);
    let response = app
        .clone()
        .oneshot(
            Request::get(path)
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status().as_u16();
    let header = |name: &str| format!("{:?}", response.headers().get_all(name));
    let headers = ["cache-control", "vary", "content-type", "link", "location"]
        .map(header)
        .join("\n");
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, headers, String::from_utf8(body.to_vec()).unwrap())
}

async fn served(app: &Router, agent: Uuid, path: &str) -> Value {
    let (status, headers, body) = get(app, agent, path).await;
    assert_eq!(status, 200, "{path}: {body}");
    assert!(headers.contains("no-store"), "{path}: {headers}");
    assert!(headers.contains("Authorization"), "{path}: {headers}");
    serde_json::from_str(&body).unwrap()
}

/// `agent` gets for `collection/id` what it gets for an id nothing has.
async fn assert_as_unknown(app: &Router, agent: Uuid, collection: &str, id: Uuid, label: &str) {
    let unknown = Uuid::new_v4();
    let ask = |id: Uuid| async move {
        let (status, headers, body) = get(app, agent, &format!("/api/v1/{collection}/{id}")).await;
        (status, headers, body.replace(&id.to_string(), "<id>"))
    };
    let missing = ask(unknown).await;
    assert_eq!(missing.0, 404, "{label}: {}", missing.2);
    assert_eq!(ask(id).await, missing, "{label}: {collection}");
}

async fn edge(
    pool: &PgPool,
    (source, source_type): (Uuid, &str),
    (target, target_type): (Uuid, &str),
    relationship: &str,
    properties: Value,
    (visibility, owner): (&str, Uuid),
) -> Uuid {
    let id: Uuid = sqlx::query_scalar(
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
    .fetch_one(pool)
    .await
    .expect("seed edge");
    // After the insert, whose trigger stamps the meet of the endpoints.
    sqlx::query(
        "UPDATE edges SET visibility = $2, owner_group_id = $3, co_owner_group_id = NULL \
         WHERE id = $1",
    )
    .bind(id)
    .bind(visibility)
    .bind(owner)
    .execute(pool)
    .await
    .expect("set edge tenancy");
    id
}

async fn paper(pool: &PgPool, title: &str, (visibility, owner): (&str, Uuid)) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO papers (id, doi, title, visibility, owner_group_id) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(id)
    .bind(format!("10.9999/by-id.{id}"))
    .bind(title)
    .bind(visibility)
    .bind(owner)
    .execute(pool)
    .await
    .expect("seed paper");
    id
}

async fn experiment(pool: &PgPool, hypothesis: Uuid, agent: Uuid, protocol: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO experiments (hypothesis_id, created_by, protocol) \
         VALUES ($1, $2, $3) RETURNING id",
    )
    .bind(hypothesis)
    .bind(agent)
    .bind(protocol)
    .fetch_one(pool)
    .await
    .expect("seed experiment")
}

async fn analysis(pool: &PgPool, agent: Uuid, method: &str, concludes: &[Uuid]) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO analyses (analysis_type, method_description, agent_id, concluded_claim_ids) \
         VALUES ('t', $1, $2, $3) RETURNING id",
    )
    .bind(method)
    .bind(agent)
    .bind(concludes)
    .fetch_one(pool)
    .await
    .expect("seed analysis")
}

/// Each kind: a private record is served to a member and answered to anyone
/// else as an unknown id is; a public one is served to everyone.
#[sqlx::test(migrations = "../../migrations")]
async fn a_record_is_served_to_its_readers_and_unknown_to_the_rest(pool: PgPool) {
    let (member, group) = seed_agent_with_group(&pool, "byid-member").await;
    let (stranger, _) = seed_agent_with_group(&pool, "byid-stranger").await;
    let world = ("public", world_group(&pool).await);
    let private = ("group", group);
    let (pub_a, pub_b) = (
        seed_public_claim(&pool, member, "by id public a").await,
        seed_public_claim(&pool, member, "by id public b").await,
    );
    let secret = seed_group_claim(&pool, member, group, "by id private").await;

    // (collection, private id, public id, the field that tells them apart)
    let none = json!({});
    let cases = [
        (
            "edges",
            edge(
                &pool,
                (secret, "claim"),
                (pub_a, "claim"),
                "supports",
                none.clone(),
                private,
            )
            .await,
            edge(
                &pool,
                (pub_a, "claim"),
                (pub_b, "claim"),
                "refutes",
                none,
                world,
            )
            .await,
            ("relationship", "supports", "refutes"),
        ),
        (
            "papers",
            paper(&pool, "private paper", private).await,
            paper(&pool, "public paper", world).await,
            ("title", "private paper", "public paper"),
        ),
        (
            "experiments",
            experiment(&pool, secret, member, "private protocol").await,
            experiment(&pool, pub_a, member, "public protocol").await,
            ("protocol", "private protocol", "public protocol"),
        ),
        (
            "analyses",
            analysis(&pool, member, "private method", &[secret]).await,
            analysis(&pool, member, "public method", &[pub_a]).await,
            ("method_description", "private method", "public method"),
        ),
    ];

    for (label, app) in &routers(&pool).await {
        for (collection, hidden, open, (field, hidden_value, open_value)) in &cases {
            let path = |id: &Uuid| format!("/api/v1/{collection}/{id}");
            let mine = served(app, member, &path(hidden)).await;
            assert_eq!(mine["id"], json!(hidden), "{label}: {collection}");
            assert_eq!(mine[field], json!(hidden_value), "{label}: {collection}");
            let theirs = served(app, stranger, &path(open)).await;
            assert_eq!(theirs["id"], json!(open), "{label}: {collection}");
            assert_eq!(theirs[field], json!(open_value), "{label}: {collection}");
            assert_as_unknown(app, stranger, collection, *hidden, label).await;
        }
    }
}

/// An analysis names the inputs and the conclusions the caller can see.
#[sqlx::test(migrations = "../../migrations")]
async fn an_analysis_names_only_readable_inputs_and_conclusions(pool: PgPool) {
    let (member, group) = seed_agent_with_group(&pool, "ana-byid-member").await;
    let (stranger, _) = seed_agent_with_group(&pool, "ana-byid-stranger").await;
    let world = ("public", world_group(&pool).await);
    let open = seed_public_claim(&pool, member, "ana by id public").await;
    let secret = seed_group_claim(&pool, member, group, "ana by id private").await;
    let open_ev = seed_evidence(&pool, open, "document").await;
    let secret_ev = seed_evidence(&pool, secret, "document").await;
    let moved = seed_public_claim(&pool, member, "ana by id moved").await;
    let moved_ev = seed_evidence(&pool, moved, "document").await;
    let id = analysis(&pool, member, "method", &[open]).await;
    for (evidence, tenancy) in [
        (open_ev, world),
        (secret_ev, ("group", group)),
        (moved_ev, world),
    ] {
        edge(
            &pool,
            (evidence, "evidence"),
            (id, "analysis"),
            "interpreted_by",
            json!({}),
            tenancy,
        )
        .await;
    }
    // The evidence follows its claim to the group; the link stays public.
    sqlx::query("UPDATE claims SET visibility = 'group', owner_group_id = $2 WHERE id = $1")
        .bind(moved)
        .bind(group)
        .execute(&pool)
        .await
        .expect("move the claim to the group");
    for claim in [open, secret] {
        // Both edges readable: the claim's own tenancy decides.
        edge(
            &pool,
            (id, "analysis"),
            (claim, "claim"),
            "concludes",
            json!({}),
            world,
        )
        .await;
    }
    let sorted = |v: &Value| {
        let mut ids: Vec<Uuid> = serde_json::from_value(v.clone()).expect("ids");
        ids.sort();
        ids
    };
    let all = |ids: &[Uuid]| {
        let mut v = ids.to_vec();
        v.sort();
        v
    };
    for (label, app) in &routers(&pool).await {
        let path = format!("/api/v1/analyses/{id}");
        let mine = served(app, member, &path).await;
        assert_eq!(
            sorted(&mine["input_evidence_ids"]),
            all(&[open_ev, secret_ev, moved_ev]),
            "{label}"
        );
        assert_eq!(sorted(&mine["claim_ids"]), all(&[open, secret]), "{label}");
        let theirs = served(app, stranger, &path).await;
        assert_eq!(theirs["input_evidence_ids"], json!([open_ev]), "{label}");
        assert_eq!(theirs["claim_ids"], json!([open]), "{label}");
    }
}

/// A retired edge is still read by id, and an `authored` edge by id withholds
/// what the edge list withholds.
#[sqlx::test(migrations = "../../migrations")]
async fn an_edge_by_id_reads_as_the_edge_list_reads(pool: PgPool) {
    let (author, _) = seed_agent_with_group(&pool, "edge-byid-author").await;
    let (reader, _) = seed_agent_with_group(&pool, "edge-byid-reader").await;
    let world = ("public", world_group(&pool).await);
    let claim = seed_public_claim(&pool, author, "edge by id").await;
    let properties = json!({
        epigraph_db::AUTHORED_NAME_KEY: "A Spelled Name",
        "position": 3,
    });
    let id = edge(
        &pool,
        (author, "agent"),
        (claim, "claim"),
        "authored",
        properties,
        world,
    )
    .await;
    sqlx::query("UPDATE edges SET valid_to = now() - interval '1 hour' WHERE id = $1")
        .bind(id)
        .execute(&pool)
        .await
        .expect("retire");
    // The application role only: the harness role is a privileged session,
    // which the redaction leaves the name to.
    let (_, app) = &routers(&pool).await[0];
    let one = served(app, reader, &format!("/api/v1/edges/{id}")).await;
    assert_eq!(one["properties"], json!({"position": 3}));
    assert!(one["valid_to"].is_string(), "{one}");
    assert_eq!(served_list(app, reader, claim).await, vec![one]);
}

async fn served_list(app: &Router, agent: Uuid, target: Uuid) -> Vec<Value> {
    let path = format!("/api/v1/edges?target_id={target}&relationship=authored");
    let (status, _, body) = get(app, agent, &path).await;
    assert_eq!(status, 200, "{body}");
    serde_json::from_str(&body).unwrap()
}

/// A paper merged into another copy is still read by its own id, and names
/// the copy it was merged into to a caller who reads both.
#[sqlx::test(migrations = "../../migrations")]
async fn a_merged_paper_names_its_survivor_to_a_reader_of_both(pool: PgPool) {
    let (member, group) = seed_agent_with_group(&pool, "merged-member").await;
    let (stranger, _) = seed_agent_with_group(&pool, "merged-stranger").await;
    let world = ("public", world_group(&pool).await);
    let old = paper(&pool, "old copy", world).await;
    let hidden = paper(&pool, "private survivor", ("group", group)).await;
    sqlx::query(
        "INSERT INTO paper_merges (act, merged_paper_id, merged_into, old_doi, retired_doi, \
             from_group_id, reason, moved_edges, closed_edges, records_copied, disagreements, \
             correction_audit_id) \
         VALUES ('share', $1, $2, 'a', 'b', $3, 'r', '[]', '[]', '{}', '[]', $4)",
    )
    .bind(old)
    .bind(hidden)
    .bind(group)
    .bind(Uuid::new_v4())
    .execute(&pool)
    .await
    .expect("seed merge");
    let (_, app) = &routers(&pool).await[0];
    let path = format!("/api/v1/papers/{old}");
    let mine = served(app, member, &path).await;
    assert_eq!(mine["merged_into"], json!(hidden));
    assert_eq!(mine["claim_count"], json!(0), "the list row's fields");
    let theirs = served(app, stranger, &path).await;
    assert_eq!(theirs["title"], json!("old copy"));
    assert_eq!(theirs.get("merged_into"), None);
    let survivor = served(app, member, &format!("/api/v1/papers/{hidden}")).await;
    assert_eq!(survivor.get("merged_into"), None);
}
