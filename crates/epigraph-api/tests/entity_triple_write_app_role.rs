//! The entity, mention and triple writes on the APPLICATION ROLE (backlog
//! 850dcc61).
//!
//! `entity_triple_write_authz.rs` drives these routes over HTTP on the test
//! superuser, which bypasses row security, so it proves the handler's own
//! target-claim check and nothing about the database. This file proves the
//! other half: the writes now run on a transaction stamped with the caller's
//! viewer, and on `epigraph_app` (no BYPASSRLS, the `*_tenancy` policies FORCEd)
//! the owner's writes COMMIT. A write that passed under the superuser and was
//! refused in production would fail here and nowhere else.
//!
//! Both pools of the `AppState` are the application role, as in
//! `own_claim_authority_http.rs`; handlers are invoked directly with the
//! caller's `ViewerExtractor`.
#![cfg(feature = "db")]

mod viewer_fixture;

use axum::extract::State;
use axum::response::IntoResponse;
use axum::Json;
use epigraph_api::middleware::bearer::{AuthContext, RequireScopeWrite, ViewerExtractor};
use epigraph_api::middleware::ClientType;
use epigraph_api::routes::entities::{
    batch_create_mentions, batch_create_triples, create_entity, BatchMentionItem,
    BatchMentionsRequest, BatchTripleItem, BatchTriplesRequest, CreateEntityRequest,
};
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use sqlx::PgPool;
use uuid::Uuid;
use viewer_fixture::{database_url_for, downgraded_pool, seed_agent_with_group};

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
}

async fn viewer(pool: &PgPool, agent: Uuid) -> ViewerExtractor {
    ViewerExtractor(Viewer::resolve(pool, agent).await.expect("resolve"))
}

fn write_scope(agent: Uuid) -> RequireScopeWrite {
    RequireScopeWrite(AuthContext {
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
}

async fn claim_of(pool: &PgPool, agent: Uuid, group: Uuid, visibility: &str) -> Uuid {
    let id = Uuid::new_v4();
    let hash: Vec<u8> = id.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id) \
         VALUES ($1, $2, $3, 0.5, $4, true, $5, $6)",
    )
    .bind(id)
    .bind(format!("850dcc61 app-role claim {id}"))
    .bind(&hash)
    .bind(agent)
    .bind(visibility)
    .bind(group)
    .execute(pool)
    .await
    .expect("seed claim");
    id
}

/// `(owner_group_id, visibility)` of every `table` row on `claim`, read on the
/// superuser harness connection so nothing is filtered.
async fn tenancy_of_rows(pool: &PgPool, table: &str, claim: Uuid) -> Vec<(Uuid, String)> {
    sqlx::query_as(&format!(
        "SELECT owner_group_id, visibility::text FROM {table} WHERE claim_id = $1"
    ))
    .bind(claim)
    .fetch_all(pool)
    .await
    .expect("rows")
}

fn triple(claim: Uuid, subject: Uuid) -> BatchTripleItem {
    BatchTripleItem {
        claim_id: claim,
        subject_id: subject,
        predicate: "is_a".to_string(),
        object_id: None,
        object_literal: Some("probe".to_string()),
        confidence: 0.9,
        extractor: "850dcc61-app-role".to_string(),
        properties: None,
    }
}

fn mention(claim: Uuid, entity: Uuid) -> BatchMentionItem {
    BatchMentionItem {
        entity_id: entity,
        claim_id: claim,
        surface_form: "probe".to_string(),
        mention_role: "subject".to_string(),
        confidence: 0.9,
        extractor: "850dcc61-app-role".to_string(),
        span_start: None,
        span_end: None,
    }
}

/// The owner creates an entity, then attaches mentions and triples to its own
/// private and public claims, all on the application role; every row commits
/// and carries its claim's tenancy.
#[sqlx::test(migrations = "../../migrations")]
async fn the_owners_entity_mentions_and_triples_commit_on_the_application_role(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (owner, og) = seed_agent_with_group(&pool, "850-app-owner").await;
    let private = claim_of(&pool, owner, og, "group").await;
    let public = claim_of(&pool, owner, og, "public").await;

    let Json(e) = create_entity(
        State(state.clone()),
        write_scope(owner),
        viewer(&pool, owner).await,
        Json(CreateEntityRequest {
            canonical_name: format!("850dcc61 app-role entity {}", Uuid::new_v4()),
            type_top: "Material".to_string(),
            type_sub: None,
            properties: None,
        }),
    )
    .await
    .unwrap_or_else(|err| panic!("create_entity on the app role: {err:?}"));
    let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM entities WHERE id = $1")
        .bind(e.id)
        .fetch_one(&pool)
        .await
        .expect("entity row");
    assert_eq!(stored, 1, "the entity committed");

    let Json(m) = batch_create_mentions(
        State(state.clone()),
        write_scope(owner),
        viewer(&pool, owner).await,
        Json(BatchMentionsRequest {
            mentions: vec![mention(private, e.id), mention(public, e.id)],
        }),
    )
    .await
    .unwrap_or_else(|err| panic!("mentions on the app role: {err:?}"));
    assert_eq!(m.count, 2);

    let Json(t) = batch_create_triples(
        State(state.clone()),
        write_scope(owner),
        viewer(&pool, owner).await,
        Json(BatchTriplesRequest {
            triples: vec![triple(private, e.id), triple(public, e.id)],
        }),
    )
    .await
    .unwrap_or_else(|err| panic!("triples on the app role: {err:?}"));
    assert_eq!(t.count, 2);

    for table in ["entity_mentions", "triples"] {
        assert_eq!(
            tenancy_of_rows(&pool, table, private).await,
            vec![(og, "group".to_string())],
            "{table} on the private claim"
        );
        assert_eq!(
            tenancy_of_rows(&pool, table, public).await,
            vec![(og, "public".to_string())],
            "{table} on the public claim"
        );
    }
}

/// On the application role a stranger's batch naming another group's private
/// claim is `404` and writes nothing, the same answer as over HTTP on the
/// superuser: the handler resolves the claim through the stamped viewer, and
/// row security agrees with the in-query predicate.
#[sqlx::test(migrations = "../../migrations")]
async fn a_strangers_batch_is_refused_on_the_application_role(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (owner, og) = seed_agent_with_group(&pool, "850-app-owner").await;
    let (stranger, sg) = seed_agent_with_group(&pool, "850-app-stranger").await;
    let theirs = claim_of(&pool, owner, og, "group").await;
    let mine = claim_of(&pool, stranger, sg, "group").await;
    let e: Uuid = sqlx::query_scalar(
        "INSERT INTO entities (canonical_name, type_top, is_canonical) \
         VALUES ($1, 'Material', true) RETURNING id",
    )
    .bind(format!("850dcc61 app-role entity {}", Uuid::new_v4()))
    .fetch_one(&pool)
    .await
    .expect("seed entity");

    let err = batch_create_triples(
        State(state.clone()),
        write_scope(stranger),
        viewer(&pool, stranger).await,
        Json(BatchTriplesRequest {
            triples: vec![triple(mine, e), triple(theirs, e)],
        }),
    )
    .await
    .err()
    .expect("refused");
    assert_eq!(err.into_response().status().as_u16(), 404);
    assert!(tenancy_of_rows(&pool, "triples", mine).await.is_empty());
    assert!(tenancy_of_rows(&pool, "triples", theirs).await.is_empty());
}

/// Backlog 093289b5: `POST /api/v1/entities` is insert-only. Writer A creates
/// `("Foo …", Organism)` with `{a: 1}`; writer B, in another group and with
/// only `claims:write`, posts the same pair in another case with an
/// overlapping and a new property key and a `type_sub`. B gets A's row back,
/// and the stored row keeps A's spelling, `type_sub` and properties: neither a
/// rewrite nor a merge.
#[sqlx::test(migrations = "../../migrations")]
async fn a_second_writer_cannot_rewrite_an_existing_canonical_entity(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (writer_a, group_a) = seed_agent_with_group(&pool, "093-writer-a").await;
    let (writer_b, group_b) = seed_agent_with_group(&pool, "093-writer-b").await;
    assert_ne!(group_a, group_b, "CALIBRATION: the writers share no group");
    let tag = Uuid::new_v4().simple().to_string();
    let name_a = format!("Foo {tag}");

    let Json(first) = create_entity(
        State(state.clone()),
        write_scope(writer_a),
        viewer(&pool, writer_a).await,
        Json(CreateEntityRequest {
            canonical_name: name_a.clone(),
            type_top: "Organism".to_string(),
            type_sub: None,
            properties: Some(serde_json::json!({"a": 1})),
        }),
    )
    .await
    .unwrap_or_else(|err| panic!("writer A's create_entity: {err:?}"));
    assert_eq!(first.canonical_name, name_a);

    let Json(second) = create_entity(
        State(state.clone()),
        write_scope(writer_b),
        viewer(&pool, writer_b).await,
        Json(CreateEntityRequest {
            canonical_name: format!("foo {tag}"),
            type_top: "Organism".to_string(),
            type_sub: Some("Hijacked".to_string()),
            properties: Some(serde_json::json!({"a": 2, "b": 3})),
        }),
    )
    .await
    .unwrap_or_else(|err| panic!("writer B's create_entity: {err:?}"));
    assert_eq!(second.id, first.id, "B resolved to A's canonical entity");
    assert_eq!(second.canonical_name, name_a, "B's response renamed it");
    assert_eq!(second.type_sub, None);

    let (name, type_sub, properties): (String, Option<String>, serde_json::Value) =
        sqlx::query_as("SELECT canonical_name, type_sub, properties FROM entities WHERE id = $1")
            .bind(first.id)
            .fetch_one(&pool)
            .await
            .expect("the stored entity");
    assert_eq!(name, name_a, "a later writer renamed the canonical entity");
    assert_eq!(type_sub, None);
    assert_eq!(
        properties,
        serde_json::json!({"a": 1}),
        "a later writer rewrote or merged the canonical entity's properties"
    );
    let rows: i64 =
        sqlx::query_scalar("SELECT count(*) FROM entities WHERE lower(canonical_name) = lower($1)")
            .bind(&name_a)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(rows, 1, "the conflict arm inserted a second row");
}

/// Backlog 093289b5, the arm `POST /api/v1/entities` does not reach (it
/// passes no embedding): `EntityRepository::upsert` with an embedding, on the
/// application role, returns the existing canonical row with its name,
/// properties and EMBEDDING untouched by the second writer's.
#[sqlx::test(migrations = "../../migrations")]
async fn the_embedding_arm_keeps_the_first_writers_entity_on_the_application_role(pool: PgPool) {
    use epigraph_db::EntityRepository;
    let app = downgraded_pool(&pool, "epigraph_app").await;
    let tag = Uuid::new_v4().simple().to_string();
    let name_a = format!("Foo {tag}");
    let emb_a = vec![0.25_f32; 1536];
    let emb_b = vec![-0.5_f32; 1536];

    let first = EntityRepository::upsert(
        &app,
        &name_a,
        "Organism",
        None,
        Some(&emb_a),
        serde_json::json!({"a": 1}),
    )
    .await
    .expect("writer A on the application role");
    let second = EntityRepository::upsert(
        &app,
        &format!("foo {tag}"),
        "Organism",
        None,
        Some(&emb_b),
        serde_json::json!({"a": 2, "b": 3}),
    )
    .await
    .expect("writer B on the application role");
    assert_eq!(second.id, first.id);
    assert_eq!(second.canonical_name, name_a);
    assert_eq!(second.properties, serde_json::json!({"a": 1}));

    let (name, properties, embedding_is_a): (String, serde_json::Value, bool) = sqlx::query_as(
        "SELECT canonical_name, properties, embedding = $2::vector FROM entities WHERE id = $1",
    )
    .bind(first.id)
    .bind(epigraph_db::pgvector_literal(&emb_a))
    .fetch_one(&pool)
    .await
    .expect("the stored entity");
    assert_eq!(name, name_a);
    assert_eq!(properties, serde_json::json!({"a": 1}));
    assert!(
        embedding_is_a,
        "a later writer replaced the stored embedding"
    );
}
