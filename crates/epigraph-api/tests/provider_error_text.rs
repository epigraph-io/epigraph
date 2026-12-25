#![cfg(feature = "db")]
//! An embedding provider that answers with the text it was sent: the route's
//! answer and the server log hold none of it, and the log holds the status and
//! the request id. Its own binary because `traced_test` installs a global
//! subscriber.

mod viewer_fixture;

use std::sync::Arc;

use axum::body::Body;
use axum::http::Request;
use axum::routing::post;
use axum::{Extension, Router};
use epigraph_api::middleware::bearer::AuthContext;
use epigraph_api::middleware::ClientType;
use epigraph_api::routes::embeddings::neighborhood_density;
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_embeddings::config::ProviderConfig;
use epigraph_embeddings::{EmbeddingConfig, OpenAiProvider};
use http_body_util::BodyExt;
use sqlx::PgPool;
use tower::ServiceExt;
use tracing_test::traced_test;
use uuid::Uuid;
use wiremock::matchers::method;
use wiremock::{Mock, MockServer, ResponseTemplate};

#[sqlx::test(migrations = "../../migrations")]
#[traced_test]
async fn an_echoed_query_is_in_neither_the_answer_nor_the_log(pool: PgPool) {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(|r: &wiremock::Request| {
            ResponseTemplate::new(400)
                .insert_header("x-request-id", "req_7f")
                .set_body_bytes(r.body.clone())
        })
        .mount(&server)
        .await;
    let mut config = EmbeddingConfig::openai(1536).with_cache(false);
    config.provider = ProviderConfig::OpenAi {
        model: "text-embedding-3-small".to_string(),
        api_base_url: Some(server.uri()),
    };
    let provider = OpenAiProvider::new(config, "k".to_string()).expect("provider");

    let (agent, _) = viewer_fixture::seed_agent_with_group(&pool, "asker").await;
    let state =
        AppState::with_db(pool, ApiConfig::default()).with_embedding_service(Arc::new(provider));
    let app = Router::new()
        .route("/density", post(neighborhood_density))
        .with_state(state)
        .layer(Extension(AuthContext {
            client_id: Uuid::new_v4(),
            agent_id: Some(agent),
            owner_id: Some(agent),
            client_type: ClientType::Service,
            scopes: vec!["claims:read".to_string()],
            jti: Uuid::new_v4(),
            family_id: None,
            elevation_claim: None,
            elevation: None,
            admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
            delegated_by: None,
        }));
    let request = Request::post("/density")
        .header("content-type", "application/json")
        .body(Body::from(r#"{"query": "quokka query"}"#))
        .expect("request");
    let response = app.oneshot(request).await.expect("infallible");

    let sent = server.received_requests().await.expect("recording is on");
    assert!(
        String::from_utf8_lossy(&sent[0].body).contains("quokka"),
        "PREMISE: the provider was sent the query and echoed it"
    );
    assert_eq!(response.status(), 500);
    let body = response.into_body().collect().await.expect("body");
    let body = String::from_utf8_lossy(&body.to_bytes()).into_owned();
    assert!(!body.contains("quokka"), "{body}");
    assert!(!body.contains("req_7f"), "{body}");
    assert!(logs_contain("HTTP 400"));
    assert!(logs_contain("request id req_7f"));
    assert!(!logs_contain("quokka"));
}
