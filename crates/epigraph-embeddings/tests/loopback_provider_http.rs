#![cfg(feature = "local")]
//! `LoopbackProvider`: a local model behind a loopback server, bound to one
//! embedding space (backlog a05fa2ba).
//!
//! The server is a `wiremock` one speaking TEI's `/info` and `/embed`, on
//! 127.0.0.1. Each refusal differs from the accepted set-up by one input.

use std::path::PathBuf;

use epigraph_embeddings::{
    EmbeddingError, EmbeddingService, LocalSpace, LoopbackProvider, LoopbackSettings,
};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

const MODEL: &str = "example/model";
/// FIPS 180-2's SHA-256 of `abc`, the content of [`weights_file`].
const ABC_SHA256: &str = "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

fn space() -> LocalSpace {
    LocalSpace {
        name: "local-test-4".to_string(),
        model: MODEL.to_string(),
        dimension: 4,
        weights_hash: ABC_SHA256.to_string(),
    }
}

/// A weights file of this test's own (`name`), holding `abc`.
fn weights_file(name: &str) -> PathBuf {
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}.weights"));
    std::fs::write(&path, b"abc").expect("write weights");
    path
}

fn settings(base_url: &str, test: &str) -> LoopbackSettings {
    LoopbackSettings {
        base_url: base_url.to_string(),
        weights_path: weights_file(test),
    }
}

async fn mount_info(server: &MockServer, model: &str, max_batch: usize) {
    Mock::given(method("GET"))
        .and(path("/info"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "model_id": model,
            "max_client_batch_size": max_batch,
        })))
        .mount(server)
        .await;
}

fn inputs(request: &Request) -> Vec<String> {
    let body: serde_json::Value = serde_json::from_slice(&request.body).expect("json body");
    serde_json::from_value(body["inputs"].clone()).expect("inputs")
}

/// A server whose vector for text `t` is `[len(t), 1, 0, 0]`, unnormalised, so
/// a vector returned for the wrong text is visible.
async fn server(max_batch: usize) -> MockServer {
    let server = MockServer::start().await;
    serve(&server, MODEL, max_batch).await;
    server
}

async fn serve(server: &MockServer, model: &str, max_batch: usize) {
    mount_info(server, model, max_batch).await;
    Mock::given(method("POST"))
        .and(path("/embed"))
        .respond_with(|r: &Request| {
            let vectors: Vec<[f32; 4]> = inputs(r)
                .iter()
                .map(|t| [t.len() as f32, 1.0, 0.0, 0.0])
                .collect();
            ResponseTemplate::new(200).set_body_json(vectors)
        })
        .mount(server)
        .await;
}

#[tokio::test]
async fn a_checked_server_embeds_in_order_in_batches_of_its_own_limit() {
    let server = server(2).await;
    let provider = LoopbackProvider::connect(space(), &settings(&server.uri(), "batches"))
        .await
        .expect("connect");
    assert_eq!(provider.dimension(), 4);
    assert_eq!(provider.space(), &space());

    let texts = ["a", "bb", "ccc", "dddd", "eeeee"];
    let vectors = provider.batch_generate(&texts).await.expect("embed");
    assert_eq!(vectors.len(), texts.len());
    for (i, v) in vectors.iter().enumerate() {
        let len = (i + 1) as f32;
        let norm = (len * len + 1.0).sqrt();
        assert!(
            (v[0] - len / norm).abs() < 1e-6 && (v[1] - 1.0 / norm).abs() < 1e-6,
            "vector {i} must be text {i}'s, unit length: {v:?}"
        );
    }

    let sizes: Vec<usize> = server
        .received_requests()
        .await
        .expect("recording is on")
        .iter()
        .filter(|r| r.url.path() == "/embed")
        .map(|r| inputs(r).len())
        .collect();
    assert_eq!(sizes, [1, 2, 2, 1], "the probe, then batches of at most 2");
}

#[tokio::test]
async fn an_endpoint_that_is_not_a_loopback_ip_is_refused() {
    for url in [
        "http://192.0.2.1:8080",
        "http://0.0.0.0:8080",
        "http://[2001:db8::1]:8080",
        "http://[::ffff:127.0.0.1]:8080",
        "http://localhost:8080",
        "http://127.0.0.1.example.com:8080",
        "https://127.0.0.1:8080",
        "http://user:pw@127.0.0.1:8080",
        "http://127.0.0.1@192.0.2.1:8080",
        "http://127.0.0.1:8080/v1",
        "not a url",
    ] {
        let err = LoopbackProvider::connect(space(), &settings(url, "endpoint"))
            .await
            .expect_err(url);
        let EmbeddingError::ConfigError(message) = &err else {
            panic!("{url}: a configuration refusal, got {err:?}");
        };
        assert!(message.contains("endpoint"), "{url}: {message}");
        assert!(!message.contains("pw"), "no credential echoed: {message}");
    }
}

#[tokio::test]
async fn a_server_on_the_ipv6_loopback_address_is_accepted() {
    let listener = std::net::TcpListener::bind("[::1]:0").expect("bind [::1]");
    let server = MockServer::builder().listener(listener).start().await;
    mount_info(&server, MODEL, 8).await;
    Mock::given(method("POST"))
        .and(path("/embed"))
        .respond_with(ResponseTemplate::new(200).set_body_json([[3.0, 4.0, 0.0, 0.0]]))
        .mount(&server)
        .await;
    let url = format!("http://[::1]:{}", server.address().port());
    let provider = LoopbackProvider::connect(space(), &settings(&url, "ipv6"))
        .await
        .expect("connect");
    assert_eq!(
        provider.generate("a").await.expect("embed"),
        [0.6, 0.8, 0.0, 0.0]
    );
}

/// Weights that do not hash to the space's value are refused before the server
/// is asked anything.
#[tokio::test]
async fn weights_of_another_hash_are_refused_before_any_request() {
    let server = server(8).await;
    let settings = settings(&server.uri(), "hash");
    std::fs::write(&settings.weights_path, b"abd").expect("other weights");
    let err = LoopbackProvider::connect(space(), &settings)
        .await
        .expect_err("another file");
    assert!(
        matches!(&err, EmbeddingError::ConfigError(m) if m.contains("hashes to")),
        "{err:?}"
    );
    assert!(server.received_requests().await.expect("on").is_empty());
}

#[tokio::test]
async fn a_server_of_another_model_is_refused_before_any_text_is_sent() {
    let server = MockServer::start().await;
    mount_info(&server, "example/other", 8).await;
    let err = LoopbackProvider::connect(space(), &settings(&server.uri(), "model"))
        .await
        .expect_err("another model");
    assert!(
        matches!(&err, EmbeddingError::ConfigError(m) if m.contains("example/other")),
        "{err:?}"
    );
    let requests = server.received_requests().await.expect("on");
    assert!(requests.iter().all(|r| r.url.path() == "/info"));
}

/// The other model's vectors have the space's dimension, so only its name tells
/// them apart.
#[tokio::test]
async fn a_server_restarted_with_another_model_is_refused() {
    let server = server(8).await;
    let provider = LoopbackProvider::connect(space(), &settings(&server.uri(), "restart"))
        .await
        .expect("connect");
    provider.generate("a").await.expect("the pinned model");

    server.reset().await;
    serve(&server, "example/other", 8).await;
    let err = provider.generate("a").await.expect_err("another model");
    assert!(
        matches!(&err, EmbeddingError::ConfigError(m) if m.contains("example/other")),
        "{err:?}"
    );
}

#[tokio::test]
async fn vectors_of_another_dimension_are_refused_at_connect() {
    let server = server(8).await;
    let wider = LocalSpace {
        dimension: 5,
        ..space()
    };
    let err = LoopbackProvider::connect(wider, &settings(&server.uri(), "dimension"))
        .await
        .expect_err("a 4-dimensional server for a 5-dimensional space");
    assert!(
        matches!(
            err,
            EmbeddingError::DimensionMismatch {
                expected: 5,
                actual: 4
            }
        ),
        "{err:?}"
    );
}

/// A short answer would otherwise pair texts with other texts' vectors.
#[tokio::test]
async fn an_answer_with_too_few_vectors_is_an_error() {
    let server = MockServer::start().await;
    mount_info(&server, MODEL, 8).await;
    Mock::given(method("POST"))
        .and(path("/embed"))
        .respond_with(ResponseTemplate::new(200).set_body_json([[1.0, 0.0, 0.0, 0.0]]))
        .mount(&server)
        .await;
    let provider = LoopbackProvider::connect(space(), &settings(&server.uri(), "count"))
        .await
        .expect("one probe text, one vector");
    let err = provider
        .batch_generate(&["a", "b"])
        .await
        .expect_err("one vector for two texts");
    assert!(matches!(err, EmbeddingError::ApiError { .. }), "{err:?}");
}

/// A redirect would carry the text wherever the server says.
#[tokio::test]
async fn a_redirect_is_an_error_and_is_not_followed() {
    let elsewhere = server(8).await;
    let server = MockServer::start().await;
    mount_info(&server, MODEL, 8).await;
    Mock::given(method("POST"))
        .and(path("/embed"))
        .respond_with(
            ResponseTemplate::new(307)
                .insert_header("location", format!("{}/embed", elsewhere.uri()).as_str()),
        )
        .mount(&server)
        .await;
    let err = LoopbackProvider::connect(space(), &settings(&server.uri(), "redirect"))
        .await
        .expect_err("a redirecting server");
    assert!(
        matches!(
            err,
            EmbeddingError::ApiError {
                status_code: Some(307),
                ..
            }
        ),
        "{err:?}"
    );
    assert!(elsewhere.received_requests().await.expect("on").is_empty());
}
