//! A provider that answers with the text it was sent. The error every caller
//! logs or returns names the provider, the status, the request id and the
//! body's length, and holds none of the text, under `Display` and `Debug`.
#![cfg(any(feature = "openai", feature = "jina", feature = "local"))]

use epigraph_embeddings::EmbeddingError;
use wiremock::matchers::method;
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

const INPUT: &str = "quokka-input-5d1e";

/// A server that answers `status` to every POST with the request's own body.
async fn echoing(status: u16) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(move |r: &Request| {
            ResponseTemplate::new(status)
                .insert_header("x-request-id", "req_7f")
                .set_body_bytes(r.body.clone())
        })
        .mount(&server)
        .await;
    server
}

/// `err` in both forms, after checking the premise: the last answer held the
/// input.
async fn said(server: &MockServer, err: &EmbeddingError) -> (String, usize) {
    let requests = server.received_requests().await.expect("recording is on");
    let body = &requests.last().expect("a request was sent").body;
    assert!(
        String::from_utf8_lossy(body).contains(INPUT),
        "PREMISE: the provider's answer quotes the input"
    );
    let said = format!("{err}\n{err:?}");
    assert!(!said.contains("quokka"), "{said}");
    (said, body.len())
}

async fn assert_described(server: &MockServer, err: &EmbeddingError, provider: &str) {
    let (said, bytes) = said(server, err).await;
    for part in [
        format!("(HTTP 400): {provider}: Bad Request"),
        "request id req_7f".to_string(),
        format!("body of {bytes} bytes not shown"),
    ] {
        assert!(said.contains(&part), "{part}: {said}");
    }
}

#[cfg(feature = "openai")]
#[tokio::test]
async fn openai_errors_do_not_quote_the_input() {
    use epigraph_embeddings::config::ProviderConfig;
    use epigraph_embeddings::{EmbeddingConfig, EmbeddingService, OpenAiProvider};

    for status in [400, 200] {
        let server = echoing(status).await;
        let mut config = EmbeddingConfig::openai(4).with_cache(false);
        config.provider = ProviderConfig::OpenAi {
            model: "text-embedding-3-small".to_string(),
            api_base_url: Some(server.uri()),
        };
        let provider = OpenAiProvider::new(config, "k".to_string()).expect("provider");
        let one = provider.generate(INPUT).await.expect_err("one");
        let many = provider.batch_generate(&[INPUT]).await.expect_err("many");
        for err in [one, many] {
            if status == 400 {
                assert_described(&server, &err, "openai").await;
            } else {
                // A success that is not the expected JSON.
                said(&server, &err).await;
            }
        }
    }
}

#[cfg(feature = "jina")]
#[tokio::test]
async fn jina_errors_do_not_quote_the_input() {
    use epigraph_embeddings::config::ProviderConfig;
    use epigraph_embeddings::{EmbeddingConfig, EmbeddingService, JinaProvider};

    let server = echoing(400).await;
    let mut config = EmbeddingConfig::jina(4).with_cache(false);
    config.provider = ProviderConfig::Jina {
        model: "m".to_string(),
        api_base_url: Some(server.uri()),
        task: None,
    };
    let provider = JinaProvider::new(config, "k".to_string()).expect("provider");
    let err = provider.generate(INPUT).await.expect_err("a 400");
    assert_described(&server, &err, "jina").await;
}

/// The server passes the connection's checks, then echoes.
#[cfg(feature = "local")]
#[tokio::test]
async fn local_server_errors_do_not_quote_the_input() {
    use epigraph_embeddings::{EmbeddingService, LocalSpace, LoopbackProvider, LoopbackSettings};
    use wiremock::matchers::path;

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/info"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "model_id": "m", "max_client_batch_size": 8,
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .respond_with(|r: &Request| {
            if String::from_utf8_lossy(&r.body).contains(INPUT) {
                ResponseTemplate::new(400)
                    .insert_header("x-request-id", "req_7f")
                    .set_body_bytes(r.body.clone())
            } else {
                let sent: serde_json::Value = serde_json::from_slice(&r.body).expect("json");
                let n = sent["inputs"].as_array().map_or(1, Vec::len);
                ResponseTemplate::new(200).set_body_json(vec![[1.0_f32, 0.0, 0.0, 0.0]; n])
            }
        })
        .mount(&server)
        .await;

    let weights = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("echoing.weights");
    std::fs::write(&weights, b"abc").expect("write weights");
    let space = LocalSpace {
        name: "local-test-4".to_string(),
        model: "m".to_string(),
        dimension: 4,
        // FIPS 180-2's SHA-256 of `abc`.
        weights_hash: "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
            .to_string(),
    };
    let settings = LoopbackSettings {
        base_url: server.uri(),
        weights_path: weights,
    };
    let provider = LoopbackProvider::connect(space, &settings)
        .await
        .expect("connect");
    let err = provider.generate(INPUT).await.expect_err("a 400");
    assert_described(&server, &err, "local embedding server").await;
}
