#![cfg(unix)]
//! Reranking sends the query and claim text to `RERANK_ENDPOINT`. A value that
//! is not Unicode is refused: read as unset, it would send them to the default
//! public service instead of the operator's own.
//!
//! Nothing leaves the machine: every connection goes to a stand-in proxy that
//! records where it was asked to connect and hangs up. The first call, with a
//! readable endpoint, proves the client uses it; the key and text are made up.
//!
//! ONE test on purpose: it changes the process environment. Here and not in the
//! engine, whose own test build has a stub client (its `rerank` feature is off).

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt as _;
use std::sync::{Arc, Mutex};

use epigraph_engine::rerank::{
    build_rerank_client_from_env, HttpRerankClient, RerankCandidate, RerankClient as _,
};
use tokio::io::AsyncReadExt as _;

/// Where the client asks the stand-in to connect when it reranks one text.
async fn asked_for(client: &HttpRerankClient, seen: &Mutex<Vec<String>>) -> Vec<String> {
    let text = RerankCandidate {
        id: uuid::Uuid::nil(),
        content: "a made-up text".into(),
    };
    let answer = client.rerank("a made-up query", &[text]).await;
    assert!(answer.is_err(), "the stand-in answers nothing: {answer:?}");
    std::mem::take(&mut *seen.lock().unwrap())
}

#[tokio::test]
async fn an_endpoint_that_is_not_unicode_never_means_the_default_service() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = format!("http://{}", proxy.local_addr().unwrap());
    tokio::spawn({
        let seen = Arc::clone(&seen);
        async move {
            loop {
                let (mut peer, _) = proxy.accept().await.unwrap();
                let mut head = [0; 1024];
                let n = peer.read(&mut head).await.unwrap_or(0);
                let line = String::from_utf8_lossy(&head[..n]);
                let line = line.lines().next().unwrap_or_default().to_string();
                seen.lock().unwrap().push(line);
            }
        }
    });
    for var in ["NO_PROXY", "no_proxy"] {
        std::env::remove_var(var);
    }
    for var in [
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        std::env::set_var(var, &at);
    }

    std::env::set_var("RERANK_API_KEY", "a-made-up-key");
    std::env::set_var("RERANK_ENDPOINT", "https://stand-in.invalid/rerank");
    let client = build_rerank_client_from_env()
        .expect("a key is set")
        .expect("a readable endpoint");
    let asked = asked_for(&client, &seen).await;
    assert_eq!(asked, ["CONNECT stand-in.invalid:443 HTTP/1.1"]);

    std::env::set_var(
        "RERANK_ENDPOINT",
        OsStr::from_bytes(b"https://MARKER.invalid/\xff"),
    );
    match build_rerank_client_from_env() {
        Some(Err(refusal)) => {
            let refusal = refusal.to_string();
            assert!(
                refusal.contains("RERANK_ENDPOINT") && refusal.contains("not valid Unicode"),
                "{refusal}"
            );
            assert!(!refusal.contains("MARKER"), "{refusal}");
        }
        Some(Ok(client)) => panic!("sent to: {:?}", asked_for(&client, &seen).await),
        None => panic!("the key is set"),
    }
    assert!(seen.lock().unwrap().is_empty());
}
