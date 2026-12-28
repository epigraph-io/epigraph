#![cfg(feature = "db")]
//! `server --print-jwks` (backlog 1a8bde83): the public JWK Set of
//! `EPIGRAPH_JWT_SIGNING_KEY`, printed without starting the API, so verifiers
//! can be given a key before the API signs with it. Drives the compiled
//! binary, so stdout is what an operator pastes into a verifier's setting.
//!
//! `DATABASE_URL` names a closed port throughout: a run that tried to serve
//! would fail on it, after writing its log lines to stdout.

use axum::body::Body;
use axum::http::Request;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use base64::Engine;
use epigraph_api::{create_router, ApiConfig, AppState};
use epigraph_auth::{AccessTokenBinding, JwtConfig};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use std::process::{Command, Output};
use tower::ServiceExt;
use uuid::Uuid;

const CLOSED_DB: &str = "postgres://invalid:invalid@127.0.0.1:1/nope";
/// RFC 8037 appendix A.1: the Ed25519 private key `d`, in hex.
const SEED_HEX: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
/// The HS256 window secret set beside it.
const SECRET: &str = "a-window-secret-that-is-at-least-32-bytes";

/// `server --print-jwks` with `signing_key` (unset when `None`) beside
/// [`SECRET`] and the insecure opt-out, so neither can stand in for the key.
fn print_jwks(signing_key: Option<&str>) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_server"));
    cmd.arg("--print-jwks")
        .env_remove("EPIGRAPH_JWT_SIGNING_KEY")
        .env("EPIGRAPH_JWT_SECRET", SECRET)
        .env("EPIGRAPH_ALLOW_INSECURE_SECRET", "1")
        .env("EPIGRAPH_PORT", "0")
        .env("DATABASE_URL", CLOSED_DB);
    if let Some(key) = signing_key {
        cmd.env("EPIGRAPH_JWT_SIGNING_KEY", key);
    }
    cmd.output().expect("run server bin")
}

/// Both streams, for a search that must find nothing.
fn all_output(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// The document is exactly RFC 8037's public key (A.2) under its thumbprint
/// (A.3): whole-value equality, so any further member, a private `d` above
/// all, fails. Neither the seed nor the shared secret is on either stream in
/// any encoding this workspace writes keys in. It is byte for byte what the
/// API serves, and a verifier built from it admits the API's tokens.
#[tokio::test]
async fn print_jwks_prints_the_public_key_and_nothing_private() {
    let out = print_jwks(Some(SEED_HEX));
    let stdout = String::from_utf8(out.stdout.clone()).expect("UTF-8 stdout");
    assert!(out.status.success(), "exit: {:?}", out.status);
    let doc: Value = serde_json::from_str(&stdout).expect("stdout is the JSON document alone");
    assert_eq!(
        doc,
        json!({"keys": [{
            "kty": "OKP",
            "crv": "Ed25519",
            "use": "sig",
            "alg": "EdDSA",
            "kid": "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k",
            "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
        }]})
    );
    assert_eq!(stdout.lines().count(), 1, "one line, to paste as a value");

    let seed: [u8; 32] = hex::decode(SEED_HEX).unwrap().try_into().unwrap();
    let everything = all_output(&out);
    for private in [
        SEED_HEX.to_string(),
        SEED_HEX.to_uppercase(),
        STANDARD_NO_PAD.encode(seed),
        URL_SAFE_NO_PAD.encode(seed),
        SECRET.to_string(),
        hex::encode(SECRET),
        STANDARD.encode(SECRET),
        URL_SAFE_NO_PAD.encode(SECRET),
    ] {
        assert!(!everything.contains(&private), "private material printed");
    }

    // What an API holding this key and secret serves.
    let kernel = JwtConfig::from_kernel_env(Some(SEED_HEX), Some(SECRET)).expect("kernel config");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .connect_lazy(CLOSED_DB)
        .expect("lazy pool");
    let mut state = AppState::with_db(pool, ApiConfig::default()).with_dev_jwt_fallback();
    state.jwt_config = std::sync::Arc::new(kernel);
    let served = create_router(state.clone())
        .oneshot(
            Request::get("/.well-known/jwks.json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap()
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    assert_eq!(stdout.trim_end().as_bytes(), &served[..]);

    let (token, _) = state
        .jwt_config
        .issue_access_token(
            Uuid::new_v4(),
            vec!["claims:read".to_string()],
            "agent",
            None,
            Some(Uuid::new_v4()),
            chrono::Duration::minutes(5),
            AccessTokenBinding::NONE,
        )
        .expect("the kernel mints");
    JwtConfig::verifier_from_jwks(&stdout)
        .expect("the printed set builds a verifier")
        .validate_token(&token)
        .expect("which admits the kernel's token");
}

/// With no key there is nothing public to print: exit 1 and an empty stdout,
/// never an empty set (every verifier refuses one) and never anything derived
/// from the shared secret or the dev fallback.
#[test]
fn print_jwks_without_a_signing_key_prints_nothing_and_fails() {
    for unset in [None, Some(""), Some("  ")] {
        let out = print_jwks(unset);
        assert_eq!(out.status.code(), Some(1), "{unset:?}");
        assert!(out.stdout.is_empty(), "{unset:?}: stdout must be empty");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("EPIGRAPH_JWT_SIGNING_KEY is not set"),
            "{unset:?}: {stderr}"
        );
        assert!(!all_output(&out).contains(SECRET), "{unset:?}");
    }
}

/// A malformed key (a typo, a truncated paste) fails with an empty stdout and
/// a reason that does not echo it.
#[test]
fn print_jwks_refuses_a_malformed_key_without_echoing_it() {
    let typo = format!("{}zz", &SEED_HEX[..62]);
    for (key, reason) in [
        (typo.as_str(), "EPIGRAPH_JWT_SIGNING_KEY is not hex"),
        (&SEED_HEX[..62], "EPIGRAPH_JWT_SIGNING_KEY is 31 bytes"),
    ] {
        let out = print_jwks(Some(key));
        assert_eq!(out.status.code(), Some(1), "{reason}");
        assert!(out.stdout.is_empty(), "{reason}: stdout must be empty");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains(reason),
            "stderr must say: {reason}"
        );
        assert!(
            !all_output(&out).contains(&SEED_HEX[..16]),
            "{reason}: the refusal echoes the key"
        );
    }
}
