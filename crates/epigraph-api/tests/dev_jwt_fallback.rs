//! `AppState::with_dev_jwt_fallback` (backlog 70a92fc5): the opt-in that gives a
//! test's state the published development secret. Each state's config is
//! passed in, so nothing here depends on the process environment.

use std::sync::Arc;

use epigraph_api::{ApiConfig, AppState};
use epigraph_auth::{AccessTokenBinding, JwtConfig, DEV_JWT_SECRET};

/// A valid Ed25519 seed (64 hex characters).
const SEED: &str = "0101010101010101010101010101010101010101010101010101010101010101";
const REAL_SECRET: &str = "a-real-production-secret-of-48-bytes-0123456789ab";

/// A state holding `cfg`, on a pool that never connects.
fn state_with(cfg: JwtConfig) -> AppState {
    let pool = sqlx::postgres::PgPoolOptions::new()
        .connect_lazy("postgres://unused:unused@127.0.0.1:1/unused")
        .expect("lazy pool");
    AppState::with_db(pool, ApiConfig::default()).with_jwt_config(Arc::new(cfg))
}

fn access_token(cfg: &JwtConfig) -> String {
    cfg.issue_access_token(
        uuid::Uuid::new_v4(),
        vec!["claims:read".to_string()],
        "agent",
        None,
        None,
        chrono::Duration::minutes(5),
        AccessTokenBinding::NONE,
    )
    .expect("a signing config mints")
    .0
}

/// The opt-in installs the dev secret on a state that holds no key.
#[tokio::test]
async fn the_dev_fallback_fills_a_state_without_a_key() {
    let dev_token = access_token(&JwtConfig::from_secret(DEV_JWT_SECRET));
    let bare = state_with(JwtConfig::without_keys());
    assert!(bare.jwt_config.validate_token(&dev_token).is_err());
    let opted_in = bare.with_dev_jwt_fallback();
    assert!(opted_in.jwt_config.validate_token(&dev_token).is_ok());
}

/// The opt-in never replaces or widens a configured key.
#[tokio::test]
async fn the_dev_fallback_leaves_a_configured_key_alone() {
    let dev_token = access_token(&JwtConfig::from_secret(DEV_JWT_SECRET));
    for (key, secret) in [(Some(SEED), None), (None, Some(REAL_SECRET))] {
        let real = JwtConfig::from_kernel_env(key, secret).expect("valid key");
        let own_token = access_token(&real);
        let state = state_with(real).with_dev_jwt_fallback();
        assert!(state.jwt_config.validate_token(&own_token).is_ok());
        assert!(state.jwt_config.validate_token(&dev_token).is_err());
    }
}
