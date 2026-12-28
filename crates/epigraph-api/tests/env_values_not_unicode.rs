#![cfg(all(feature = "db", unix))]
//! A key or DSN variable that is set to something that is not Unicode is
//! refused by name, never read as unset and never echoed: the readers outside
//! the boot gates (`boot.rs`'s own tests and `library_boot.rs` cover those).
//!
//! ONE test on purpose: it changes the process environment, and a second test
//! in this binary would race it.

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt as _;

use epigraph_api::{ApiConfig, AppState};

const APP_DSN: &str = "postgres://unused:unused@127.0.0.1:1/unused";

/// The refusal `read` gives while `var` is not Unicode.
fn refusal<T>(var: &str, read: impl FnOnce() -> Result<T, String>) -> String {
    std::env::set_var(var, OsStr::from_bytes(b"MARKER\xff"));
    let outcome = read();
    std::env::remove_var(var);
    match outcome {
        Ok(_) => panic!("{var}: read as unset"),
        Err(reason) => reason,
    }
}

#[tokio::test]
async fn a_key_or_dsn_that_is_not_unicode_is_refused_by_name() {
    let mut refusals = Vec::new();

    // The constructors' own JWT default.
    let pool = sqlx::postgres::PgPoolOptions::new()
        .connect_lazy(APP_DSN)
        .expect("lazy pool");
    for var in [
        "EPIGRAPH_JWT_SECRET",
        "EPIGRAPH_JWT_SIGNING_KEY",
        "EPIGRAPH_ENV",
    ] {
        let pool = pool.clone();
        let built = refusal(var, || {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                AppState::with_db(pool, ApiConfig::default())
            }))
            .map_err(|p| *p.downcast::<String>().expect("a formatted panic"))
        });
        refusals.push((var, built));
    }

    // Each reader below has another value to fall back to.
    for var in ["MIGRATION_DATABASE_URL", "DATABASE_URL"] {
        if var == "MIGRATION_DATABASE_URL" {
            std::env::set_var("DATABASE_URL", APP_DSN);
        }
        refusals.push((
            var,
            refusal(var, epigraph_api::migrate::migration_dsn_from_env),
        ));
    }
    refusals.push((
        "MAINTENANCE_DATABASE_URL",
        refusal("MAINTENANCE_DATABASE_URL", || {
            epigraph_db::maintenance_database_url(APP_DSN).map_err(|e| e.to_string())
        }),
    ));
    for var in epigraph_passkey::config::ALL_ENV {
        refusals.push((
            var,
            refusal(var, || {
                epigraph_passkey::PasskeyConfig::from_env().map_err(|e| e.to_string())
            }),
        ));
    }
    refusals.push((
        epigraph_passkey::config::ENV_ORIGIN,
        refusal(epigraph_passkey::config::ENV_ORIGIN, || {
            epigraph_passkey::RelyingParty::from_env().map_err(|e| e.to_string())
        }),
    ));

    // Read as unset, the first would accept what `refuse` turned off.
    refusals.push((
        "EPIGRAPH_ASSERTION_V1",
        refusal(
            "EPIGRAPH_ASSERTION_V1",
            epigraph_api::oauth::assertion::AssertionV1Policy::from_env,
        ),
    ));
    refusals.push((
        epigraph_api::oauth::redirect::REDIRECT_ORIGINS_ENV,
        refusal(
            epigraph_api::oauth::redirect::REDIRECT_ORIGINS_ENV,
            epigraph_api::oauth::redirect::RedirectOrigins::from_env,
        ),
    ));

    for (var, reason) in refusals {
        assert!(
            reason.contains(var) && reason.contains("not valid Unicode"),
            "{var}: {reason}"
        );
        assert!(!reason.contains("MARKER"), "{var}: {reason}");
    }
}
