#![cfg(all(feature = "db", unix, not(feature = "tls")))]
//! The `server` binary built WITHOUT the `tls` feature, given TLS variables: it
//! cannot serve HTTPS or judge the files, so it refuses to start instead of
//! serving plain HTTP. `boot_tls_served.rs` covers a build with the feature.

#[path = "common/served.rs"]
mod served;

#[path = "viewer_fixture.rs"]
mod fixture;

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt as _;

use sqlx::PgPool;

const CERT: &str = "EPIGRAPH_TLS_CERT";
const KEY: &str = "EPIGRAPH_TLS_KEY";

#[sqlx::test(migrations = "../../migrations")]
async fn a_tls_variable_stops_a_server_that_cannot_serve_https(pool: PgPool) {
    let db_url = fixture::database_url_for(&pool).await;
    let path = OsStr::new("/MARKER");
    let bad = OsStr::from_bytes(b"/MARKER\xff");
    let blank = OsStr::new(" ");
    let cases = [
        (
            Some(path),
            Some(path),
            "are set, but this server was built without the `tls` feature",
        ),
        (Some(path), None, "EPIGRAPH_TLS_CERT is set without"),
        (None, Some(path), "EPIGRAPH_TLS_KEY is set without"),
        (Some(bad), Some(path), "EPIGRAPH_TLS_CERT is set, but its"),
        (Some(path), Some(bad), "EPIGRAPH_TLS_KEY is set, but its"),
        (
            Some(blank),
            Some(path),
            "EPIGRAPH_TLS_CERT is set, but blank",
        ),
        (
            Some(path),
            Some(blank),
            "EPIGRAPH_TLS_KEY is set, but blank",
        ),
    ];
    let wrong = tokio::task::spawn_blocking(move || {
        let mut wrong = Vec::new();
        for (cert, key, why) in cases {
            let mut cmd = served::base_command(&db_url);
            let mut check = std::process::Command::new(env!("CARGO_BIN_EXE_server"));
            check
                .arg("--check-tls")
                .env_clear()
                .current_dir(std::env::temp_dir());
            for (var, value) in [(CERT, cert), (KEY, key)] {
                if let Some(value) = value {
                    cmd.env(var, value);
                    check.env(var, value);
                }
            }
            let checked = check.output().expect("run --check-tls");
            let said = String::from_utf8_lossy(&checked.stderr);
            if checked.status.code() != Some(1) || !said.contains(why) || said.contains("MARKER") {
                wrong.push(format!("--check-tls {cert:?} {key:?}: {said}"));
            }
            match served::boot(cmd) {
                served::Boot::Exited { status, log }
                    if status.code() == Some(1)
                        && log.starts_with("FATAL: HTTPS is misconfigured: ")
                        && log.contains(why)
                        && !log.contains("MARKER") => {}
                served::Boot::Exited { status, log } => {
                    wrong.push(format!("{cert:?} {key:?}: {status}: {log}"));
                }
                served::Boot::Serving(_) => {
                    wrong.push(format!("{cert:?} {key:?}: serves plain HTTP"));
                }
            }
        }
        // Neither set: plain HTTP, as before.
        served::boot(served::base_command(&db_url)).serving();
        wrong
    })
    .await
    .expect("join");
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
