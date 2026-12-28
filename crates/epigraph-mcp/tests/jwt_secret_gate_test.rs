//! Startup-gate tests driven through the COMPILED BINARY, so they prove `main`
//! actually consults `check_listen_auth_mode` (whose arms are unit-tested in
//! `src/main.rs`) — a pure function nobody calls would pass those unit tests
//! while the binary happily started anyway.
//!
//! Only REJECTING cases can be tested this way: `create_pool` connects eagerly,
//! so any accepted configuration proceeds past the gate into a DB connect. The
//! bogus `--database-url` below is therefore only ever reached if the gate
//! wrongly accepts, which would surface as a *different* failure than the one
//! each test asserts.

use std::process::Command;

fn mcp_bin() -> &'static str {
    env!("CARGO_BIN_EXE_epigraph-mcp-full")
}

#[test]
fn rejects_dev_literal_jwt_secret() {
    let out = Command::new(mcp_bin())
        .env_remove("EPIGRAPH_AGENT_IDENTITY_PUBKEY")
        .env_remove("EPIGRAPH_AGENT_SIGNING_KEY")
        .env_remove("EPIGRAPH_AGENT_SIGNING_KEY_FILE")
        .args([
            "--database-url",
            "postgres://invalid:invalid@127.0.0.1:1/nope",
            "--listen",
            "127.0.0.1:0",
            "--jwt-secret",
            "epigraph-dev-secret-change-in-production!!",
        ])
        .output()
        .expect("run mcp bin");
    assert!(
        !out.status.success(),
        "mcp must reject the dev literal as a --jwt-secret"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.to_lowercase().contains("dev")
            || stderr.contains("EPIGRAPH_JWT_SECRET")
            || stderr.contains("--jwt-secret"),
        "stderr must explain the dev-literal rejection; got: {stderr}"
    );
}

/// A blank or repeated secret, and one that is not Unicode, from the
/// environment: refused by name, without the value.
#[cfg(unix)]
#[test]
fn a_worthless_or_unreadable_secret_refuses_the_listener() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt as _;
    let blank = [b' '; 40];
    for (secret, why) in [
        (&blank[..], "is blank"),
        (b"MARKER-7MARKER-7MARKER-7MARKER-7", "repeated"),
        (b"MARKER-that-is-long-enough-but-not-unicode-\xff", "UTF-8"),
    ] {
        let out = Command::new(mcp_bin())
            .env_remove("EPIGRAPH_AGENT_IDENTITY_PUBKEY")
            .env_remove("EPIGRAPH_AGENT_SIGNING_KEY")
            .env_remove("EPIGRAPH_AGENT_SIGNING_KEY_FILE")
            .env_remove("MAINTENANCE_DATABASE_URL")
            .env("EPIGRAPH_JWT_SECRET", OsStr::from_bytes(secret))
            .args([
                "--database-url",
                "postgres://invalid:invalid@127.0.0.1:1/nope",
                "--listen",
                "127.0.0.1:0",
            ])
            .output()
            .expect("run mcp bin");
        assert!(!out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains(why), "{why}: {stderr}");
        assert!(!stderr.contains("MARKER"), "echoed the secret: {stderr}");
    }
}

/// `--listen <tcp> --allow-unauthenticated-http` must refuse to start.
///
/// This is the configuration `epigraph-mcp-http.service` was running
/// (`--listen 127.0.0.1:3100 --allow-unauthenticated-http`): a TCP listener that
/// injects a permissive AuthContext, so every write tool was reachable with no
/// credential — by any local process, and by a browser whose DNS rebinds to the
/// loopback port. The flag's own documentation scopes it to "a unix-socket
/// listener behind filesystem permissions"; the gate now enforces that scope.
///
/// The assertion checks the process exits AND that stderr names the unix-socket
/// alternative, so a coincidental non-zero exit (e.g. the DB connect failing on
/// the bogus URL, which is what a *missing* gate would produce) cannot pass.
#[test]
fn rejects_unauthenticated_tcp_listener() {
    let out = Command::new(mcp_bin())
        .env_remove("EPIGRAPH_AGENT_IDENTITY_PUBKEY")
        .env_remove("EPIGRAPH_AGENT_SIGNING_KEY")
        .env_remove("EPIGRAPH_AGENT_SIGNING_KEY_FILE")
        .args([
            "--database-url",
            "postgres://invalid:invalid@127.0.0.1:1/nope",
            "--listen",
            "127.0.0.1:0",
            "--allow-unauthenticated-http",
        ])
        // `--jwt-secret` also reads EPIGRAPH_JWT_SECRET; if the developer's shell
        // exports one, clap would fill it in and the gate would take the
        // mutually-exclusive arm instead of the one under test.
        .env_remove("EPIGRAPH_JWT_SECRET")
        .output()
        .expect("run mcp bin");
    assert!(
        !out.status.success(),
        "mcp must refuse an unauthenticated TCP listener"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("unix-socket") && stderr.contains("--allow-unauthenticated-http"),
        "stderr must explain that the flag is unix-socket-only; got: {stderr}"
    );
}

/// Backlog 1646c653: `--allow-unauthenticated-writes` is REMOVED. It let the
/// callers of an `--allow-unauthenticated-http` listener write as the
/// listener's signer and read with that agent's groups. Every unauthenticated
/// listener is now the read-only, public-only reader, and a caller that writes
/// uses an authenticated listener. An operator whose unit still passes the
/// flag must learn that at start-up, in words that name the alternative, on
/// every shape the flag used to be given in: the unauthenticated unix listener
/// it was for, an authenticated listener, and stdio.
///
/// Asserted on the removal text, so neither clap's generic unknown-argument
/// error nor the bogus database URL (what an old binary that accepts the flag
/// reaches) can pass.
#[test]
fn refuses_the_removed_unauthenticated_writes_flag_naming_the_jwt_listener() {
    let socket = std::env::temp_dir().join(format!("removed-writes-{}.sock", std::process::id()));
    let listen = format!("unix:{}", socket.display());
    for args in [
        vec![
            "--listen",
            listen.as_str(),
            "--allow-unauthenticated-http",
            "--allow-unauthenticated-writes",
        ],
        vec![
            "--listen",
            listen.as_str(),
            "--jwt-secret",
            "a-real-production-secret-of-at-least-32-bytes",
            "--allow-unauthenticated-writes",
        ],
        vec!["--allow-unauthenticated-writes"],
    ] {
        let out = Command::new(mcp_bin())
            .env_remove("EPIGRAPH_AGENT_IDENTITY_PUBKEY")
            .env_remove("EPIGRAPH_AGENT_SIGNING_KEY")
            .env_remove("EPIGRAPH_AGENT_SIGNING_KEY_FILE")
            // The maintenance-DSN refusal runs before this one; an inherited
            // variable would make the binary exit on the wrong text.
            .env_remove("MAINTENANCE_DATABASE_URL")
            .args([
                "--database-url",
                "postgres://invalid:invalid@127.0.0.1:1/nope",
            ])
            .args(&args)
            .env_remove("EPIGRAPH_JWT_SECRET")
            .output()
            .expect("run mcp bin");
        assert!(
            !out.status.success(),
            "{args:?}: the removed flag must refuse to start"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("--allow-unauthenticated-writes was removed")
                && stderr.contains("read-only")
                && stderr.contains("--jwt-secret"),
            "{args:?}: stderr must say the flag was removed and name --jwt-secret; got: {stderr}"
        );
    }
    let _ = std::fs::remove_file(&socket);
}

/// Backlog 7b834860: `main` consults the `--jwt-jwks` verifier at boot, so a
/// JWK Set that is not all Ed25519 keys refuses to start (here an empty set)
/// before the DB connect. A binary without the flag fails differently (clap's
/// unknown-argument error), which this assertion does not accept.
#[test]
fn rejects_a_jwks_that_holds_no_ed25519_key() {
    let out = Command::new(mcp_bin())
        .env_remove("EPIGRAPH_AGENT_IDENTITY_PUBKEY")
        .env_remove("EPIGRAPH_AGENT_SIGNING_KEY")
        .env_remove("EPIGRAPH_JWT_SECRET")
        .args([
            "--database-url",
            "postgres://invalid:invalid@127.0.0.1:1/nope",
            "--listen",
            "127.0.0.1:0",
            "--jwt-jwks",
            r#"{"keys":[]}"#,
        ])
        .output()
        .expect("run mcp bin");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--jwt-jwks rejected"),
        "stderr must name the JWKS check; got: {stderr}"
    );
}
