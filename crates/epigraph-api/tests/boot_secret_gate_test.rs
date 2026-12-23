//! Boot-time secret gate: the server binary must refuse to start when
//! EPIGRAPH_JWT_SECRET is unset/dev and EPIGRAPH_ALLOW_INSECURE_SECRET is not
//! set, and must start when the opt-out is present. Drives the compiled
//! `server` binary as a subprocess so it exercises the real `main`.
//! The last test calls the library gate instead, for the JWT config it builds.

use std::process::Command;

fn server_bin() -> &'static str {
    env!("CARGO_BIN_EXE_server")
}

#[test]
fn refuses_dev_secret_without_optout() {
    let out = Command::new(server_bin())
        .env_remove("EPIGRAPH_JWT_SECRET")
        .env_remove("EPIGRAPH_ALLOW_INSECURE_SECRET")
        .env("EPIGRAPH_PORT", "0")
        .env(
            "DATABASE_URL",
            "postgres://invalid:invalid@127.0.0.1:1/nope",
        )
        .output()
        .expect("run server bin");
    assert!(
        !out.status.success(),
        "server must exit non-zero with dev secret and no opt-out"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("EPIGRAPH_JWT_SECRET"),
        "stderr must name the secret check; got: {stderr}"
    );
}

#[test]
fn optout_skips_secret_gate() {
    let out = Command::new(server_bin())
        .env_remove("EPIGRAPH_JWT_SECRET")
        .env("EPIGRAPH_ALLOW_INSECURE_SECRET", "1")
        .env("EPIGRAPH_PORT", "0")
        .env(
            "DATABASE_URL",
            "postgres://invalid:invalid@127.0.0.1:1/nope",
        )
        .output()
        .expect("run server bin");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("EPIGRAPH_JWT_SECRET"),
        "with the opt-out set the secret gate must be skipped; got: {stderr}"
    );
}

/// Backlog 7b834860: a malformed Ed25519 signing key refuses boot even under
/// the insecure opt-out, so a typo can never fall back silently to signing
/// with the shared secret, and the refusal does not echo the key.
#[test]
fn a_malformed_signing_key_refuses_boot_even_with_the_optout() {
    let typo = "zz".repeat(32);
    let out = Command::new(server_bin())
        .env("EPIGRAPH_JWT_SIGNING_KEY", &typo)
        .env("EPIGRAPH_ALLOW_INSECURE_SECRET", "1")
        .env_remove("EPIGRAPH_JWT_SECRET")
        .env("EPIGRAPH_PORT", "0")
        .env(
            "DATABASE_URL",
            "postgres://invalid:invalid@127.0.0.1:1/nope",
        )
        .output()
        .expect("run server bin");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("EPIGRAPH_JWT_SIGNING_KEY is not hex"),
        "stderr must name the key check; got: {stderr}"
    );
    assert!(!stderr.contains(&typo), "the refusal echoes the key");
}

/// An Ed25519 signing key with no shared secret is a production
/// configuration: the gate passes (the process then fails on the dummy
/// database, which is not the gate). The old gate demanded the secret.
#[test]
fn a_signing_key_alone_passes_the_gate() {
    let out = Command::new(server_bin())
        .env("EPIGRAPH_JWT_SIGNING_KEY", "11".repeat(32))
        .env_remove("EPIGRAPH_JWT_SECRET")
        .env_remove("EPIGRAPH_ALLOW_INSECURE_SECRET")
        .env("EPIGRAPH_PORT", "0")
        .env(
            "DATABASE_URL",
            "postgres://invalid:invalid@127.0.0.1:1/nope",
        )
        .output()
        .expect("run server bin");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("EPIGRAPH_JWT_SECRET") && !stderr.contains("EPIGRAPH_JWT_SIGNING_KEY"),
        "a signing key alone must pass the key gate; got: {stderr}"
    );
}

/// The posture carries the config built from the keys the gate checked: a
/// signing key signs EdDSA with the secret as the accept window, a secret
/// alone signs HS256, and neither (opted out) is the dev secret.
///
/// It lives here and not beside the gate because it issues sample tokens:
/// `admin_scope_literals` lets no file of `src` issue one unless its scopes
/// come from the mint chokepoint.
#[test]
fn the_posture_carries_the_jwt_config_of_the_checked_keys() {
    use epigraph_api::boot::{check_env_gates_from, EnvPosture};
    use epigraph_api::oauth::JwtConfig;
    use jsonwebtoken::Algorithm;
    const SEED: &str = "0101010101010101010101010101010101010101010101010101010101010101";
    const SECRET: &str = "a-real-production-secret-of-48-bytes-0123456789ab";

    // The gates over exactly `vars`: nothing else is set and no file exists.
    let gates = |vars: &[(&str, &str)]| -> EnvPosture {
        check_env_gates_from(
            |name| {
                vars.iter()
                    .find(|(k, _)| *k == name)
                    .map(|(_, v)| (*v).to_string())
            },
            |_| Err(std::io::Error::from(std::io::ErrorKind::NotFound)),
        )
        .expect("passes")
    };
    let token_of = |cfg: &JwtConfig| {
        cfg.issue_access_token(
            uuid::Uuid::new_v4(),
            vec!["claims:read".to_string()],
            "agent",
            None,
            Some(uuid::Uuid::new_v4()),
            chrono::Duration::minutes(5),
            epigraph_auth::AccessTokenBinding::NONE,
        )
        .expect("mints")
        .0
    };
    let by_secret = token_of(&JwtConfig::from_secret(SECRET.as_bytes()));
    let by_dev = token_of(&JwtConfig::from_secret(epigraph_auth::DEV_JWT_SECRET));

    let both = gates(&[
        ("EPIGRAPH_JWT_SIGNING_KEY", SEED),
        ("EPIGRAPH_JWT_SECRET", SECRET),
    ]);
    assert_eq!(both.jwt_config.signing_algorithm(), Some(Algorithm::EdDSA));
    assert!(both.jwt_config.validate_token(&by_secret).is_ok());
    let shown = format!("{both:?}");
    assert!(!shown.contains(SEED) && !shown.contains(SECRET), "{shown}");

    let secret_only = gates(&[("EPIGRAPH_JWT_SECRET", SECRET)]);
    assert_eq!(
        secret_only.jwt_config.signing_algorithm(),
        Some(Algorithm::HS256)
    );
    assert!(secret_only.jwt_config.validate_token(&by_secret).is_ok());
    assert!(secret_only.jwt_config.validate_token(&by_dev).is_err());

    let opted_out = gates(&[("EPIGRAPH_ALLOW_INSECURE_SECRET", "1")]);
    assert!(opted_out.jwt_config.validate_token(&by_dev).is_ok());
}
