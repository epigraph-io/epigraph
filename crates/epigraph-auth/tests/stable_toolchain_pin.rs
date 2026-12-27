//! Ratchet for the accepted RUSTSEC-2026-0620 (`curve25519-dalek` < 5.1.0,
//! wrong scalar multiplication in the AVX-512 backend). `.cargo/audit.toml`
//! ignores that advisory (operator ruling, 2026-12-22) on one condition: the
//! AVX-512 backend is NEVER COMPILED. Two facts make that true, and once the
//! advisory is ignored `cargo audit` says nothing if either breaks:
//!
//! - `rust-toolchain.toml` pins a stable toolchain. curve25519-dalek 4.0.0 to
//!   4.2.0 compiles the backend only on a nightly compiler (4.2.0 also needs an
//!   explicit cfg).
//! - `Cargo.lock` resolves only releases for which a stable compiler is enough
//!   (4.0.0 to 4.2.0), or fixed ones (5.1.0 and later). 5.0.0 can enable the
//!   backend on a stable compiler, from the target features alone.
//!
//! Blind spot: `cargo +nightly`, `RUSTUP_TOOLCHAIN` and a cargo that rustup
//! does not manage all bypass the pin. docs/deploy.md, step 1, has the operator
//! check `rustc --version` on the build host.
//!
//! Exposure and the upgrade path: docs/audits/curve25519-dalek-5.md.

use std::path::PathBuf;

use toml::Value;

fn workspace_file(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(name)
}

fn read(name: &str) -> String {
    let path = workspace_file(name);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

/// Whether a `rust-toolchain.toml` selects a stable compiler: its channel is
/// `stable` or a release number (`1.88`, `1.100.1`). A `path` toolchain, a beta
/// or nightly channel, and a file with no channel are not.
fn pins_stable(toolchain_file: &str) -> bool {
    let parsed: Value = toml::from_str(toolchain_file).expect("rust-toolchain.toml parses");
    let channel = parsed
        .get("toolchain")
        .and_then(|t| t.get("channel"))
        .and_then(Value::as_str);
    channel.is_some_and(|c| {
        c == "stable"
            || (c.starts_with("1.") && c.chars().all(|ch| ch.is_ascii_digit() || ch == '.'))
    })
}

/// Whether a stable compiler never builds the affected backend of this
/// curve25519-dalek release. A pre-release or unparseable version is not.
fn safe_on_stable(version: &str) -> bool {
    let parts: Option<Vec<u64>> = version.split('.').map(|p| p.parse().ok()).collect();
    let Some(parts) = parts else { return false };
    let v = parts.as_slice();
    (v >= [4, 0, 0].as_slice() && v <= [4, 2, 0].as_slice()) || v >= [5, 1, 0].as_slice()
}

/// Every curve25519-dalek version `lock` resolves.
fn locked_versions(lock: &str) -> Vec<String> {
    let parsed: Value = toml::from_str(lock).expect("Cargo.lock parses");
    parsed["package"]
        .as_array()
        .expect("Cargo.lock lists packages")
        .iter()
        .filter(|p| p["name"].as_str() == Some("curve25519-dalek"))
        .map(|p| p["version"].as_str().expect("a version").to_string())
        .collect()
}

#[test]
fn only_a_stable_channel_counts_as_pinned() {
    for ok in ["stable", "1.88", "1.100.1"] {
        assert!(
            pins_stable(&format!("[toolchain]\nchannel = \"{ok}\"\n")),
            "{ok}"
        );
    }
    for bad in ["nightly", "nightly-2026-12-21", "beta", "1.90-beta.1", ""] {
        assert!(
            !pins_stable(&format!("[toolchain]\nchannel = \"{bad}\"\n")),
            "{bad}"
        );
    }
    assert!(!pins_stable("[toolchain]\npath = \"/opt/rust\"\n"));
    assert!(!pins_stable("[toolchain]\nprofile = \"minimal\"\n"));
}

#[test]
fn only_releases_a_stable_compiler_builds_safely_are_accepted() {
    for ok in ["4.0.0", "4.1.3", "4.2.0", "5.1.0", "5.2.0", "6.0.0"] {
        assert!(safe_on_stable(ok), "{ok}");
    }
    for bad in ["3.2.1", "4.3.0", "5.0.0", "5.0.0-rc.1", "5.1.0-rc.0"] {
        assert!(!safe_on_stable(bad), "{bad}");
    }
}

#[test]
fn the_checkout_pins_a_stable_toolchain() {
    assert!(
        pins_stable(&read("rust-toolchain.toml")),
        "rust-toolchain.toml must pin a stable channel: a nightly compiler builds the \
         curve25519-dalek backend that RUSTSEC-2026-0620 is about, and .cargo/audit.toml ignores \
         that advisory"
    );
    assert!(
        !workspace_file("rust-toolchain").exists(),
        "a `rust-toolchain` file takes precedence over rust-toolchain.toml in rustup; use only \
         the .toml file"
    );
}

#[test]
fn the_lockfile_resolves_no_release_exposed_on_stable() {
    let versions = locked_versions(&read("Cargo.lock"));
    assert!(
        !versions.is_empty(),
        "curve25519-dalek is not in Cargo.lock: delete this test and the RUSTSEC-2026-0620 ignore"
    );
    for v in &versions {
        assert!(
            safe_on_stable(v),
            "curve25519-dalek {v} can build the RUSTSEC-2026-0620 backend on a stable compiler; \
             move to 5.1.0 or later"
        );
    }
}
