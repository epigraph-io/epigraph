//! Ratchet for backlog 013f9bd6: the shared third-party pins below are
//! declared once, in the root `[workspace.dependencies]`, and every workspace
//! member inherits them with `{ workspace = true }`, adding only the extra
//! features it uses.
//!
//! The members used to pin the same crates by hand (`tower = "0.5"`,
//! `hex = "0.4"`, ...), so a version bump had to find every copy, and a copy
//! that was missed resolved to a second version or silently stayed behind.
//! This test reads every member manifest named in the root `[workspace]`
//! table and fails on a literal version requirement for one of [`SHARED`] in
//! any dependency table (normal, dev, build, and each under
//! `[target.<cfg>]`), and on a [`SHARED`] name that has no workspace entry.
//!
//! `reqwest` is deliberately NOT in [`SHARED`]. The workspace entry keeps
//! reqwest's default features (native-tls), which the CLI, engine and MCP
//! crates use, while the API, embeddings and jobs crates pin
//! `default-features = false` with rustls. A `workspace = true` member cannot
//! turn off defaults the workspace entry turns on, and turning them off in the
//! workspace would drop native-tls from the crates that use it, so either
//! move changes the build's feature graph. Those three literal pins stay.
//!
//! `services/explorer` is not a member (it is its own workspace root and
//! cannot inherit), so it is not read.

use std::path::{Path, PathBuf};

use toml::Value;

/// The packages every member must take from `[workspace.dependencies]`.
const SHARED: &[&str] = &[
    "async-trait",
    "base64",
    "dotenvy",
    "futures",
    "hex",
    "sha2",
    "tower",
    "tower-http",
    "url",
];

/// The dependency tables a manifest can hold, at the top level or under
/// `[target.<cfg>]`.
const DEP_TABLES: &[&str] = &["dependencies", "dev-dependencies", "build-dependencies"];

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("the workspace root")
}

fn parse(text: &str) -> Value {
    toml::from_str(text).expect("a manifest parses")
}

/// Every dependency table of `manifest`, with a label naming where it sits.
fn dependency_tables(manifest: &Value) -> Vec<(String, &toml::Table)> {
    let mut out = Vec::new();
    for kind in DEP_TABLES {
        if let Some(t) = manifest.get(*kind).and_then(Value::as_table) {
            out.push(((*kind).to_string(), t));
        }
    }
    if let Some(targets) = manifest.get("target").and_then(Value::as_table) {
        for (cfg, body) in targets {
            for kind in DEP_TABLES {
                if let Some(t) = body.get(*kind).and_then(Value::as_table) {
                    out.push((format!("target.{cfg}.{kind}"), t));
                }
            }
        }
    }
    out
}

/// The package a dependency entry names: its `package =` rename, else its key.
fn package_of<'a>(key: &'a str, spec: &'a Value) -> &'a str {
    spec.get("package").and_then(Value::as_str).unwrap_or(key)
}

/// The violations in one member manifest: each [`SHARED`] dependency whose
/// spec is not `workspace = true`.
fn literal_pins(member: &str, manifest_text: &str) -> Vec<String> {
    let manifest = parse(manifest_text);
    let mut out = Vec::new();
    for (table, deps) in dependency_tables(&manifest) {
        for (key, spec) in deps {
            let package = package_of(key, spec);
            if !SHARED.contains(&package) {
                continue;
            }
            let inherits = spec.get("workspace").and_then(Value::as_bool) == Some(true);
            if !inherits {
                out.push(format!(
                    "{member} [{table}] {key}: a literal pin of `{package}`; use \
                     `{key} = {{ workspace = true }}` (add only extra features)"
                ));
            }
        }
    }
    out
}

/// The [`SHARED`] names missing from the root `[workspace.dependencies]`.
fn missing_workspace_entries(root_text: &str) -> Vec<&'static str> {
    let root = parse(root_text);
    let deps = root
        .get("workspace")
        .and_then(|w| w.get("dependencies"))
        .and_then(Value::as_table)
        .expect("[workspace.dependencies]");
    SHARED
        .iter()
        .copied()
        .filter(|name| !deps.contains_key(*name))
        .collect()
}

fn members(root_text: &str) -> Vec<String> {
    parse(root_text)
        .get("workspace")
        .and_then(|w| w.get("members"))
        .and_then(Value::as_array)
        .expect("[workspace] members")
        .iter()
        .map(|m| m.as_str().expect("a member path").to_string())
        .collect()
}

#[test]
fn shared_pins_live_in_workspace_dependencies() {
    let root = workspace_root();
    let root_text = std::fs::read_to_string(root.join("Cargo.toml")).expect("root Cargo.toml");
    let missing = missing_workspace_entries(&root_text);
    assert!(
        missing.is_empty(),
        "no [workspace.dependencies] entry for: {missing:?}"
    );

    let members = members(&root_text);
    assert!(members.len() > 10, "the member list was read: {members:?}");
    let mut violations = Vec::new();
    for member in &members {
        let path = root.join(member).join("Cargo.toml");
        let text =
            std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        violations.extend(literal_pins(member, &text));
    }
    assert!(
        violations.is_empty(),
        "literal pins of workspace-shared crates (backlog 013f9bd6):\n{}",
        violations.join("\n")
    );
}

/// The scan catches each shape a literal pin can take, sees through a
/// `package =` rename, and accepts an inheriting entry with extra features.
#[test]
fn a_literal_shared_pin_fails() {
    let caught = |text: &str| literal_pins("crates/x", text).len();
    assert_eq!(caught("[dependencies]\ntower = \"0.5\"\n"), 1);
    assert_eq!(
        caught("[dev-dependencies]\nhex = { version = \"0.4\", features = [\"serde\"] }\n"),
        1
    );
    assert_eq!(
        caught("[target.'cfg(unix)'.dependencies]\nurl = \"2\"\n"),
        1
    );
    assert_eq!(
        caught("[dependencies]\nb64 = { package = \"base64\", version = \"0.22\" }\n"),
        1,
        "a rename does not hide the pin"
    );
    assert_eq!(
        caught("[dependencies]\ntower = { workspace = true, features = [\"util\"] }\n"),
        0,
        "inheriting with extra features is the allowed shape"
    );
    assert_eq!(
        caught("[dependencies]\nreqwest = { version = \"0.12\", default-features = false }\n"),
        0,
        "reqwest is exempt (see the module doc)"
    );
    assert_eq!(
        missing_workspace_entries("[workspace.dependencies]\ntower = \"0.5\"\n").len(),
        SHARED.len() - 1
    );
}
