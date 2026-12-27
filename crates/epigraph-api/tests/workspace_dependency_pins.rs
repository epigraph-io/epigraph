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
//! `reqwest` needs one more rule. The CLI, engine and MCP crates use its
//! default features (native-tls); the API, embeddings, jobs and service crates
//! use rustls only. A `workspace = true` member cannot turn off defaults the
//! workspace entry turns on, so the entry must keep `default-features = false`
//! and the first group lists the `"default"` feature itself. Turning the
//! entry's defaults on would add native-tls to the second group without any
//! member manifest changing, so [`reqwest_entry_keeps_defaults_off`] pins it.
//!
//! [`EXEMPT`] holds the one second-version declaration: the MCP crate names
//! the reqwest 0.13 that rmcp's client transport is implemented for.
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
    "reqwest",
    "sha2",
    "tower",
    "tower-http",
    "url",
];

/// `(member, dependency key)` pairs that may pin a [`SHARED`] package
/// themselves, because they need a different major than the workspace's.
const EXEMPT: &[(&str, &str)] = &[("crates/epigraph-mcp", "reqwest_rmcp")];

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
            if !SHARED.contains(&package) || EXEMPT.contains(&(member, key.as_str())) {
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

/// Whether the root `reqwest` entry turns the default features off.
fn reqwest_defaults_off(root_text: &str) -> bool {
    parse(root_text)
        .get("workspace")
        .and_then(|w| w.get("dependencies"))
        .and_then(|d| d.get("reqwest"))
        .and_then(|r| r.get("default-features"))
        .and_then(Value::as_bool)
        == Some(false)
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

/// See the module doc: with the defaults on here, every rustls-only member
/// would link native-tls as well.
#[test]
fn reqwest_entry_keeps_defaults_off() {
    let root_text =
        std::fs::read_to_string(workspace_root().join("Cargo.toml")).expect("root Cargo.toml");
    assert!(
        reqwest_defaults_off(&root_text),
        "[workspace.dependencies] reqwest must keep `default-features = false`; a member \
         that needs the defaults lists the \"default\" feature"
    );
    for on in [
        "[workspace.dependencies]\nreqwest = \"0.12\"\n",
        "[workspace.dependencies]\nreqwest = { version = \"0.12\", features = [\"json\"] }\n",
        "[workspace.dependencies]\nreqwest = { version = \"0.12\", default-features = true }\n",
    ] {
        assert!(!reqwest_defaults_off(on), "defaults are on in: {on}");
    }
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
        1,
        "turning defaults off is no reason for a literal pin"
    );
    let rmcp_client =
        "[dependencies]\nreqwest_rmcp = { package = \"reqwest\", version = \"0.13\" }\n";
    assert_eq!(
        literal_pins("crates/epigraph-mcp", rmcp_client).len(),
        0,
        "the MCP crate's reqwest 0.13 is exempt (see EXEMPT)"
    );
    assert_eq!(
        caught(rmcp_client),
        1,
        "the exemption is that one member's, not every second reqwest's"
    );
    assert_eq!(
        missing_workspace_entries("[workspace.dependencies]\ntower = \"0.5\"\n").len(),
        SHARED.len() - 1
    );
}
