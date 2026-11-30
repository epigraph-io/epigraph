//! Ratchet for backlog 365f85a4: `epigraph-service`'s `llm` feature (the LLM
//! client factory, which pulls in reqwest) stays opt-in.
//!
//! The MCP server depends on `epigraph-service` unconditionally, and the
//! HTTP API's default build reaches it through the MCP crate. If `llm` were on
//! by default, or if the MCP crate (or any other member) enabled it, every
//! one of those builds would link the service's reqwest edge and change its
//! feature graph, which is exactly what gating the module behind `llm` was
//! for. Nothing else would notice: the code compiles either way.
//!
//! The test reads the member manifests named in the root `[workspace]` table
//! and fails when:
//!
//! 1. `epigraph-service`'s `default` feature turns `llm` on, directly or
//!    through another of its own features;
//! 2. a member's normal or build dependency on `epigraph-service` (at the top
//!    level or under `[target.<cfg>]`) lists `llm` in its `features`, unless
//!    the member is on [`MAY_DEPEND_WITH_LLM`];
//! 3. a member's `[features]` entry enables `<service key>/llm` (or the weak
//!    `<service key>?/llm`), unless that (member, feature) pair is on
//!    [`MAY_ENABLE_FEATURE`], or an allowed feature is reachable from that
//!    member's `default`.
//!
//! Dev-dependencies are not read: they only reach test builds, and the
//! service's own dev self-dependency turns `llm` on so its tests run.
//! A dependency is identified by the package it names (its `package =`
//! rename, or that of the `[workspace.dependencies]` entry a
//! `workspace = true` line inherits), so renaming the key does not hide it.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use toml::Value;

const SERVICE: &str = "epigraph-service";
const SERVICE_DIR: &str = "crates/epigraph-service";

/// Members that may depend on `epigraph-service` with `features = ["llm"]`
/// in a normal dependency table. The operator CLI: its ungated `ingest_git`
/// binary and ungated library tests use the factory, and its no-default
/// build already links the service through the MCP crate.
const MAY_DEPEND_WITH_LLM: &[&str] = &["crates/epigraph-cli"];

/// `(member, feature)` pairs that may enable `epigraph-service/llm`: the
/// API's opt-in `genai` feature (`POST /api/v1/analyze/unconstrained`).
const MAY_ENABLE_FEATURE: &[(&str, &str)] = &[("crates/epigraph-api", "genai")];

/// The normal-build dependency tables (dev-dependencies are excluded, see
/// the module doc).
const NORMAL_TABLES: &[&str] = &["dependencies", "build-dependencies"];

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("the workspace root")
}

fn parse(text: &str) -> Value {
    toml::from_str(text).expect("a manifest parses")
}

fn normal_tables(manifest: &Value) -> Vec<(String, &toml::Table)> {
    let mut out = Vec::new();
    for kind in NORMAL_TABLES {
        if let Some(t) = manifest.get(*kind).and_then(Value::as_table) {
            out.push(((*kind).to_string(), t));
        }
    }
    if let Some(targets) = manifest.get("target").and_then(Value::as_table) {
        for (cfg, body) in targets {
            for kind in NORMAL_TABLES {
                if let Some(t) = body.get(*kind).and_then(Value::as_table) {
                    out.push((format!("target.{cfg}.{kind}"), t));
                }
            }
        }
    }
    out
}

/// The package a dependency entry names: its own `package =`, else that of
/// the workspace entry it inherits, else its key.
fn package_of(key: &str, spec: &Value, workspace_deps: &toml::Table) -> String {
    if let Some(p) = spec.get("package").and_then(Value::as_str) {
        return p.to_string();
    }
    if spec.get("workspace").and_then(Value::as_bool) == Some(true) {
        if let Some(p) = workspace_deps
            .get(key)
            .and_then(|w| w.get("package"))
            .and_then(Value::as_str)
        {
            return p.to_string();
        }
    }
    key.to_string()
}

fn workspace_dependencies(root: &Value) -> toml::Table {
    root.get("workspace")
        .and_then(|w| w.get("dependencies"))
        .and_then(Value::as_table)
        .cloned()
        .unwrap_or_default()
}

fn feature_list(manifest: &Value, feature: &str) -> Vec<String> {
    manifest
        .get("features")
        .and_then(|f| f.get(feature))
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// The member's own features reachable from `start` (inclusive).
fn reachable_features(manifest: &Value, start: &str) -> BTreeSet<String> {
    let mut seen = BTreeSet::new();
    let mut stack = vec![start.to_string()];
    while let Some(f) = stack.pop() {
        if !seen.insert(f.clone()) {
            continue;
        }
        for entry in feature_list(manifest, &f) {
            // Only the member's own feature names: `dep:x` and `x/y` reach
            // other crates, not this table.
            if !entry.contains(':') && !entry.contains('/') {
                stack.push(entry);
            }
        }
    }
    seen
}

/// Rule 1: the service's `default` reaches `llm`.
fn service_default_violations(service_manifest: &str) -> Vec<String> {
    let manifest = parse(service_manifest);
    if reachable_features(&manifest, "default").contains("llm") {
        vec![format!(
            "{SERVICE_DIR}: `llm` is reachable from `default`; keep it opt-in (backlog 365f85a4)"
        )]
    } else {
        Vec::new()
    }
}

/// Rules 2 and 3 for one member manifest.
fn member_violations(
    member: &str,
    manifest_text: &str,
    workspace_deps: &toml::Table,
) -> Vec<String> {
    if member == SERVICE_DIR {
        return Vec::new();
    }
    let manifest = parse(manifest_text);
    let mut out = Vec::new();
    let mut service_keys = BTreeSet::new();

    for (table, deps) in normal_tables(&manifest) {
        for (key, spec) in deps {
            if package_of(key, spec, workspace_deps) != SERVICE {
                continue;
            }
            service_keys.insert(key.clone());
            let enables_llm = spec
                .get("features")
                .and_then(Value::as_array)
                .is_some_and(|fs| fs.iter().any(|f| f.as_str() == Some("llm")));
            if enables_llm && !MAY_DEPEND_WITH_LLM.contains(&member) {
                out.push(format!(
                    "{member} [{table}] {key}: enables `{SERVICE}/llm` in a normal dependency; \
                     only {MAY_DEPEND_WITH_LLM:?} may (backlog 365f85a4)"
                ));
            }
        }
    }

    let defaults = reachable_features(&manifest, "default");
    let features = manifest
        .get("features")
        .and_then(Value::as_table)
        .cloned()
        .unwrap_or_default();
    for (feature, entries) in &features {
        let Some(entries) = entries.as_array() else {
            continue;
        };
        let enables = entries.iter().filter_map(Value::as_str).any(|e| {
            service_keys
                .iter()
                .any(|k| e == format!("{k}/llm") || e == format!("{k}?/llm"))
        });
        if !enables {
            continue;
        }
        if !MAY_ENABLE_FEATURE.contains(&(member, feature.as_str())) {
            out.push(format!(
                "{member} [features] {feature}: enables `{SERVICE}/llm`; only \
                 {MAY_ENABLE_FEATURE:?} may (backlog 365f85a4)"
            ));
        } else if defaults.contains(feature) {
            out.push(format!(
                "{member} [features] {feature}: enables `{SERVICE}/llm` and is reachable from \
                 `default`; keep it opt-in (backlog 365f85a4)"
            ));
        }
    }
    out
}

fn members(root: &Value) -> Vec<String> {
    root.get("workspace")
        .and_then(|w| w.get("members"))
        .and_then(Value::as_array)
        .expect("[workspace] members")
        .iter()
        .map(|m| m.as_str().expect("a member path").to_string())
        .collect()
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

#[test]
fn service_llm_stays_opt_in() {
    let root_dir = workspace_root();
    let root = parse(&read(&root_dir.join("Cargo.toml")));
    let workspace_deps = workspace_dependencies(&root);

    let mut violations =
        service_default_violations(&read(&root_dir.join(SERVICE_DIR).join("Cargo.toml")));
    let members = members(&root);
    assert!(
        members.iter().any(|m| m == SERVICE_DIR)
            && members.iter().any(|m| m == "crates/epigraph-mcp"),
        "the member list was read: {members:?}"
    );
    for member in &members {
        let text = read(&root_dir.join(member).join("Cargo.toml"));
        violations.extend(member_violations(member, &text, &workspace_deps));
    }
    assert!(
        violations.is_empty(),
        "`{SERVICE}`'s `llm` feature is no longer opt-in:\n{}",
        violations.join("\n")
    );
}

/// Each way `llm` could leak into a default build is caught, through a key
/// rename too, and the allowed shapes pass.
#[test]
fn each_way_llm_could_leak_is_caught() {
    assert_eq!(
        service_default_violations("[features]\ndefault = [\"llm\"]\nllm = []\n").len(),
        1
    );
    assert_eq!(
        service_default_violations(
            "[features]\ndefault = [\"extras\"]\nextras = [\"llm\"]\nllm = []\n"
        )
        .len(),
        1,
        "through another feature"
    );
    assert!(service_default_violations("[features]\ndefault = []\nllm = []\n").is_empty());

    let ws: toml::Table = toml::from_str(
        "epigraph-service = { path = \"crates/epigraph-service\" }\n\
         svc = { path = \"crates/epigraph-service\", package = \"epigraph-service\" }\n",
    )
    .unwrap();
    let mcp = "crates/epigraph-mcp";
    let api = "crates/epigraph-api";

    assert_eq!(
        member_violations(
            mcp,
            "[dependencies]\nepigraph-service = { workspace = true, features = [\"llm\"] }\n",
            &ws
        )
        .len(),
        1,
        "the MCP crate turning llm on"
    );
    assert_eq!(
        member_violations(
            mcp,
            "[target.'cfg(unix)'.dependencies]\nsvc = { workspace = true, features = [\"llm\"] }\n",
            &ws
        )
        .len(),
        1,
        "a target table and a renamed workspace key"
    );
    assert!(
        member_violations(
            mcp,
            "[dev-dependencies]\nepigraph-service = { workspace = true, features = [\"llm\"] }\n",
            &ws
        )
        .is_empty(),
        "dev-only is allowed"
    );
    assert!(
        member_violations(
            "crates/epigraph-cli",
            "[dependencies]\nepigraph-service = { workspace = true, features = [\"llm\"] }\n",
            &ws
        )
        .is_empty(),
        "the CLI is allowed"
    );

    let api_dep = "[dependencies]\nepigraph-service = { workspace = true, optional = true }\n";
    assert!(
        member_violations(
            api,
            &format!(
                "[features]\ndefault = [\"db\"]\ndb = []\n\
                 genai = [\"db\", \"dep:epigraph-service\", \"epigraph-service/llm\"]\n{api_dep}"
            ),
            &ws
        )
        .is_empty(),
        "today's genai shape is allowed"
    );
    assert_eq!(
        member_violations(
            api,
            &format!("[features]\ndefault = [\"db\"]\ndb = [\"epigraph-service?/llm\"]\n{api_dep}"),
            &ws
        )
        .len(),
        1,
        "a feature not on the allowlist, weak form"
    );
    assert_eq!(
        member_violations(
            api,
            &format!(
                "[features]\ndefault = [\"db\", \"genai\"]\ndb = []\n\
                 genai = [\"epigraph-service/llm\"]\n{api_dep}"
            ),
            &ws
        )
        .len(),
        1,
        "the allowed feature turned on by default"
    );
    assert_eq!(
        member_violations(
            mcp,
            "[features]\nx = [\"svc/llm\"]\n[dependencies]\nsvc = { workspace = true }\n",
            &ws
        )
        .len(),
        1,
        "a renamed key in a feature entry"
    );
}
