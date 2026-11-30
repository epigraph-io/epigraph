//! The LLM client factory and its built-in providers moved into the service
//! crate (backlog 365f85a4) are DEFINED there and nowhere else: the HTTP API's
//! `genai` route and the operator CLI both reach them through
//! `epigraph_service::llm` (the CLI re-exports it at its old
//! `enrichment::llm_client` path).
//!
//! A second definition in a front end is how the copies would drift, and how
//! the API would end up depending on the CLI again for the factory: the edge
//! this move removed. This scan fails on a `fn` or `struct` of these names
//! under any workspace crate's `src/` other than the service crate's
//! `src/llm.rs`.

use std::path::{Path, PathBuf};

/// The items only `crates/epigraph-service/src/llm.rs` may define, as the
/// `fn <name>` / `struct <name>` text that defines them.
const SERVICE_ONLY: &[&str] = &[
    "fn create_llm_client",
    "fn build_anthropic_from_env",
    "fn register_builtin_llm_providers",
    "struct AnthropicClient",
    "struct MockLlmClient",
    "struct FixtureLlmClient",
];

fn crates_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/")
        .to_path_buf()
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// Each definition of a [`SERVICE_ONLY`] item in `text`.
fn definitions(text: &str) -> Vec<&'static str> {
    let mut found = Vec::new();
    for needle in SERVICE_ONLY {
        for (at, _) in text.match_indices(needle) {
            // `struct MockLlmClient` must not also count a longer name
            // (`struct MockLlmClientBuilder`), nor `fn create_llm_client` a
            // `fn create_llm_client_for`.
            let next = text[at + needle.len()..].chars().next();
            if next.is_some_and(|c| !(c.is_alphanumeric() || c == '_')) {
                found.push(*needle);
            }
        }
    }
    found
}

#[test]
fn the_service_crate_holds_the_only_llm_factory_definitions() {
    let root = crates_root();
    let mut files = Vec::new();
    for krate in std::fs::read_dir(&root).expect("read crates/") {
        rust_files(&krate.expect("crate dir").path().join("src"), &mut files);
    }
    assert!(files.len() > 200, "the scan saw only {} files", files.len());

    let home = root.join("epigraph-service/src/llm.rs");
    let mut at_home = Vec::new();
    let mut elsewhere = Vec::new();
    for file in &files {
        let text = std::fs::read_to_string(file).expect("read source");
        for item in definitions(&text) {
            if *file == home {
                at_home.push(item);
            } else {
                elsewhere.push(format!("{}: {item}", file.display()));
            }
        }
    }
    at_home.sort_unstable();
    let mut expected = SERVICE_ONLY.to_vec();
    expected.sort_unstable();
    assert_eq!(
        at_home, expected,
        "epigraph-service/src/llm.rs defines each of these exactly once"
    );
    assert!(
        elsewhere.is_empty(),
        "a second definition outside the service crate (re-export \
         epigraph_service::llm instead):\n{}",
        elsewhere.join("\n")
    );
}

#[test]
fn the_definition_scan_matches_whole_names_only() {
    assert_eq!(
        definitions("pub fn create_llm_client(provider: &str)"),
        vec!["fn create_llm_client"]
    );
    assert_eq!(
        definitions("pub struct MockLlmClient {"),
        vec!["struct MockLlmClient"]
    );
    assert!(definitions("pub struct MockLlmClientBuilder {").is_empty());
    assert!(definitions("let c = create_llm_client(\"mock\");").is_empty());
}
