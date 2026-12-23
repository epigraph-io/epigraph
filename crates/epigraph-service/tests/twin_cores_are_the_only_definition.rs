//! The cores the MCP read tools and their HTTP twins share (`epigraph-api`'s
//! `routes::mcp_twins`) are DEFINED in the service crate and nowhere else
//! (backlog 22c9321e, 36c354e5). The MCP crate re-exports them under their
//! old paths, and the HTTP twins call them through `epigraph_service`, so the
//! API reaches none of them through the MCP crate.
//!
//! A second definition in a front end is how the two surfaces would drift
//! apart again: the twins exist so that a tool and its route give the same
//! answer from one implementation. This scan fails on any `fn` of these names
//! under any workspace crate's `src/` other than its home file, and on any
//! reference from the twins' route file to the MCP crate.

use std::path::{Path, PathBuf};

/// Each function, and the one service-crate file that may define it.
const INGEST: &[(&str, &str)] = &[
    ("structure_source_extraction", "ingest.rs"),
    ("structured_doc_to_extraction", "ingest.rs"),
    ("refuse_placeholder_document_key", "ingest.rs"),
    ("check_already_ingested_on", "ingest.rs"),
    ("paper_already_ingested_on", "ingest.rs"),
];

/// As [`INGEST`], for the document-ingest request (backlog fff61b9e) that MCP
/// `ingest_document_inline` / `POST /api/v1/ingest/document` and
/// `ingest_document_spine` / `POST /api/v1/ingest/document/spine` run.
const INGEST_REQUEST: &[(&str, &str)] = &[
    ("prepare_ingest", "ingest_request.rs"),
    ("ingest_document_spine_request", "ingest_request.rs"),
    ("queued_response", "ingest_request.rs"),
    ("extraction_atomicity", "ingest_request.rs"),
    ("preflight_workflow", "ingest_request.rs"),
];

/// As [`INGEST`], for the claim reads and the alternative-set suggestions.
const CLAIMS_READ_AND_ALTERNATIVE_SETS: &[(&str, &str)] = &[
    ("undecomposed_claims_page", "claims_read.rs"),
    ("verify_claim_report", "claims_read.rs"),
    ("bind_signature", "key_binding.rs"),
    ("suggest_alternative_sets_on", "alternative_sets.rs"),
    ("scan_suggestions", "alternative_sets.rs"),
];

/// As [`INGEST`], for the `recall` core (backlog 6c79d2df): the pipeline
/// after the query embedding, its scope filters and post-passes, and the
/// audit write both MCP recall surfaces and the HTTP route share.
const RECALL: &[(&str, &str)] = &[
    ("recall_post_embed", "recall.rs"),
    ("parse_agent_filter", "recall.rs"),
    ("refuse_unscoped_theme_route", "recall.rs"),
    ("fuse_theme_leg", "recall.rs"),
    ("shifted_pairs_degrading", "recall.rs"),
    ("derank_below_successors", "recall.rs"),
    ("merge_historical", "recall.rs"),
    ("cap_historical", "recall.rs"),
    ("retention_diagnostics", "recall.rs"),
    ("split_epistemic", "recall.rs"),
    ("greedy_diversity_keep", "recall.rs"),
    ("recall_audit_owner_group", "recall.rs"),
    ("write_recall_audit", "recall.rs"),
];

/// As [`INGEST`], for the `recall_with_context` core (backlog e4437f4d): the
/// pipeline after the query embedding that MCP `recall_with_context`,
/// `claim_context` and `POST /api/v1/recall/context` share, with its context
/// fetch and neighbour assembly. `fetch_batched_context` is not listed: the
/// MCP crate's `__test_only` module keeps a same-named wrapper that acquires
/// a connection and calls this one, so its integration tests read unchanged.
const RECALL_CONTEXT: &[(&str, &str)] = &[
    ("recall_with_context_post_embed", "recall_context.rs"),
    ("recall_with_context_core", "recall_context.rs"),
    ("resolve_centroid_dim", "recall_context.rs"),
    ("compute_corpus_scope", "recall_context.rs"),
    ("spawn_recall_audit", "recall_context.rs"),
    ("apply_graph_expansion", "recall_context.rs"),
    ("group_hits_by_parent", "recall_context.rs"),
    ("neighbor_path_priority", "recall_context.rs"),
    ("assemble_neighbor_paragraphs", "recall_context.rs"),
];

/// As [`INGEST`], for the identifier resolution cores (backlog 16f30831, K9):
/// MCP `resolve_external_id` / `GET /api/v1/resolve/external` and
/// `resolve_claim_id_prefix` / `GET /api/v1/resolve/prefix`.
const IDENTIFIERS: &[(&str, &str)] = &[
    ("resolve_external_id_on", "identifiers.rs"),
    ("resolve_id_prefix_on", "identifiers.rs"),
];

/// As [`INGEST`], for the embedder (backlog 30133ca8): the MCP server and the
/// `ingest-document` CLI build the one in `epigraph_service::embed`. Its
/// declared store path is the only store it has, so a second definition would
/// be a second place an unstamped store could come back.
const EMBEDDER: &[(&str, &str)] = &[
    ("model_for_dim", "embed.rs"),
    ("key_disabled", "embed.rs"),
    ("store_vector", "embed.rs"),
    ("generate_at_dim", "embed.rs"),
];

/// The HTTP twins of the MCP read tools.
const TWINS: &str = "epigraph-api/src/routes/mcp_twins.rs";

/// The HTTP twins of the MCP write tools, and the host their cores run on.
const WRITE_TWINS: &[&str] = &[
    "epigraph-api/src/routes/mcp_write_twins.rs",
    "epigraph-api/src/mcp_write_host.rs",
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

/// Each `fn <name>` definition in `text` of a name in `names`.
fn definitions(text: &str, names: &[(&'static str, &'static str)]) -> Vec<&'static str> {
    let mut found = Vec::new();
    for (name, _) in names {
        let needle = format!("fn {name}");
        for (at, _) in text.match_indices(&needle) {
            let next = text[at + needle.len()..].chars().next();
            if next.is_some_and(|c| c == '(' || c == '<' || c.is_whitespace()) {
                found.push(*name);
            }
        }
    }
    found
}

/// Every definition of a name in `names` that is not in its home file, and
/// every name whose home file does not define it exactly once.
fn misplaced(names: &[(&'static str, &'static str)]) -> Vec<String> {
    let root = crates_root();
    let mut files = Vec::new();
    for krate in std::fs::read_dir(&root).expect("read crates/") {
        rust_files(&krate.expect("crate dir").path().join("src"), &mut files);
    }
    assert!(files.len() > 200, "the scan saw only {} files", files.len());

    let service = root.join("epigraph-service/src");
    let mut problems = Vec::new();
    let mut at_home: Vec<&str> = Vec::new();
    for file in &files {
        let text = std::fs::read_to_string(file).expect("read source");
        for name in definitions(&text, names) {
            let home = names
                .iter()
                .find(|(n, _)| *n == name)
                .map(|(_, h)| service.join(h))
                .expect("a listed name");
            if *file == home {
                at_home.push(name);
            } else {
                problems.push(format!(
                    "{}: fn {name} (its one home is {}; re-export it instead)",
                    file.display(),
                    home.display()
                ));
            }
        }
    }
    for (name, home) in names {
        let n = at_home.iter().filter(|h| *h == name).count();
        if n != 1 {
            problems.push(format!(
                "epigraph-service/src/{home} defines fn {name} {n} time(s), not once"
            ));
        }
    }
    problems
}

fn twins_source() -> String {
    std::fs::read_to_string(crates_root().join(TWINS)).expect("read the twins' route file")
}

/// Backlog 22c9321e: the ingest twins' cores live in `epigraph_service::ingest`,
/// and the twins' route file reaches no ingest code through the MCP crate.
#[test]
fn the_ingest_twin_cores_live_in_the_service_crate() {
    let problems = misplaced(INGEST);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    assert!(
        !twins_source().contains(concat!("epigraph", "_mcp::tools::ingestion")),
        "{TWINS} still calls the MCP crate's ingestion module"
    );
}

/// Backlog fff61b9e: the ingest request the write twins share with the MCP
/// tools lives in `epigraph_service::ingest`, and the twins reach nothing
/// through the MCP crate.
#[test]
fn the_ingest_request_core_lives_in_the_service_crate() {
    let problems = misplaced(INGEST_REQUEST);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    for file in WRITE_TWINS {
        let text = std::fs::read_to_string(crates_root().join(file)).expect("read a write twin");
        assert!(
            !text.contains(concat!("epigraph", "_mcp")),
            "{file} names the MCP crate"
        );
    }
}

/// Backlog 36c354e5: the claim-read and alternative-set twins' cores live in
/// `epigraph_service::{claims_read, alternative_sets}` (with the signature
/// binder `verify_claim_report` runs, `epigraph_service::key_binding`), and
/// the twins' route file names the MCP crate nowhere, prose included.
#[test]
fn the_claims_read_and_alternative_set_twin_cores_live_in_the_service_crate() {
    let problems = misplaced(CLAIMS_READ_AND_ALTERNATIVE_SETS);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    let twins = twins_source();
    let mentions: Vec<(usize, &str)> = twins
        .lines()
        .enumerate()
        .filter(|(_, l)| l.contains(concat!("epigraph", "_mcp")))
        .map(|(i, l)| (i + 1, l))
        .collect();
    assert!(
        mentions.is_empty(),
        "{TWINS} names the MCP crate:\n{mentions:?}"
    );
}

/// Backlog 6c79d2df: the `recall` core lives in `epigraph_service::recall`.
/// The MCP tool embeds the query and calls it; it defines none of it.
#[test]
fn the_recall_core_lives_in_the_service_crate() {
    let problems = misplaced(RECALL);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

/// Backlog e4437f4d: the `recall_with_context` core lives in
/// `epigraph_service::recall_context`. The MCP tools embed the query (or take
/// the claim's own embedding) and call it; they define none of it.
#[test]
fn the_recall_with_context_core_lives_in_the_service_crate() {
    let problems = misplaced(RECALL_CONTEXT);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

/// Backlog 16f30831: the identifier resolution cores live in
/// `epigraph_service::identifiers`. The MCP tools and the REST twins open the
/// caller's read and call them; they define none of it.
#[test]
fn the_identifier_resolution_cores_live_in_the_service_crate() {
    let problems = misplaced(IDENTIFIERS);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

/// Backlog 30133ca8: the embedder lives in `epigraph_service::embed`; the MCP
/// crate re-exports the module under its old path.
#[test]
fn the_embedder_lives_in_the_service_crate() {
    let problems = misplaced(EMBEDDER);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

#[test]
fn the_definition_scan_reads_only_definitions() {
    assert_eq!(
        definitions("pub async fn check_already_ingested_on(\n", INGEST),
        vec!["check_already_ingested_on"]
    );
    assert_eq!(
        definitions(
            "pub async fn verify_claim_report<'c>(",
            CLAIMS_READ_AND_ALTERNATIVE_SETS
        ),
        vec!["verify_claim_report"]
    );
    assert!(definitions("check_already_ingested_on(&mut read, v, p)", INGEST).is_empty());
    assert!(definitions("fn scan_suggestions_v2(", CLAIMS_READ_AND_ALTERNATIVE_SETS).is_empty());
}
