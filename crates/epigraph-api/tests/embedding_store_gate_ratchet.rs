//! Every vector the API stores into a column comes from the provider that owns
//! it (backlog 211bd623), and the static shape that keeps it so.
//!
//! `embedding_service_from_env` falls through OpenAI, Jina and a mock.
//! `AppState::embedding_service` is the QUERY accessor: any of the three may
//! rank a search. A path that STORES a vector asks
//! `AppState::storing_embedding_service`, which is `None` for a provider that
//! does not own the column, so a process with no `OPENAI_API_KEY` (a mock or
//! Jina fallback) stores no vector from any request path.
//!
//! Three registers, all exact (a site added OR removed fails, naming the file):
//!
//! 1. [`QUERY_ONLY`]: every call of the ungated `.embedding_service()` in
//!    `src/`, with what it embeds. A new caller must either be a query or ask
//!    `storing_embedding_service()`.
//! 2. [`FIELD_READS`]: the `AppState::embedding_service` FIELD is read only by
//!    the accessors in `state.rs`. The field is `pub` (integration tests read
//!    it), so without this register a route could bypass (1) with
//!    `if let Some(ref svc) = state.embedding_service { .. }`.
//! 3. [`STORES`]: every call of a claim or evidence vector store in `src/`,
//!    with the gate the enclosing function names before the call (or why it
//!    needs none). A store whose function does not name its gate fails.
//!
//! The behavioural proofs are the `Mock`/`OpenAi` arms in
//! `conventions_policies_embed.rs` and `goal_and_method_embedding_provider_gate.rs`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// `(file under src/, calls, what the vector is for)`.
const QUERY_ONLY: &[(&str, usize, &str)] = &[
    (
        "routes/embeddings.rs",
        1,
        "the semantic-search query vector",
    ),
    (
        "routes/experiments.rs",
        2,
        "the similar-claims and method-search query vectors",
    ),
    (
        "routes/mcp_twins.rs",
        1,
        "the recall and recall_with_context query vectors (claims-space provider only)",
    ),
    ("routes/rag.rs", 1, "the RAG retrieval query vector"),
    (
        "routes/search.rs",
        2,
        "the semantic-search and pageable-walk query vectors",
    ),
    (
        "routes/sketch_search.rs",
        1,
        "the image (sketch) query vector, from the multimodal provider",
    ),
    (
        "routes/hypothesis.rs",
        1,
        "the neighbourhood query; the shared create stores the vector only under \
         may_store_embeddings() (checked below)",
    ),
    (
        "routes/workflows.rs",
        2,
        "the search_workflows and find query vectors",
    ),
    (
        "state.rs",
        2,
        "the accessor's own unit test (test_appstate_with_embedding_service)",
    ),
];

/// `(file under src/, reads)` of the `.embedding_service` field (not the
/// accessor call): the setter and the two accessors, all in `state.rs`.
const FIELD_READS: &[(&str, usize)] = &[("state.rs", 3)];

/// A vector store call and the token the enclosing function must contain
/// BEFORE the call (`None`: exempt, with the reason in `why`).
struct Store {
    file: &'static str,
    call: &'static str,
    gate: Option<&'static str>,
    why: &'static str,
}

const STORES: &[Store] = &[
    Store {
        file: "routes/claims.rs",
        call: "store_embedding_if_unsealed(",
        gate: None,
        why: "update_claim stores a CALLER-supplied vector (the backfill script's); \
              no server provider produced it",
    },
    Store {
        file: "routes/versioning.rs",
        call: "store_embedding_if_unsealed(",
        gate: Some("storing_embedding_service()"),
        why: "unmark_duplicate's re-embed of the claim it makes current again",
    },
    Store {
        file: "routes/workflows.rs",
        call: "store_embedding_if_unsealed(",
        gate: Some("may_store_embeddings()"),
        why: "embed_inserted_workflow_claims (every workflow-claim embed), \
              which takes its embedder from its caller",
    },
    Store {
        file: "state.rs",
        call: "store_embedding_if_unsealed(",
        gate: Some("refuse_non_owning_provider()"),
        why: "store_claim_embedding_as",
    },
    Store {
        file: "state.rs",
        call: "EvidenceRepository::store_embedding_as(",
        gate: Some("refuse_non_owning_provider()"),
        why: "store_evidence_embedding_as",
    },
    Store {
        file: "embedding_restore.rs",
        call: "store_embedding_if_unsealed_and_missing(",
        gate: None,
        why: "the embedding_generation job service, registered only when \
              provider.may_restore_claim_embeddings() (jobs_drain.rs, checked below)",
    },
    Store {
        file: "embedding_restore.rs",
        call: "EvidenceRepository::store_restored_embedding(",
        gate: None,
        why: "the evidence_embedding_generation job service, registered in the same block",
    },
];

/// The store calls the register covers, matched as written (each is a
/// distinct token: `store_embedding_if_unsealed(` does not match its
/// `_and_missing(` sibling).
const STORE_CALLS: &[&str] = &[
    "ClaimRepository::store_embedding(",
    // The per-space store: no call site in this crate yet, so a first one fails
    // here until it is registered with the gate that binds its provider to its space.
    "ClaimVectorRepository::store_if_missing(",
    "store_embedding_if_unsealed(",
    "store_embedding_if_unsealed_and_missing(",
    "EvidenceRepository::store_embedding_as(",
    "EvidenceRepository::store_restored_embedding(",
    // Migration 449's per-space store: no call yet, so the first one has to
    // be registered with its gate.
    "EvidenceRepository::store_embedding_in_space_as(",
];

fn src_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read src dir") {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// Every `.rs` file under `src/`, keyed by its path relative to `src/`, with
/// comment-only lines blanked (prose may name an accessor; code may not hide
/// behind prose).
fn sources() -> BTreeMap<String, String> {
    let root = src_dir();
    let mut files = Vec::new();
    rust_files(&root, &mut files);
    files
        .into_iter()
        .map(|path| {
            let rel = path
                .strip_prefix(&root)
                .expect("under src")
                .to_string_lossy()
                .replace('\\', "/");
            let text = std::fs::read_to_string(&path).expect("read source");
            let code: String = text
                .lines()
                .map(|l| {
                    if l.trim_start().starts_with("//") {
                        ""
                    } else {
                        l
                    }
                })
                .collect::<Vec<_>>()
                .join("\n");
            (rel, code)
        })
        .collect()
}

/// `(file, count)` of `needle` across `sources`, files with none omitted.
fn counts(sources: &BTreeMap<String, String>, needle: &str) -> BTreeMap<String, usize> {
    sources
        .iter()
        .map(|(f, t)| (f.clone(), t.matches(needle).count()))
        .filter(|(_, n)| *n > 0)
        .collect()
}

/// `(file, count)` of `.embedding_service` used as a FIELD: the next
/// character is neither `(` (the accessor call) nor an identifier character
/// (`.embedding_service_x`). A line break counts, so a chained
/// `state\n    .embedding_service\n    .as_ref()` is a read.
fn field_reads(sources: &BTreeMap<String, String>) -> BTreeMap<String, usize> {
    const FIELD: &str = ".embedding_service";
    sources
        .iter()
        .map(|(f, t)| {
            let n = t
                .match_indices(FIELD)
                .filter(|(at, _)| {
                    t[at + FIELD.len()..]
                        .chars()
                        .next()
                        .is_none_or(|c| c != '(' && c != '_' && !c.is_alphanumeric())
                })
                .count();
            (f.clone(), n)
        })
        .filter(|(_, n)| *n > 0)
        .collect()
}

/// The text of the function enclosing byte `at`, from its `fn` up to `at`.
fn enclosing_fn(text: &str, at: usize) -> &str {
    let head = &text[..at];
    let start = [head.rfind(" fn "), head.rfind("\nfn ")]
        .into_iter()
        .flatten()
        .max()
        .expect("every store call sits in a function");
    &head[start..]
}

#[test]
fn every_ungated_embedding_service_call_is_a_registered_query() {
    let src = sources();
    let found = counts(&src, ".embedding_service()");
    let registered: BTreeMap<String, usize> = QUERY_ONLY
        .iter()
        .map(|(f, n, _)| ((*f).to_string(), *n))
        .collect();
    assert_eq!(
        found, registered,
        "a write path must take its embedder from storing_embedding_service(), not \
         embedding_service() (backlog 211bd623). A new QUERY use is registered in \
         QUERY_ONLY with what it embeds; a removed one is unregistered."
    );
    // The one registered caller that also writes the column gates the write.
    let hypothesis = &src["routes/hypothesis.rs"];
    assert!(
        hypothesis.contains("may_store_embeddings()"),
        "create_hypothesis must bind its vector into claims.embedding only under \
         may_store_embeddings()"
    );
}

#[test]
fn only_the_accessors_read_the_embedding_service_field() {
    let found = field_reads(&sources());
    let registered: BTreeMap<String, usize> = FIELD_READS
        .iter()
        .map(|(f, n)| ((*f).to_string(), *n))
        .collect();
    assert_eq!(
        found, registered,
        "read the embedder through storing_embedding_service() (a write path) or \
         embedding_service() (a query), never the AppState field, so the registers \
         above see every use (backlog 211bd623)"
    );
}

#[test]
fn every_vector_store_names_its_provider_gate() {
    let src = sources();
    for call in STORE_CALLS {
        let found = counts(&src, call);
        let mut registered: BTreeMap<String, usize> = BTreeMap::new();
        for s in STORES.iter().filter(|s| s.call == *call) {
            *registered.entry(s.file.to_string()).or_default() += 1;
        }
        assert_eq!(
            found, registered,
            "`{call}` call sites changed: register each in STORES with the provider gate \
             its function names (backlog 211bd623)"
        );
    }
    for s in STORES {
        let text = &src[s.file];
        for (at, _) in text.match_indices(s.call) {
            let body = enclosing_fn(text, at);
            match s.gate {
                Some(gate) => assert!(
                    body.contains(gate),
                    "{} ({}): the function storing through `{}` must name `{gate}` before \
                     the call, so a non-owning provider stores nothing",
                    s.file,
                    s.why,
                    s.call
                ),
                None => assert!(!s.why.is_empty(), "{}: an exemption needs a reason", s.file),
            }
        }
    }
    assert!(
        src["jobs_drain.rs"].contains("if provider.may_restore_claim_embeddings()"),
        "the embedding_generation job is registered only for the owning provider"
    );
}
