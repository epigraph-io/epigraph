//! `ingest_document` reads `file_path` on stdio only (backlog 9af5525b).
//!
//! Over HTTP the call is refused before the path is looked at: whatever the
//! path names, the answer is the same one, it points at
//! `ingest_document_inline`, and nothing is written. The same file on stdio
//! still ingests.

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;

use epigraph_mcp::tools::ingestion::ingest_document;
use epigraph_mcp::types::IngestDocumentParams;
use sqlx::PgPool;
use uuid::Uuid;

const DOI: &str = "10.9999/stdio-only";

/// A file removed on drop.
struct TempFile(std::path::PathBuf);

impl TempFile {
    fn write(dir: &std::path::Path, text: &str) -> Self {
        let path = dir.join(format!("stdio-only-{}.json", Uuid::new_v4()));
        std::fs::write(&path, text).expect("write fixture");
        Self(path)
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn params(path: &std::path::Path) -> IngestDocumentParams {
    IngestDocumentParams {
        file_path: path.display().to_string(),
        wait: Some(true),
        visibility: Some("public".to_string()),
        group_id: None,
        workflow_id: None,
        refuse_other_scope_copy: None,
    }
}

async fn papers(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM papers WHERE doi = $1")
        .bind(DOI)
        .fetch_one(pool)
        .await
        .expect("count papers")
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_file_path_is_refused_over_http_with_one_answer_and_read_on_stdio(pool: PgPool) {
    fixture::papers_default_to_an_open_licence(&pool).await;
    let scoped = fixture::scoped_pool(&pool).await;
    let server = common::build_scoped_test_server(pool.clone(), scoped);
    let (_caller, token, caller_viewer) = common::seed_caller(&pool, &["claims:write"]).await;

    let cwd = std::env::current_dir().expect("current dir");
    let extraction = serde_json::json!({
        "source": {
            "title": "Stdio only",
            "doi": DOI,
            "source_type": "Paper",
            "authors": [{"name": "Alice Author", "affiliations": [], "roles": ["author"]}]
        },
        "thesis": "The stdio-only thesis.",
        "thesis_derivation": "TopDown",
        "sections": [{
            "title": "S",
            "paragraphs": [{
                "text": "The stdio-only paragraph.",
                "atoms": ["The stdio-only alarm rang at noon."],
                "generality": [1],
                "confidence": 0.9
            }]
        }],
        "relationships": []
    })
    .to_string();
    let valid = TempFile::write(&cwd, &extraction);
    let not_json = TempFile::write(&cwd, "not json");
    let outside = TempFile::write(&std::env::temp_dir(), &extraction);
    let missing = cwd.join(format!("stdio-only-missing-{}.json", Uuid::new_v4()));

    let mut answers = Vec::new();
    for (arm, path) in [
        ("a valid extraction", valid.0.as_path()),
        ("a file that is not an extraction", not_json.0.as_path()),
        ("a file outside the working directory", outside.0.as_path()),
        ("no file", missing.as_path()),
    ] {
        let e = ingest_document(&server, &caller_viewer, params(path), Some(&token))
            .await
            .err()
            .unwrap_or_else(|| panic!("{arm}: an HTTP call must be refused"));
        assert!(
            e.message.contains("ingest_document_inline"),
            "{arm}: the refusal names the tool to use: {}",
            e.message
        );
        answers.push((arm, e));
    }
    for (arm, e) in &answers[1..] {
        assert_eq!(e, &answers[0].1, "{arm}: the answer depends on the path");
    }
    assert_eq!(papers(&pool).await, 0, "a refused call writes nothing");

    // The same file, on stdio.
    let viewer = fixture::public_viewer(&pool).await;
    ingest_document(&server, &viewer, params(&valid.0), None)
        .await
        .expect("stdio still ingests the file");
    assert_eq!(papers(&pool).await, 1);
}
