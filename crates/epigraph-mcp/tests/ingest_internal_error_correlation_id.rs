//! Backlog f669973f: an ingest that fails with an internal error used to
//! answer only "internal error; the detail is in the server log", so a caller
//! had nothing to quote and an operator could not find the cause among the
//! log's other internal errors.
//!
//! The contract pinned here: an INTERNAL error from a document ingest walk
//! carries a fresh correlation id, in its message and as
//! `data.correlation_id`, and the server log line holding the redacted cause
//! carries the same id, on the production log subscriber at `RUST_LOG=warn`.
//! The cause itself still never reaches the caller.
//!
//! The walk is made to fail by a trigger that raises an uncoded exception when
//! the walk inserts its `papers` row (the handler's preflight only reads it).

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;

use std::io::Write;
use std::sync::{Arc, Mutex};

use common::build_scoped_test_server;
use epigraph_mcp::errors::{invalid_params, with_correlation_id, McpError, INTERNAL_ERROR_MESSAGE};
use epigraph_mcp::tools::ingestion::ingest_document_inline;
use epigraph_mcp::types::IngestDocumentInlineParams;
use rmcp::model::ErrorCode;
use sqlx::PgPool;

const CAUSE: &str = "synthetic walk failure f669973f";

/// A `MakeWriter` that appends every log line to one shared buffer.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Captured {
    type Writer = Captured;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

impl Captured {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

/// The id the error names, read from `data.correlation_id`, after checking
/// the message names the same one.
fn correlation_id(err: &McpError) -> String {
    let id = err
        .data
        .as_ref()
        .and_then(|d| d.get("correlation_id"))
        .and_then(|v| v.as_str())
        .unwrap_or_else(|| panic!("data.correlation_id: {err:?}"))
        .to_string();
    assert!(uuid::Uuid::parse_str(&id).is_ok(), "the id is a UUID: {id}");
    assert!(
        err.message.contains(&id),
        "the message names the id the caller can quote: {}",
        err.message
    );
    id
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_ingest_internal_error_carries_a_correlation_id_the_log_line_shares(pool: PgPool) {
    fixture::papers_default_to_an_open_licence(&pool).await;
    sqlx::query(&format!(
        "CREATE FUNCTION f669973f_boom() RETURNS trigger LANGUAGE plpgsql AS \
         $$ BEGIN RAISE EXCEPTION '{CAUSE}'; END $$"
    ))
    .execute(&pool)
    .await
    .expect("trigger function");
    sqlx::query(
        "CREATE TRIGGER f669973f_boom BEFORE INSERT ON papers \
         FOR EACH ROW EXECUTE FUNCTION f669973f_boom()",
    )
    .execute(&pool)
    .await
    .expect("trigger");

    let server = build_scoped_test_server(pool.clone(), fixture::scoped_pool(&pool).await);
    let viewer = fixture::public_viewer(&pool).await;
    let params: IngestDocumentInlineParams = serde_json::from_value(serde_json::json!({
        "visibility": "public",
        "extraction": {
            "source": {
                "title": "f669973f correlation",
                "doi": "10.9999/f669973f-correlation",
                "source_type": "Paper",
                "authors": []
            },
            "thesis": "f669973f correlation: the thesis.",
            "thesis_derivation": "TopDown",
            "sections": [{
                "title": "Body",
                "paragraphs": [{
                    "text": "f669973f correlation: the paragraph.",
                    "atoms": ["f669973f correlation: the atom."],
                    "generality": [1],
                    "confidence": 0.8
                }]
            }],
            "relationships": []
        }
    }))
    .expect("params");

    let sink = Captured::default();
    let err = {
        let _guard = tracing::subscriber::set_default(epigraph_mcp::log_filter::subscriber(
            Some("warn"),
            false,
            sink.clone(),
        ));
        ingest_document_inline(&server, &viewer, params, None)
            .await
            .expect_err("the walk fails on the papers insert")
    };

    assert_eq!(err.code, ErrorCode::INTERNAL_ERROR, "{err:?}");
    assert!(
        err.message.starts_with(INTERNAL_ERROR_MESSAGE),
        "still the redacted internal error: {}",
        err.message
    );
    assert!(
        !err.message.contains(CAUSE),
        "the cause stays server-side: {}",
        err.message
    );
    let id = correlation_id(&err);

    let log = sink.text();
    let line = log
        .lines()
        .find(|l| l.contains(CAUSE))
        .unwrap_or_else(|| panic!("the cause is logged:\n{log}"));
    assert!(
        line.contains(&id),
        "the cause's log line carries the caller's correlation id {id}:\n{line}"
    );
}

/// Only an INTERNAL error is annotated: a caller error is the caller's to
/// fix and is returned exactly as written. Each call gets its own id.
#[tokio::test]
async fn only_internal_errors_get_an_id_and_each_call_its_own() {
    let refusal = with_correlation_id("ingest_document", async {
        Err::<(), _>(invalid_params("relationships[0].source_path \"x\""))
    })
    .await
    .expect_err("passes the error through");
    assert_eq!(refusal.code, ErrorCode::INVALID_PARAMS);
    assert_eq!(refusal.message, "relationships[0].source_path \"x\"");
    assert_eq!(
        refusal.data,
        invalid_params("relationships[0].source_path \"x\"").data,
        "the caller error's data is returned as built, with no id: {refusal:?}"
    );

    let fault = || {
        with_correlation_id("ingest_document", async {
            Err::<(), _>(epigraph_mcp::errors::internal_error("driver text"))
        })
    };
    let a = correlation_id(&fault().await.expect_err("internal"));
    let b = correlation_id(&fault().await.expect_err("internal"));
    assert_ne!(a, b, "a fresh id per call");

    let ok = with_correlation_id("ingest_document", async { Ok::<_, McpError>(7) })
        .await
        .expect("an Ok passes through");
    assert_eq!(ok, 7);
}
