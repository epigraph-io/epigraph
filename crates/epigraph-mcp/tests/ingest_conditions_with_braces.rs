//! Backlog f669973f: a paragraph `conditions` string carrying `{` or `}`
//! (set notation such as `{0,1}`) was reported to make
//! `ingest_document_inline` fail with a bare internal error.
//!
//! Driven through the real MCP handler from raw tool arguments, with the
//! extraction as a JSON object and as a JSON string (the two arms of the
//! extraction deserializer), with and without `source_text`, and with braces
//! in the conditions, the atoms and the paragraph text. Each must ingest. The
//! streamable-HTTP transport in front of the handler is not covered here.

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;

use common::build_scoped_test_server;
use epigraph_mcp::tools::ingestion::ingest_document_inline;
use epigraph_mcp::types::IngestDocumentInlineParams;
use sqlx::PgPool;

const PARAGRAPH: &str =
    "The bit string x takes values in {0,1}^n, and the decoder maps it onto {a, b}.";

fn extraction(tag: &str, with_source_text: bool) -> serde_json::Value {
    let mut e = serde_json::json!({
        "source": {
            "title": format!("f669973f braces {tag}"),
            "doi": format!("10.9999/f669973f-{tag}"),
            "source_type": "Paper",
            "authors": [{"name": "Alice Author", "affiliations": [], "roles": ["author"]}]
        },
        "thesis": format!("f669973f braces {tag}: inputs range over {{0,1}}."),
        "thesis_derivation": "TopDown",
        "sections": [{
            "title": "Setup",
            "paragraphs": [{
                "text": PARAGRAPH,
                "atoms": [
                    format!("f669973f {tag}: the bit string x takes values in {{0,1}}^n."),
                    format!("f669973f {tag}: the decoder maps x onto {{a, b}}.")
                ],
                "generality": [1, 1],
                "confidence": 0.8,
                "conditions": ["x in {0,1}^n", "}{", "{", "}", "{{nested}}", "${not_a_var}"],
                "instruments_used": ["{probe}"],
                "reagents_involved": ["{}"]
            }]
        }],
        "relationships": []
    });
    if with_source_text {
        e["source_text"] = serde_json::json!(format!("Setup\n\n{PARAGRAPH}\n"));
    }
    e
}

async fn ingest(
    pool: &PgPool,
    server: &epigraph_mcp::EpiGraphMcpFull,
    raw: serde_json::Value,
    what: &str,
) {
    let viewer = fixture::public_viewer(pool).await;
    let params: IngestDocumentInlineParams =
        serde_json::from_value(raw).unwrap_or_else(|e| panic!("{what}: params parse: {e}"));
    let result = ingest_document_inline(server, &viewer, params, None)
        .await
        .unwrap_or_else(|e| panic!("{what}: braces in conditions must ingest: {e:?}"));
    let body = common::first_text(&result);
    assert_eq!(body["claims_ingested"], 5, "{what}: {body}");
}

#[sqlx::test(migrations = "../../migrations")]
async fn braces_in_conditions_atoms_and_text_ingest_on_every_argument_shape(pool: PgPool) {
    // Migration 365: a public ingest needs a licence that permits retention.
    fixture::papers_default_to_an_open_licence(&pool).await;
    let server = build_scoped_test_server(pool.clone(), fixture::scoped_pool(&pool).await);

    for (tag, with_source_text) in [("tier2", false), ("tier1", true)] {
        // The extraction as a JSON object.
        ingest(
            &pool,
            &server,
            serde_json::json!({
                "extraction": extraction(&format!("{tag}-object"), with_source_text),
                "visibility": "public"
            }),
            &format!("{tag} object"),
        )
        .await;
        // The extraction as a JSON string, as some clients send it.
        ingest(
            &pool,
            &server,
            serde_json::json!({
                "extraction": extraction(&format!("{tag}-string"), with_source_text).to_string(),
                "visibility": "public"
            }),
            &format!("{tag} string"),
        )
        .await;
    }
}
