//! A document's own text is in no log line and no span of its ingest: not its
//! title, its key, its authors, its claims, its labels or its axes, whether the
//! ingest succeeds, wires only in part, or fails in the background. The ids,
//! counts and positions that find the row are. Its own binary because it
//! installs a global subscriber.
//!
//! Every field of the document carries a word that starts with [`MARK`], and
//! every level is captured, each span with the fields it opens with.

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;

use std::io::Write;
use std::sync::{Mutex, Once};
use std::time::Duration;

use epigraph_crypto::AgentSigner;
use epigraph_ingest::document::schema::DocumentExtraction;
use epigraph_mcp::embed::McpEmbedder;
use epigraph_mcp::server::EpiGraphMcpFull;
use epigraph_mcp::tools::ingestion::{do_ingest_document, ingest_document_inline};
use epigraph_mcp::types::IngestDocumentInlineParams;
use serde_json::{json, Value};
use sqlx::PgPool;

const MARK: &str = "zq";

static LINES: Mutex<Vec<u8>> = Mutex::new(Vec::new());

struct Sink;

impl Write for Sink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        LINES.lock().expect("log").extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Capture every line this process logs from here on.
fn capture() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_span_events(tracing_subscriber::fmt::format::FmtSpan::NEW)
            .with_ansi(false)
            .with_writer(|| Sink)
            .init();
    });
}

fn log() -> String {
    String::from_utf8(LINES.lock().expect("log").clone()).expect("utf-8")
}

fn assert_no_document_text(said: &[&str]) {
    let log = log();
    for line in said {
        assert!(log.contains(line), "PREMISE: nothing logged {line:?}");
    }
    let leaks: Vec<&str> = log
        .lines()
        .filter(|l| l.to_lowercase().contains(MARK))
        .collect();
    assert!(leaks.is_empty(), "logged:\n{}", leaks.join("\n"));
}

async fn server(pool: &PgPool) -> EpiGraphMcpFull {
    fixture::papers_default_to_an_open_licence(pool).await;
    let scoped = fixture::scoped_pool(pool).await;
    let embedder = McpEmbedder::new(pool.clone(), None).with_scoped_pool(scoped.clone());
    EpiGraphMcpFull::new(pool.clone(), AgentSigner::generate(), embedder, false)
        .with_scoped_pool(scoped)
}

/// A document whose every text field is marked.
fn document(tag: &str) -> Value {
    json!({
        "source": {
            "title": format!("zqtitle {tag}"),
            "doi": "unknown",
            "external_id": format!("zqexternal-{tag}"),
            "source_type": "Paper",
            "journal": "zqjournal",
            "authors": [
                {"name": "Zqada Zqauthor", "affiliations": ["zqaffiliation"], "roles": ["author"]},
                {"name": "Unknown Author", "affiliations": [], "roles": ["author"]}
            ],
            "metadata": {"note": "zqmetadata"}
        },
        "labels": ["zqlabel"],
        "thesis": format!("zqthesis {tag}"),
        "thesis_derivation": "TopDown",
        "sections": [{
            "title": format!("zqsection {tag}"),
            "paragraphs": [{
                "text": format!("zqparagraph {tag}"),
                "atoms": [format!("zqatom one {tag}"), format!("zqatom two {tag}")],
                "generality": [1, 1],
                "confidence": 0.8,
                "evidence_type": "empirical",
                "methodology": "extraction",
                "instruments_used": ["zqinstrument"],
                "reagents_involved": ["zqreagent"],
                "conditions": ["zqcondition"]
            }]
        }],
        "relationships": [{
            "source_path": "sections/0/paragraphs/0/atoms/0",
            "target_path": "sections/0/paragraphs/0/atoms/1",
            "relationship": "supports",
            "rationale": "zqrationale",
            "strength": 0.8
        }]
    })
}

fn parsed(document: Value) -> DocumentExtraction {
    serde_json::from_value(document).expect("fixture parses")
}

async fn ingest(
    pool: &PgPool,
    server: &EpiGraphMcpFull,
    document: Value,
    choice: epigraph_core::VisibilityChoice,
) -> Value {
    let viewer = fixture::public_viewer(pool).await;
    let answer = do_ingest_document(server, &viewer, &parsed(document), None, choice)
        .await
        .expect("ingest");
    common::first_text(&answer)
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_ingest_logs_none_of_the_documents_text(pool: PgPool) {
    use epigraph_core::VisibilityChoice::{Private, Public};
    let server = server(&pool).await;
    // (the fixture's own statements are not under test)
    capture();
    ingest(&pool, &server, document("plain"), Private).await;
    ingest(&pool, &server, document("plain"), Private).await;

    // No real author, with and without a byline to recover one from.
    let mut nameless = document("nameless");
    nameless["source"]["authors"] = json!([]);
    ingest(&pool, &server, nameless.clone(), Private).await;
    nameless["source"]["external_id"] = "zqexternal-byline".into();
    nameless["source_text"] =
        "zqtitle nameless\n\nZqalice Smith, Zqbob Jones\n\nAbstract: zqabstract.".into();
    ingest(&pool, &server, nameless, Private).await;

    // One axis name over two lists of hypotheses: the second atom's row fails.
    for (tag, second) in [("axis one", "zqmild"), ("axis two", "zqsevere")] {
        let mut axis = document(tag);
        axis["sections"][0]["paragraphs"][0]["axis"] = json!({
            "frame": "zqframe",
            "hypotheses": ["zqnone", second],
            "label": second
        });
        let answer = ingest(&pool, &server, axis, Private).await;
        let failed = if tag == "axis one" { 0 } else { 2 };
        assert_eq!(answer["claims_missing_bba"], failed, "PREMISE: {answer}");
    }

    // Another agent's public claim, which keeps the caller's labels out.
    ingest(&pool, &server, document("shared"), Public).await;
    let other = self::server(&pool).await;
    let mut again = document("shared");
    again["source"]["external_id"] = "zqexternal-other".into();
    ingest(&pool, &other, again, Public).await;

    // A failure whose database error quotes the row in its detail.
    sqlx::raw_sql(
        "CREATE FUNCTION test_refuse_claim() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN \
           RAISE EXCEPTION 'test: claim refused' USING DETAIL = NEW.content; END $$; \
         CREATE TRIGGER test_refuse_claim BEFORE INSERT ON claims \
           FOR EACH ROW EXECUTE FUNCTION test_refuse_claim()",
    )
    .execute(&pool)
    .await
    .expect("test trigger");
    let queued = ingest_document_inline(
        &server,
        &fixture::public_viewer(&pool).await,
        IngestDocumentInlineParams {
            extraction: parsed(document("queued")),
            wait: Some(false),
            visibility: Some("private".to_string()),
            group_id: None,
            workflow_id: None,
            refuse_other_scope_copy: None,
        },
        None,
    )
    .await
    .expect("queued");
    let queued = common::first_text(&queued);
    assert_eq!(queued["status"], "queued", "{queued}");
    assert!(
        server
            .background_tasks()
            .wait_idle(Duration::from_secs(60))
            .await
    );

    let paper = queued["paper_id"].as_str().expect("paper_id");
    assert_no_document_text(&[
        "placeholder DOI treated as absent",
        "dropping placeholder author name",
        "no byline recovered from body",
        "recovered authors from body byline",
        "ds_auto batch skip (axis frame)",
        "labels were NOT added to it",
        "background document ingest failed",
        "test: claim refused",
        paper,
    ]);
}

/// The message of a refusal quotes what it refuses; the log line does not.
#[test]
fn a_refused_input_is_logged_without_its_message() {
    use epigraph_service::errors::{internal_error_logged, invalid_params};
    let refused = invalid_params("source.authors[1] (\"Zqada\"): not two agents").log_text();
    assert!(refused.contains("refused as invalid"), "{refused}");
    assert!(!refused.to_lowercase().contains(MARK), "{refused}");
    assert_eq!(
        internal_error_logged("could not commit", "the cause").log_text(),
        "could not commit: the cause"
    );
}
