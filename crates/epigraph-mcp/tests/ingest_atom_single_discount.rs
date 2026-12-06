//! An ingest atom's methodology weight applies once (backlog 331f7e57).
//!
//! `ingest_document` wires each level-3 atom with a BBA built from the planned
//! confidence `c` and the plan's methodology weight `w_meth` (extraction, 0.75,
//! when the plan names none). The fold then discounts the BBA by the evidence
//! type's calibrated weight, or by the stored `source_strength` when the atom
//! is untyped. The two factors are different and each must apply once:
//!
//! - typed atom:   `Bel = c x w_meth x w_type`
//! - untyped atom: `Bel = c x w_meth` (with `w_meth` in the mass as well it
//!   read `c x w_meth^2`)
//!
//! The test drives the real ingest tool on a fresh database and reads each
//! atom's cached belief, which the batch writer computes through the same fold
//! every later recompute uses.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_crypto::AgentSigner;
use epigraph_engine::calibration::CalibrationConfig;
use epigraph_ingest::document::schema::DocumentExtraction;
use epigraph_mcp::embed::McpEmbedder;
use epigraph_mcp::server::EpiGraphMcpFull;
use epigraph_mcp::tools::ingestion::do_ingest_document;
use sqlx::PgPool;

const CONFIDENCE: f64 = 0.8;
const TYPED_ATOM: &str = "Typed atom carries a testimonial evidence tag";
const UNTYPED_ATOM: &str = "Untyped atom carries no evidence tag at all";

/// Two paragraphs, one atom each, no relationships (an edge BBA would fold
/// into the atoms' beliefs and hide the arithmetic). Neither names a
/// methodology, so both atoms are wired under extraction.
fn fixture_json() -> String {
    format!(
        r#"{{
  "source": {{
    "title": "Single discount on ingest atoms",
    "doi": "10.1234/ingest-atom-single-discount",
    "source_type": "Paper",
    "authors": [{{"name": "Alice Author", "affiliations": [], "roles": ["author"]}}]
  }},
  "thesis": "Ingest atoms are discounted once",
  "thesis_derivation": "TopDown",
  "sections": [{{
    "title": "Body",
    "paragraphs": [
      {{
        "text": "{TYPED_ATOM}.",
        "atoms": ["{TYPED_ATOM}"],
        "generality": [3],
        "confidence": {CONFIDENCE},
        "evidence_type": "testimonial"
      }},
      {{
        "text": "{UNTYPED_ATOM}.",
        "atoms": ["{UNTYPED_ATOM}"],
        "generality": [3],
        "confidence": {CONFIDENCE}
      }}
    ]
  }}],
  "relationships": []
}}"#
    )
}

async fn make_server(pool: PgPool) -> EpiGraphMcpFull {
    fixture::papers_default_to_an_open_licence(&pool).await;
    let scoped = fixture::scoped_pool(&pool).await;
    let signer = AgentSigner::generate();
    let embedder = McpEmbedder::new(pool.clone(), None).with_scoped_pool(scoped.clone());
    EpiGraphMcpFull::new(pool, signer, embedder, false).with_scoped_pool(scoped)
}

async fn atom_belief(pool: &PgPool, content: &str) -> f64 {
    sqlx::query_scalar::<_, Option<f64>>("SELECT belief FROM claims WHERE content = $1")
        .bind(content)
        .fetch_one(pool)
        .await
        .expect("atom row")
        .expect("the ingest batch writer cached the atom's belief")
}

#[sqlx::test(migrations = "../../migrations")]
async fn ingest_atoms_apply_the_methodology_weight_once(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = make_server(pool.clone()).await;
    let extraction: DocumentExtraction =
        serde_json::from_str(&fixture_json()).expect("fixture parses");

    do_ingest_document(
        &server,
        &viewer,
        &extraction,
        None,
        epigraph_core::VisibilityChoice::Public,
    )
    .await
    .expect("ingest_document succeeds");

    let w_meth = epigraph_core::Methodology::Extraction.weight_modifier();
    let w_type = CalibrationConfig::cached().get_evidence_type_weight("testimonial");
    // Both factors below 1, or a second application would be invisible.
    assert!(
        w_meth < 0.99 && w_type < 0.99,
        "w_meth {w_meth}, w_type {w_type}"
    );

    let typed = atom_belief(&pool, TYPED_ATOM).await;
    let expected_typed = CONFIDENCE * w_meth * w_type;
    assert!(
        (typed - expected_typed).abs() < 1e-9,
        "typed atom must read Bel = c x w_meth x w_type = {expected_typed}; got {typed} \
         (c x w_type = {} drops the methodology factor)",
        CONFIDENCE * w_type
    );

    let untyped = atom_belief(&pool, UNTYPED_ATOM).await;
    let expected_untyped = CONFIDENCE * w_meth;
    assert!(
        (untyped - expected_untyped).abs() < 1e-9,
        "untyped atom must read Bel = c x w_meth = {expected_untyped}; got {untyped} \
         (c x w_meth^2 = {} is the double discount)",
        CONFIDENCE * w_meth * w_meth
    );
}
