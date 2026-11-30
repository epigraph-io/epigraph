//! Backlog 8709d128: the document ingest writers must not republish verbatim
//! source passages in `evidence.raw_content` unless the source's recorded
//! licence (`papers.licence`, migration 226) permits it.
//!
//! Each test drives the PRODUCTION writer (`do_ingest_document` or
//! `do_ingest_document_spine`) against a freshly migrated database and reads
//! the evidence rows it wrote. Before the fix both writers stored
//! `Source: <title> (DOI: <doi>). Passage: '<paragraph text>'` for every new
//! claim, whatever the source's licence.
//!
//! Since migration 365 a public ingest of a paper whose licence does not
//! permit retention is refused whole (its paragraph claims would republish
//! the paragraph), so the tests of such a paper's evidence ingest privately
//! (`ingest_privately`); the open-licence tests still ingest publicly.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_crypto::{AgentSigner, ContentHasher};
use epigraph_db::PaperRepository;
use epigraph_ingest::document::schema::DocumentExtraction;
use epigraph_mcp::embed::McpEmbedder;
use epigraph_mcp::server::EpiGraphMcpFull;
use epigraph_mcp::tools::ingestion::{do_ingest_document, do_ingest_document_spine};
use sqlx::PgPool;

const PARAGRAPH: &str =
    "Publisher prose that the evidence table must not republish wholesale, verbatim";

fn extraction(title: &str, doi: &str) -> DocumentExtraction {
    let json = serde_json::json!({
        "source": {
            "title": title,
            "doi": doi,
            "source_type": "Paper",
            "authors": [{"name": "Rita Retention", "affiliations": [], "roles": ["author"]}]
        },
        "thesis": "Evidence keeps a citation, a locator and a hash",
        "thesis_derivation": "TopDown",
        "sections": [{
            "title": "Results",
            "paragraphs": [{
                "text": PARAGRAPH,
                "span": {"start": 40, "end": 118},
                "atoms": ["Evidence rows carry a passage hash"],
                "generality": [2],
                "confidence": 0.7
            }]
        }],
        "relationships": []
    });
    serde_json::from_value(json).expect("fixture parses")
}

async fn make_server(pool: PgPool) -> EpiGraphMcpFull {
    let scoped = fixture::scoped_pool(&pool).await;
    let signer = AgentSigner::generate();
    let embedder = McpEmbedder::new(pool.clone(), None).with_scoped_pool(scoped.clone());
    EpiGraphMcpFull::new(pool, signer, embedder, false).with_scoped_pool(scoped)
}

/// Record a licence on the paper row before ingest, the way an operator does:
/// through the audited maintenance definer (migration 255), on a session that
/// is the maintenance role. The application role cannot write the column.
async fn set_licence(pool: &PgPool, doi: &str, title: &str, licence: &str) {
    set_licence_in(
        pool,
        doi,
        title,
        licence,
        epigraph_core::TenancyDecl::instance_wide(),
    )
    .await;
}

/// [`set_licence`] on the paper row of the scope `decl` names.
async fn set_licence_in(
    pool: &PgPool,
    doi: &str,
    title: &str,
    licence: &str,
    decl: epigraph_core::TenancyDecl,
) {
    let paper_id = PaperRepository::get_or_create(
        &mut pool.acquire().await.expect("acquire"),
        doi,
        Some(title),
        None,
        decl,
    )
    .await
    .expect("paper row");
    let licence = licence.to_string();
    fixture::as_role(pool, "epigraph_maintenance", |mut conn| async move {
        sqlx::query("SELECT epigraph_set_paper_licence($1, $2, 'test fixture')")
            .bind(paper_id)
            .bind(&licence)
            .execute(&mut *conn)
            .await
            .expect("set licence through the operator definer");
        (conn, ())
    })
    .await;
}

/// Since migration 365 a PUBLIC ingest of a paper whose licence does not
/// permit retention is refused whole (`LIC05`): its paragraph claims would
/// republish the paragraph. What such a paper's evidence keeps is pinned on a
/// PRIVATE ingest, as a seeded agent into its own group, with `licence`
/// recorded first on that group's paper row (the scope the walk finds).
async fn ingest_privately(
    pool: &PgPool,
    title: &str,
    doi: &str,
    licence: Option<&str>,
    spine: bool,
) {
    let (agent, home) = fixture::seed_agent_with_group(pool, "retention").await;
    if let Some(licence) = licence {
        set_licence_in(
            pool,
            doi,
            title,
            licence,
            epigraph_core::TenancyDecl::group(home),
        )
        .await;
    }
    let server = make_server(pool.clone()).await;
    let viewer = epigraph_db::visibility::Viewer::resolve(pool, agent)
        .await
        .expect("viewer");
    let token = epigraph_auth::AuthContext {
        client_id: uuid::Uuid::new_v4(),
        agent_id: Some(agent),
        owner_id: Some(uuid::Uuid::new_v4()),
        client_type: epigraph_auth::ClientType::Agent,
        scopes: vec!["claims:write".to_string()],
        jti: uuid::Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    };
    let extraction = extraction(title, doi);
    let choice = epigraph_core::VisibilityChoice::Private;
    if spine {
        do_ingest_document_spine(&server, &viewer, &extraction, Some(&token), choice)
            .await
            .expect("private spine ingest succeeds");
    } else {
        do_ingest_document(&server, &viewer, &extraction, Some(&token), choice)
            .await
            .expect("private ingest succeeds");
    }
}

/// Every evidence body this paper's ingest wrote, with its stored digest.
async fn evidence_for(pool: &PgPool, title: &str) -> Vec<(String, Vec<u8>)> {
    let rows: Vec<(Option<String>, Vec<u8>)> = sqlx::query_as(
        "SELECT raw_content, content_hash FROM evidence WHERE raw_content LIKE $1 ORDER BY raw_content",
    )
    .bind(format!("Source: {title} (DOI:%"))
    .fetch_all(pool)
    .await
    .expect("evidence rows");
    rows.into_iter()
        .map(|(body, hash)| (body.expect("raw_content"), hash))
        .collect()
}

fn paragraph_hash() -> String {
    ContentHasher::to_hex(&ContentHasher::hash(PARAGRAPH.as_bytes()))
}

/// The shape every body shares: digest = BLAKE3(body), and paragraph-backed
/// rows (the paragraph and its atom) carry the locator and passage hash. The
/// fixture is a Tier-2 extraction (no `source_text`), so the paragraph's
/// extractor-supplied span was never checked against the source and the
/// locator says so instead of printing `bytes 40..118` (backlog c083c1c9).
fn assert_citation_locator_hash(rows: &[(String, Vec<u8>)], expect_rows_with_passage: usize) {
    for (body, hash) in rows {
        assert_eq!(
            hash.as_slice(),
            ContentHasher::hash(body.as_bytes()).as_slice(),
            "content_hash must stay the digest of the stored body: {body}"
        );
        assert!(body.contains("Passage BLAKE3: "), "no passage hash: {body}");
    }
    let with_locator: Vec<&String> = rows
        .iter()
        .map(|(b, _)| b)
        .filter(|b| {
            b.contains(
                r#"Locator: sections[0].paragraphs[0] ("Results"), source_verifiable: false."#,
            ) && b.contains(&format!("Passage BLAKE3: {}.", paragraph_hash()))
        })
        .collect();
    assert_eq!(
        with_locator.len(),
        expect_rows_with_passage,
        "paragraph-backed rows carry the locator and the passage hash: {rows:#?}"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn document_ingest_drops_passage_when_licence_unknown(pool: PgPool) {
    let (title, doi) = ("Unlicensed Retention Paper", "10.9999/b60-unlicensed");
    ingest_privately(&pool, title, doi, None, false).await;

    let rows = evidence_for(&pool, title).await;
    // thesis + section + paragraph + atom, all new.
    assert_eq!(rows.len(), 4, "{rows:#?}");
    for (body, _) in &rows {
        assert!(
            !body.contains(PARAGRAPH),
            "verbatim passage persisted without a licence: {body}"
        );
        assert!(
            body.ends_with("Passage not retained (licence unknown)."),
            "{body}"
        );
    }
    assert_citation_locator_hash(&rows, 2);
    // Backlog c083c1c9: the fixture carries no `source_text`, so no row's hash
    // is checkable against the source. Every row says so, including the
    // paragraph and atom whose extractor span nothing verified.
    let flagged = rows
        .iter()
        .filter(|(b, _)| b.contains(", source_verifiable: false. Passage BLAKE3: "))
        .count();
    assert_eq!(flagged, 4, "every Tier-2 row is flagged: {rows:#?}");
    assert!(
        rows.iter().all(|(b, _)| !b.contains(", bytes ")),
        "no unverified byte span is published: {rows:#?}"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn document_ingest_drops_passage_under_restrictive_licence(pool: PgPool) {
    let (title, doi) = ("NonCommercial Retention Paper", "10.9999/b60-noncommercial");
    ingest_privately(&pool, title, doi, Some("CC-BY-NC-4.0"), false).await;

    let rows = evidence_for(&pool, title).await;
    assert_eq!(rows.len(), 4, "{rows:#?}");
    for (body, _) in &rows {
        assert!(!body.contains(PARAGRAPH), "NC passage retained: {body}");
        assert!(
            body.ends_with("Passage not retained (licence: CC-BY-NC-4.0)."),
            "{body}"
        );
    }
    assert_citation_locator_hash(&rows, 2);
}

#[sqlx::test(migrations = "../../migrations")]
async fn document_ingest_retains_passage_under_open_licence(pool: PgPool) {
    let (title, doi) = ("Open Retention Paper", "10.9999/b60-open");
    set_licence(&pool, doi, title, "CC-BY-4.0").await;
    let server = make_server(pool.clone()).await;
    let viewer = fixture::public_viewer(&pool).await;
    do_ingest_document(
        &server,
        &viewer,
        &extraction(title, doi),
        None,
        epigraph_core::VisibilityChoice::Public,
    )
    .await
    .expect("ingest succeeds");

    let rows = evidence_for(&pool, title).await;
    assert_eq!(rows.len(), 4, "{rows:#?}");
    let retained = rows
        .iter()
        .filter(|(b, _)| b.ends_with(&format!("Licence: CC-BY-4.0. Passage: '{PARAGRAPH}'")))
        .count();
    assert_eq!(
        retained, 2,
        "paragraph + atom keep the open passage: {rows:#?}"
    );
    assert_citation_locator_hash(&rows, 2);
}

#[sqlx::test(migrations = "../../migrations")]
async fn spine_ingest_drops_passage_when_licence_unknown(pool: PgPool) {
    let (title, doi) = ("Unlicensed Spine Paper", "10.9999/b60-spine-unlicensed");
    ingest_privately(&pool, title, doi, None, true).await;

    let rows = evidence_for(&pool, title).await;
    assert!(!rows.is_empty(), "the spine writes evidence for new claims");
    for (body, _) in &rows {
        assert!(
            !body.contains(PARAGRAPH),
            "spine persisted the verbatim passage without a licence: {body}"
        );
    }
    assert_citation_locator_hash(&rows, 1);
}

#[sqlx::test(migrations = "../../migrations")]
async fn spine_ingest_retains_passage_under_open_licence(pool: PgPool) {
    let (title, doi) = ("Open Spine Paper", "10.9999/b60-spine-open");
    set_licence(&pool, doi, title, "CC0-1.0").await;
    let server = make_server(pool.clone()).await;
    do_ingest_document_spine(
        &server,
        &fixture::public_viewer(&pool).await,
        &extraction(title, doi),
        None,
        epigraph_core::VisibilityChoice::Public,
    )
    .await
    .expect("spine ingest succeeds");

    let rows = evidence_for(&pool, title).await;
    let retained = rows
        .iter()
        .filter(|(b, _)| b.ends_with(&format!("Licence: CC0-1.0. Passage: '{PARAGRAPH}'")))
        .count();
    assert_eq!(
        retained, 1,
        "the paragraph keeps the CC0 passage: {rows:#?}"
    );
    assert_citation_locator_hash(&rows, 1);
}

/// Migration 226's CHECK refuses a licence that names nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn blank_licence_is_refused(pool: PgPool) {
    let paper_id = PaperRepository::get_or_create(
        &mut pool.acquire().await.expect("acquire"),
        "10.9999/b60-blank",
        Some("Blank"),
        None,
        epigraph_core::TenancyDecl::instance_wide(),
    )
    .await
    .expect("paper row");
    for bad in ["", " CC-BY-4.0"] {
        let err = sqlx::query("UPDATE papers SET licence = $2 WHERE id = $1")
            .bind(paper_id)
            .bind(bad)
            .execute(&pool)
            .await
            .expect_err("blank or padded licence must be refused");
        assert!(
            err.to_string().contains("papers_licence_nonblank"),
            "{bad:?}: {err}"
        );
    }
}

#[test]
fn retention_allowlist_admits_only_open_redistributable_licences() {
    use epigraph_mcp::tools::ingestion::passage_retention_permitted as ok;
    for open in [
        "CC-BY-4.0",
        "cc-by-3.0",
        "CC BY 4.0",
        "CC-BY-SA-4.0",
        "CC0-1.0",
        "CC0",
        "public-domain",
        "CC-BY-3.0-IGO",
        "CC-BY-SA-3.0",
        "CC-BY-SA",
    ] {
        assert!(ok(Some(open)), "{open} should permit retention");
    }
    for closed in [
        "CC-BY-NC-4.0",
        "CC-BY-ND-4.0",
        "CC-BY-NC-SA-4.0",
        "all-rights-reserved",
        "Elsevier user license",
        "CC-BYX",
        "",
        // Free-text spellings of restrictive licences (review of B60): each
        // normalises to a string that starts with `CC-BY-` yet is NC/ND or
        // not a licence id at all, so a prefix test would admit it.
        "CC-BY-NonCommercial-4.0",
        "CC BY 4.0 (non-commercial)",
        "CC-BY-NoDerivatives-4.0",
        "CC-BY-PROPRIETARY",
        "CC-BY-4.0-NC",
        "CC-BY-SA-4.0-ND",
        "CC0-1.0-NC",
    ] {
        assert!(!ok(Some(closed)), "{closed} must not permit retention");
    }
    assert!(!ok(None), "an unknown licence must not permit retention");
}
