//! Backlog 411124c3: a document ingest writes its atoms' BBAs after the walk
//! commits, on a second, best-effort transaction. When that half is lost (the
//! connection drops between the two, or its commit fails) the atoms are
//! stored with no BBA. A retry of the same ingest converges on every atom, so
//! it used to create nothing, wire nothing, and leave them without a BBA for
//! good.
//!
//! The contract pinned here: a re-ingest gives a converged atom of its own
//! agent that has no BBA its BBA, idempotently (a third run adds no second
//! row), and reports it (`atom_bbas_backfilled`, `claims_missing_bba`). An
//! atom another agent authored is left as it is.
//!
//! The lost DS half is simulated after the first ingest by removing what that
//! half writes: the atoms' `mass_functions` rows, their `claim_frames` rows,
//! and their DS cache columns (reset to what a freshly inserted claim
//! carries). Claims, edges and evidence stay committed, as after a lost
//! second transaction. The retry must then set the cache again.
//!
//! Public ingests converge on atoms by content hash, which reports the row's
//! author; a private or team ingest writes its atoms by their scope-derived
//! id, or by an id it re-used from an earlier ingest, which does not. Both
//! arms are covered, the second on the application role (row security
//! enforced). A by-id row is repaired only when it is the agent's own,
//! non-public, and in the ingest's own group: a PUBLIC atom another agent
//! wrote, which a private re-ingest re-uses by id, never gets the private
//! document's BBA.

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;

use epigraph_auth::{AuthContext, ClientType};
use epigraph_core::{TenancyDecl, TruthValue};
use epigraph_crypto::AgentSigner;
use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_ingest::document::schema::DocumentExtraction;
use epigraph_mcp::embed::McpEmbedder;
use epigraph_mcp::server::EpiGraphMcpFull;
use epigraph_mcp::tools::ingestion::do_ingest_document;
use sqlx::PgPool;
use uuid::Uuid;

async fn make_server(pool: &PgPool) -> EpiGraphMcpFull {
    // Migration 365: a public ingest needs a licence that permits retention.
    fixture::papers_default_to_an_open_licence(pool).await;
    let scoped = fixture::scoped_pool(pool).await;
    let signer = AgentSigner::generate();
    let embedder = McpEmbedder::new(pool.clone(), None).with_scoped_pool(scoped.clone());
    EpiGraphMcpFull::new(pool.clone(), signer, embedder, false).with_scoped_pool(scoped)
}

const ATOMS: [&str; 3] = [
    "411124c3 atom one: the measured gap was 4.2 eV.",
    "411124c3 atom two: the gap closes under strain.",
    "411124c3 atom three: strain was applied uniaxially.",
];

/// Chunk 2 of a chunked document, with three atoms.
fn chunk(title: &str, doi: &str) -> DocumentExtraction {
    serde_json::from_value(serde_json::json!({
        "source": {
            "title": title,
            "doi": doi,
            "source_type": "Paper",
            "authors": [{"name": "Alice Author", "affiliations": [], "roles": ["author"]}],
            "metadata": {"chapter_index": 2}
        },
        "thesis": format!("{title}: the thesis."),
        "thesis_derivation": "TopDown",
        "sections": [{
            "title": "Results",
            "paragraphs": [{
                "text": format!("{title}: the measured gap was 4.2 eV, and it closes under uniaxial strain."),
                "atoms": ATOMS,
                "generality": [1, 1, 1],
                "confidence": 0.8,
                "evidence_type": "empirical"
            }]
        }],
        "relationships": []
    }))
    .expect("fixture parses")
}

async fn atom_ids(pool: &PgPool) -> Vec<Uuid> {
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM claims WHERE content = ANY($1) AND properties->>'level' = '3' ORDER BY id",
    )
    .bind(ATOMS.map(str::to_string).to_vec())
    .fetch_all(pool)
    .await
    .expect("atom ids");
    assert_eq!(ids.len(), ATOMS.len(), "one row per atom");
    ids
}

/// The atom's own BBAs: no perspective, no slot (an edge factor on the atom
/// is slot-keyed and is not one).
async fn own_bbas(pool: &PgPool, atom: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM mass_functions \
         WHERE claim_id = $1 AND perspective_id IS NULL AND slot_kind IS NULL \
           AND combination_method = 'auto_wire'",
    )
    .bind(atom)
    .fetch_one(pool)
    .await
    .expect("count BBAs")
}

/// Everything the DS half stores about `atoms`, by atom: each BBA's method,
/// slot, strength and masses, and the belief cached on the claim row.
async fn ds_state(pool: &PgPool, atoms: &[Uuid]) -> serde_json::Value {
    sqlx::query_scalar(
        "SELECT jsonb_agg(jsonb_build_object( \
                  'atom', c.id, 'belief', c.belief, 'plausibility', c.plausibility, \
                  'pignistic', c.pignistic_prob, \
                  'bbas', (SELECT jsonb_agg(jsonb_build_object( \
                                    'method', m.combination_method, 'slot', m.slot_kind, \
                                    'strength', m.source_strength, 'type', m.evidence_type, \
                                    'masses', m.masses) \
                                  ORDER BY m.slot_kind NULLS FIRST, m.slot_id) \
                             FROM mass_functions m WHERE m.claim_id = c.id)) \
                ORDER BY c.id) \
           FROM claims c WHERE c.id = ANY($1)",
    )
    .bind(atoms)
    .fetch_one(pool)
    .await
    .expect("read the DS state")
}

/// Lose the DS half: the atoms keep their rows, edges and evidence, and lose
/// everything that half writes: their BBAs, their frame assignments, and the
/// DS cache on the claim row (back to a fresh row's values: NULL measures and
/// frame, the column defaults for the masses).
async fn lose_the_ds_half(pool: &PgPool, atoms: &[Uuid]) {
    sqlx::query("DELETE FROM mass_functions WHERE claim_id = ANY($1)")
        .bind(atoms)
        .execute(pool)
        .await
        .expect("delete the atoms' BBAs");
    sqlx::query("DELETE FROM claim_frames WHERE claim_id = ANY($1)")
        .bind(atoms)
        .execute(pool)
        .await
        .expect("delete the atoms' frame assignments");
    sqlx::query(
        "UPDATE claims SET belief = NULL, plausibility = NULL, pignistic_prob = NULL, \
                belief_frame_id = NULL, classification = NULL, \
                mass_on_empty = DEFAULT, mass_on_missing = DEFAULT, open_world_mass = DEFAULT \
          WHERE id = ANY($1)",
    )
    .bind(atoms)
    .execute(pool)
    .await
    .expect("reset the atoms' DS cache");
    for &a in atoms {
        assert_eq!(own_bbas(pool, a).await, 0, "the DS half is lost for {a}");
        assert!(!ds_cached(pool, a).await, "the DS cache is lost for {a}");
    }
}

/// Whether the DS half's work on `atom` is in place: a cached pignistic
/// probability and belief frame on the claim row, and a frame assignment.
async fn ds_cached(pool: &PgPool, atom: Uuid) -> bool {
    sqlx::query_scalar(
        "SELECT c.pignistic_prob IS NOT NULL AND c.belief_frame_id IS NOT NULL \
                AND EXISTS (SELECT 1 FROM claim_frames cf WHERE cf.claim_id = c.id) \
           FROM claims c WHERE c.id = $1",
    )
    .bind(atom)
    .fetch_one(pool)
    .await
    .expect("read the DS cache")
}

async fn ingest(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    extraction: &DocumentExtraction,
) -> serde_json::Value {
    let result = do_ingest_document(
        server,
        viewer,
        extraction,
        None,
        epigraph_core::VisibilityChoice::Public,
    )
    .await
    .expect("ingest");
    common::first_text(&result)
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_reingest_backfills_the_bbas_a_lost_ds_half_left_missing(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = make_server(&pool).await;
    let doc = chunk("411124c3 chunked paper", "10.9999/411124c3-backfill");

    let first = ingest(&server, &viewer, &doc).await;
    let atoms = atom_ids(&pool).await;
    for &a in &atoms {
        assert_eq!(
            own_bbas(&pool, a).await,
            1,
            "first ingest wires {a}: {first}"
        );
    }

    lose_the_ds_half(&pool, &atoms).await;

    let retry = ingest(&server, &viewer, &doc).await;
    assert_eq!(
        retry["already_ingested"], true,
        "the retry converges: {retry}"
    );
    for &a in &atoms {
        assert_eq!(
            own_bbas(&pool, a).await,
            1,
            "the retry gives {a} its BBA back: {retry}"
        );
        assert!(
            ds_cached(&pool, a).await,
            "the retry sets {a}'s DS cache again: {retry}"
        );
    }
    assert_eq!(retry["atom_bbas_backfilled"], 3, "{retry}");
    assert_eq!(retry["claims_missing_bba"], 0, "{retry}");

    // Idempotent: a third run finds every atom wired and adds nothing.
    let third = ingest(&server, &viewer, &doc).await;
    for &a in &atoms {
        assert_eq!(own_bbas(&pool, a).await, 1, "no second BBA on {a}: {third}");
    }
    assert_eq!(third["atom_bbas_backfilled"], 0, "{third}");
    assert_eq!(third["claims_missing_bba"], 0, "{third}");
    assert_eq!(first["claims_missing_bba"], 0, "{first}");
    assert_eq!(first["atom_bbas_backfilled"], 0, "{first}");
}

/// The repaired BBA is the one the first ingest stored: the methodology weight
/// is in it, and not only the planned confidence. The atoms are typed, so the
/// weight is part of the mass (an untyped atom carries it as the strength).
#[sqlx::test(migrations = "../../migrations")]
async fn a_repaired_atom_gets_the_masses_the_first_ingest_stored(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = make_server(&pool).await;
    for (n, methodology) in ["extraction", "deductive"].into_iter().enumerate() {
        let mut doc = serde_json::to_value(chunk(
            &format!("411124c3 masses {methodology}"),
            &format!("10.9999/411124c3-masses-{n}"),
        ))
        .expect("to value");
        let paragraph = &mut doc["sections"][0]["paragraphs"][0];
        paragraph["methodology"] = serde_json::json!(methodology);
        let texts = ATOMS.map(|a| format!("{a} ({methodology})"));
        paragraph["atoms"] = serde_json::json!(texts);
        let doc: DocumentExtraction = serde_json::from_value(doc).expect("fixture parses");

        ingest(&server, &viewer, &doc).await;
        let atoms: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM claims WHERE content = ANY($1)")
            .bind(texts.to_vec())
            .fetch_all(&pool)
            .await
            .expect("atom ids");
        assert_eq!(atoms.len(), 3, "one row per atom");
        let first = ds_state(&pool, &atoms).await;

        lose_the_ds_half(&pool, &atoms).await;
        let retry = ingest(&server, &viewer, &doc).await;
        assert_eq!(
            ds_state(&pool, &atoms).await,
            first,
            "{methodology}: the repair stores what the first ingest stored: {retry}"
        );
    }
}

/// The backfill repairs this agent's own lost write. It does not add a BBA to
/// an atom another agent authored, which a document converging onto it has
/// never done.
#[sqlx::test(migrations = "../../migrations")]
async fn an_atom_another_agent_authored_is_left_alone(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let first_agent = make_server(&pool).await;
    let second_agent = make_server(&pool).await;

    ingest(
        &first_agent,
        &viewer,
        &chunk("411124c3 first paper", "10.9999/411124c3-first"),
    )
    .await;
    let atoms = atom_ids(&pool).await;
    lose_the_ds_half(&pool, &atoms).await;

    // Another agent's document with the same atoms converges onto them.
    let other = ingest(
        &second_agent,
        &viewer,
        &chunk("411124c3 second paper", "10.9999/411124c3-second"),
    )
    .await;
    assert_eq!(
        atom_ids(&pool).await,
        atoms,
        "the second document converges on the same atoms: {other}"
    );
    for &a in &atoms {
        assert_eq!(
            own_bbas(&pool, a).await,
            0,
            "{a} is not this agent's: {other}"
        );
        assert!(
            !ds_cached(&pool, a).await,
            "{a} is not this agent's: {other}"
        );
    }
    assert_eq!(other["atom_bbas_backfilled"], 0, "{other}");

    // CONTROL: the authoring agent's own re-ingest does repair them.
    let repaired = ingest(
        &first_agent,
        &viewer,
        &chunk("411124c3 first paper", "10.9999/411124c3-first"),
    )
    .await;
    for &a in &atoms {
        assert_eq!(own_bbas(&pool, a).await, 1, "CONTROL {a}: {repaired}");
    }
}

async fn app_role_server(pool: &PgPool) -> EpiGraphMcpFull {
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let plain = fixture::downgraded_pool(pool, "epigraph_app").await;
    let embedder = McpEmbedder::new(plain.clone(), None).with_scoped_pool(scoped.clone());
    EpiGraphMcpFull::new(plain, AgentSigner::generate(), embedder, false).with_scoped_pool(scoped)
}

fn caller_token(agent: Uuid) -> AuthContext {
    AuthContext {
        client_id: Uuid::new_v4(),
        agent_id: Some(agent),
        owner_id: Some(Uuid::new_v4()),
        client_type: ClientType::Agent,
        scopes: vec!["claims:write".to_string()],
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    }
}

async fn private_ingest(
    pool: &PgPool,
    server: &EpiGraphMcpFull,
    agent: Uuid,
    doc: &DocumentExtraction,
) -> serde_json::Value {
    let viewer = Viewer::resolve(pool, agent).await.expect("viewer");
    let out = do_ingest_document(
        server,
        &viewer,
        doc,
        Some(&caller_token(agent)),
        epigraph_core::VisibilityChoice::Private,
    )
    .await
    .unwrap_or_else(|e| panic!("private ingest: {e:?}"));
    common::first_text(&out)
}

/// A PRIVATE ingest writes its atoms by their scope-derived id, so the walk
/// does not learn who wrote a row it converges on. Its own lost BBAs are
/// repaired all the same, on the application role.
#[sqlx::test(migrations = "../../migrations")]
async fn a_private_reingest_backfills_its_scoped_atoms_on_the_app_role(pool: PgPool) {
    let (agent, _group) = fixture::seed_agent_with_group(&pool, "411124c3-private").await;
    let server = app_role_server(&pool).await;
    let doc = chunk("411124c3 private paper", "10.9999/411124c3-private");
    let first = private_ingest(&pool, &server, agent, &doc).await;
    let atoms = atom_ids(&pool).await;
    for &a in &atoms {
        assert_eq!(
            own_bbas(&pool, a).await,
            1,
            "first ingest wires {a}: {first}"
        );
    }

    lose_the_ds_half(&pool, &atoms).await;

    let retry = private_ingest(&pool, &server, agent, &doc).await;
    assert_eq!(
        atom_ids(&pool).await,
        atoms,
        "the retry converges on the scoped atoms: {retry}"
    );
    for &a in &atoms {
        assert_eq!(
            own_bbas(&pool, a).await,
            1,
            "the private retry gives {a} its BBA back: {retry}"
        );
        assert!(
            ds_cached(&pool, a).await,
            "the private retry sets {a}'s DS cache again: {retry}"
        );
    }
    assert_eq!(retry["atom_bbas_backfilled"], 3, "{retry}");
    assert_eq!(retry["claims_missing_bba"], 0, "{retry}");
}

/// The state a group's private ingest from before migration 246 is in: its
/// claims under the GLOBAL plan's ids, owned by `group` (not public), asserted
/// through a paper row that migration made public. One atom converged then
/// onto a PUBLIC row `public_author` wrote (`public_atom`), which only that
/// public paper row records. No row has a BBA.
async fn seed_pre_246_ingest_onto_a_public_atom(
    pool: &PgPool,
    doc: &DocumentExtraction,
    agent: Uuid,
    group: Uuid,
    public_author: Uuid,
    public_group: Uuid,
) -> (Uuid, Vec<Uuid>) {
    let doi = doc.source.doi.clone().expect("fixture doi");
    let plan = epigraph_ingest::document::build_ingest_plan(doc);
    let mut conn = pool.acquire().await.expect("conn");
    let atoms: Vec<_> = plan.claims.iter().filter(|c| c.level == 3).collect();
    let public_atom = atoms[0];
    let created = epigraph_db::ClaimRepository::create_with_id_if_absent_conn(
        &mut conn,
        public_atom.id,
        &public_atom.content,
        &public_atom.content_hash,
        public_author,
        TruthValue::clamped(0.5),
        &[],
        TenancyDecl::public(public_group),
    )
    .await
    .expect("public atom");
    assert!(created, "fixture: the public atom");
    let paper = epigraph_db::PaperRepository::get_or_create_stored(
        &mut conn,
        &doi,
        Some(doc.source.title.as_str()),
        None,
        TenancyDecl::public(Uuid::nil()),
        None,
    )
    .await
    .expect("paper");
    for c in &plan.claims {
        epigraph_db::ClaimRepository::create_with_id_if_absent_conn(
            &mut conn,
            c.id,
            &c.content,
            &c.content_hash,
            agent,
            TruthValue::clamped(0.5),
            &[],
            TenancyDecl::group(group),
        )
        .await
        .expect("claim");
        epigraph_db::create_ingest_written_edge_if_absent_conn(
            &mut conn,
            None,
            "ingest_document",
            agent,
            paper.id,
            "paper",
            c.id,
            "claim",
            "asserts",
            Some(c.properties.clone()),
        )
        .await
        .expect("asserts edge");
    }
    let own_atoms = atoms[1..].iter().map(|c| c.id).collect();
    (public_atom.id, own_atoms)
}

/// A private re-ingest re-uses, by id, a PUBLIC atom (the atom a pre-246
/// ingest of the group converged onto) that has no BBA. A BBA attached to it
/// would be public, so the private document's confidence would be
/// published, and its recompute would move the public claim's belief: it
/// gets no BBA and its belief cache is not written. CONTROL: the group's own
/// non-public atoms, adopted in the same walk, are repaired.
///
/// `public_author` writes the public atom in `public_group`.
async fn a_private_reingest_leaves_a_reused_public_atom_alone(
    pool: &PgPool,
    agent: Uuid,
    group: Uuid,
    public_author: Uuid,
    public_group: Uuid,
    doc: &DocumentExtraction,
) {
    fixture::papers_default_to_an_open_licence(pool).await;
    let server = app_role_server(pool).await;
    let (public_atom, own_atoms) = seed_pre_246_ingest_onto_a_public_atom(
        pool,
        doc,
        agent,
        group,
        public_author,
        public_group,
    )
    .await;
    assert_eq!(own_atoms.len(), 2, "fixture: two own atoms");
    let public_vis: String =
        sqlx::query_scalar("SELECT visibility::text FROM claims WHERE id = $1")
            .bind(public_atom)
            .fetch_one(pool)
            .await
            .expect("visibility");
    assert_eq!(public_vis, "public", "fixture: the re-used atom is public");
    let before: i64 = sqlx::query_scalar("SELECT count(*) FROM claims")
        .fetch_one(pool)
        .await
        .expect("count");

    let retry = private_ingest(pool, &server, agent, doc).await;

    let after: i64 = sqlx::query_scalar("SELECT count(*) FROM claims")
        .fetch_one(pool)
        .await
        .expect("count");
    assert_eq!(
        after, before,
        "fixture: the re-ingest re-uses every row it recorded: {retry}"
    );
    let public_bbas: i64 =
        sqlx::query_scalar("SELECT count(*) FROM mass_functions WHERE claim_id = $1")
            .bind(public_atom)
            .fetch_one(pool)
            .await
            .expect("count the public atom's BBAs");
    assert_eq!(
        public_bbas, 0,
        "the public atom got a BBA from a private ingest: {retry}"
    );
    assert!(
        !ds_cached(pool, public_atom).await,
        "the public atom's belief cache was written by a private ingest: {retry}"
    );
    for &a in &own_atoms {
        assert_eq!(
            own_bbas(pool, a).await,
            1,
            "CONTROL: the group's own atom {a} is repaired: {retry}"
        );
        assert!(ds_cached(pool, a).await, "CONTROL {a}: {retry}");
    }
    assert_eq!(retry["atom_bbas_backfilled"], 2, "{retry}");
    assert_eq!(retry["claims_missing_bba"], 0, "{retry}");
}

/// The re-used public atom is another agent's.
#[sqlx::test(migrations = "../../migrations")]
async fn a_private_reingest_never_gives_another_agents_public_atom_a_bba(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "411124c3-pre246").await;
    let (other, other_group) = fixture::seed_agent_with_group(&pool, "411124c3-pre246-other").await;
    let doc = chunk("411124c3 pre-246 paper", "10.9999/411124c3-pre246");
    a_private_reingest_leaves_a_reused_public_atom_alone(
        &pool,
        agent,
        group,
        other,
        other_group,
        &doc,
    )
    .await;
}

/// The re-used public atom is the ingesting agent's OWN, in its own personal
/// group, which is also the private ingest's owner group: only its being
/// public keeps the private document's BBA off it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_private_reingest_never_gives_its_own_public_atom_a_bba(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "411124c3-pre246-own").await;
    let doc = chunk("411124c3 pre-246 own paper", "10.9999/411124c3-pre246-own");
    a_private_reingest_leaves_a_reused_public_atom_alone(&pool, agent, group, agent, group, &doc)
        .await;
}
