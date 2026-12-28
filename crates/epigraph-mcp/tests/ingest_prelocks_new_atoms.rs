//! `ingest_document` takes the dedup lock of every claim it will create, atoms
//! and document nodes (thesis, sections, paragraphs), FIRST, in lock-key order,
//! before it writes any claim (backlogs 5b587ae8, 5ff7a0c9): a public one's is
//! the lock on the text alone, any other's the `(content_hash, agent)` pair's.
//!
//! It used to take them one atom at a time, in document order, inside the
//! walk: an ingest then waited on a pair while holding the locks (and rows) of
//! the atoms before it, which is half of a 40P01 cycle against any other
//! multi-pair writer or a consolidation. The DB-level order and deadlock
//! tests are `epigraph-db/tests/claim_dedup_lock_order.rs`; this one proves
//! the ingest walk is wired to the pre-lock.
//!
//! Another connection holds the dedup lock of the document's claim with the
//! LOWEST key, once an atom and once a document node. Pre-locking in key order,
//! the ingest waits on that lock holding no other dedup lock; locking per claim
//! in document order, or pre-locking the atoms only, it would wait there
//! holding other claims' locks.
//!
//! An ingest with more new claims than
//! `ClaimRepository::MAX_PAIR_LOCKS_PER_AGENT` holds one lock on its agent
//! instead, unless it is public: the last tests count the lock-table entries at
//! the end of the walk.
//!
//! Both server pools are `epigraph_app` (row security enforced).

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;

use epigraph_crypto::ContentHasher;
use epigraph_db::repos::paper::{canonical_document_key, document_identity_key};
use epigraph_db::{ClaimRepository, ScopedPool, SessionGucMode, TEXT_LOCK_HOLDER};
use epigraph_ingest::document::builder::build_ingest_plan_keyed;
use epigraph_ingest::document::schema::DocumentExtraction;
use epigraph_mcp::server::EpiGraphMcpFull;
use epigraph_mcp::tools::ingestion::do_ingest_document;
use sqlx::PgPool;
use std::time::Duration;
use uuid::Uuid;

async fn app_role_server(pool: &PgPool) -> EpiGraphMcpFull {
    // Migration 365: a public ingest needs a licence that permits retention.
    fixture::papers_default_to_an_open_licence(pool).await;
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let plain = fixture::downgraded_pool(pool, "epigraph_app").await;
    let signer = epigraph_crypto::AgentSigner::from_bytes(&[0xE5; 32]).expect("signer");
    let embedder = epigraph_mcp::embed::McpEmbedder::new(plain.clone(), None)
        .with_scoped_pool(scoped.clone())
        .with_generator(std::sync::Arc::new(|_text: &str| Ok(vec![0.01_f32; 1536])));
    EpiGraphMcpFull::new(plain, signer, embedder, /* read_only */ false).with_scoped_pool(scoped)
}

fn extraction(doi: &str, atoms: &[String]) -> DocumentExtraction {
    let generality: Vec<u8> = atoms.iter().map(|_| 3).collect();
    serde_json::from_value(serde_json::json!({
        "source": {"title": format!("Prelock doc {doi}"), "doi": doi,
                   "source_type": "Paper", "authors": []},
        "thesis": format!("Prelock thesis {doi}"),
        "thesis_derivation": "TopDown",
        "sections": [{"title": "S", "paragraphs": [{
            "text": format!("Prelock paragraph {doi}"),
            "atoms": atoms,
            "generality": generality, "confidence": 0.8
        }]}],
        "relationships": []
    }))
    .expect("extraction")
}

/// The `(content hash, is an atom)` of every claim an ingest of `doc` creates:
/// an atom is stored under the hash of its text, a document node (thesis,
/// section, paragraph) under the digest its plan gives it, which folds in the
/// document's key.
fn new_claims(doc: &DocumentExtraction, doi: &str) -> Vec<([u8; 32], bool)> {
    let canonical = canonical_document_key(doi);
    let key = document_identity_key(&canonical).unwrap_or(canonical);
    build_ingest_plan_keyed(doc, &key, None)
        .claims
        .iter()
        .map(|c| match c.level {
            3 => (ContentHasher::hash(c.content.as_bytes()), true),
            _ => (c.content_hash, false),
        })
        .collect()
}

/// The key of a public claim's lock, the text's.
async fn key_of(pool: &PgPool, hash: &[u8; 32]) -> i32 {
    sqlx::query_scalar("SELECT hashtext(encode($1, 'hex') || $2::text)")
        .bind(hash.as_slice())
        .bind(TEXT_LOCK_HOLDER)
        .fetch_one(pool)
        .await
        .expect("key")
}

/// A document whose lowest-keyed new claim is an atom (`atom`) or a document
/// node, with every new claim's hash, and the lowest one's hash and key. Which
/// one is lowest is chance, so documents are drawn until one fits.
async fn doc_with_lowest(
    pool: &PgPool,
    atom: bool,
) -> (DocumentExtraction, Vec<Vec<u8>>, [u8; 32], i32) {
    for i in 0..200 {
        let atoms: Vec<String> = (0..3)
            .map(|n| format!("Prelock atom {n} {}", Uuid::new_v4()))
            .collect();
        let doi = format!("10.9999/prelock-{atom}-{i}");
        let doc = extraction(&doi, &atoms);
        let mut keys = Vec::new();
        for (hash, is_atom) in new_claims(&doc, &doi) {
            keys.push((key_of(pool, &hash).await, hash, is_atom));
        }
        assert!(keys.len() > 3, "atoms and document nodes: {keys:?}");
        let hashes = keys.iter().map(|(_, hash, _)| hash.to_vec()).collect();
        let (key, hash, is_atom) = keys.into_iter().min().expect("claims");
        if is_atom == atom {
            return (doc, hashes, hash, key);
        }
    }
    panic!("no document whose lowest key is an atom's: {atom}");
}

/// `(pid, key as objid, granted)` of every dedup-lock row in `pg_locks` for
/// THIS test database (`pg_locks` is cluster-wide, and other tests' databases
/// share the cluster).
async fn dedup_locks(pool: &PgPool) -> Vec<(i32, i64, bool)> {
    sqlx::query_as(
        "SELECT pid, objid::bigint, granted FROM pg_locks \
          WHERE locktype = 'advisory' AND objsubid = 2 \
            AND database = (SELECT oid FROM pg_database WHERE datname = current_database()) \
            AND classid::bigint = (hashtext('epigraph.claim_dedup')::bigint & 4294967295)",
    )
    .fetch_all(pool)
    .await
    .expect("pg_locks")
}

#[sqlx::test(migrations = "../../migrations")]
async fn ingest_waits_on_its_lowest_new_atom_holding_no_other_dedup_lock(pool: PgPool) {
    waits_on_its_lowest_new_claim(pool, true).await;
}

/// The same for a claim written by its deterministic id (backlog 5ff7a0c9).
#[sqlx::test(migrations = "../../migrations")]
async fn ingest_waits_on_its_lowest_document_node_holding_no_other_dedup_lock(pool: PgPool) {
    waits_on_its_lowest_new_claim(pool, false).await;
}

async fn waits_on_its_lowest_new_claim(pool: PgPool, atom: bool) {
    let server = app_role_server(&pool).await;
    let viewer = epigraph_mcp::tools::viewer::request_viewer(&server, None)
        .await
        .expect("stdio viewer");

    // Calibration: which agent this server's ingest writes claims as.
    let probe = format!("Prelock calibration atom {}", Uuid::new_v4());
    do_ingest_document(
        &server,
        &viewer,
        &extraction("10.9999/prelock-calibration", std::slice::from_ref(&probe)),
        None,
        epigraph_core::VisibilityChoice::Public,
    )
    .await
    .map_err(|e| e.message.to_string())
    .expect("calibration ingest");
    let agent: Uuid = sqlx::query_scalar("SELECT agent_id FROM claims WHERE content = $1")
        .bind(&probe)
        .fetch_one(&pool)
        .await
        .expect("the calibration atom and its author");

    let (doc, hashes, lowest, lowest_key) = doc_with_lowest(&pool, atom).await;

    let mut blocker = pool.begin().await.expect("blocker");
    let blocker_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *blocker)
        .await
        .expect("pid");
    ClaimRepository::lock_content_hash_agent(&mut blocker, &lowest, TEXT_LOCK_HOLDER)
        .await
        .expect("hold the lowest claim's text");

    let task = tokio::spawn(async move {
        do_ingest_document(
            &server,
            &viewer,
            &doc,
            None,
            epigraph_core::VisibilityChoice::Public,
        )
        .await
        .map(|_| ())
        .map_err(|e| e.message.to_string())
    });

    // The ingest's backend: the one waiting on a dedup lock.
    let mut waiting = None;
    for _ in 0..300 {
        waiting = dedup_locks(&pool)
            .await
            .into_iter()
            .find(|(pid, _, granted)| *pid != blocker_pid && !granted);
        if waiting.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (ingest_pid, waited_on, _) = waiting.expect("the ingest waits on a dedup lock");
    assert_eq!(
        waited_on,
        i64::from(lowest_key) & 0xffff_ffff,
        "the ingest waits on the blocked (lowest) claim's text"
    );
    let held: Vec<i64> = dedup_locks(&pool)
        .await
        .into_iter()
        .filter(|(pid, _, granted)| *pid == ingest_pid && *granted)
        .map(|(_, key, _)| key)
        .collect();
    assert!(
        held.is_empty(),
        "pre-locking in key order, the ingest holds no other dedup lock while it waits on the \
         lowest one; it holds {held:?} (earlier claims' locks, taken in document order)"
    );

    blocker.commit().await.expect("release");
    tokio::time::timeout(Duration::from_secs(30), task)
        .await
        .expect("the ingest finishes once released")
        .expect("join")
        .expect("the ingest succeeds");
    let written: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM claims WHERE content_hash = ANY($1) AND agent_id = $2",
    )
    .bind(&hashes)
    .bind(agent)
    .fetch_one(&pool)
    .await
    .expect("count");
    assert_eq!(
        written,
        i64::try_from(hashes.len()).expect("count"),
        "every claim was written once"
    );
}

/// Records, when an ingest writes its closing `processed_by` edge (the end of
/// the walk, everything still held), each kind of advisory lock its backend
/// holds, and under class -1 its entries in the shared lock table, of any kind.
async fn record_locks_at_the_end_of_a_walk(pool: &PgPool) {
    sqlx::raw_sql(
        "CREATE TABLE lock_probe (paper uuid, class bigint, held bigint); \
         CREATE FUNCTION lock_probe() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER AS $$ \
         BEGIN \
             INSERT INTO lock_probe \
             SELECT NEW.source_id, classid::bigint, count(*) FROM pg_locks \
              WHERE locktype = 'advisory' AND pid = pg_backend_pid() GROUP BY 2; \
             INSERT INTO lock_probe \
             SELECT NEW.source_id, -1, count(*) FROM pg_locks \
              WHERE pid = pg_backend_pid() AND NOT fastpath; \
             RETURN NULL; \
         END $$; \
         CREATE TRIGGER lock_probe AFTER INSERT ON edges FOR EACH ROW \
             WHEN (NEW.relationship = 'processed_by') EXECUTE FUNCTION lock_probe();",
    )
    .execute(pool)
    .await
    .expect("install the probe");
}

/// `(pair locks, agent locks, every other advisory lock, lock-table entries of
/// any kind)` the ingest of `title` held at the end of its walk.
async fn locks_held_by(pool: &PgPool, title: &str) -> (i64, i64, i64, i64) {
    sqlx::query_as(
        "SELECT COALESCE(sum(held) FILTER (WHERE class = pair), 0)::bigint, \
                COALESCE(sum(held) FILTER (WHERE class = agent), 0)::bigint, \
                COALESCE(sum(held) FILTER (WHERE class NOT IN (-1, pair, agent)), 0)::bigint, \
                COALESCE(sum(held) FILTER (WHERE class = -1), 0)::bigint \
           FROM lock_probe JOIN papers p ON p.id = paper, \
                (SELECT hashtext('epigraph.claim_dedup')::bigint & 4294967295 AS pair, \
                        hashtext('epigraph.claim_dedup_agent')::bigint & 4294967295 AS agent) k \
          WHERE p.title = $1",
    )
    .bind(title)
    .fetch_one(pool)
    .await
    .expect("the probe")
}

/// A private document with more new claims than the limit ends its walk holding a
/// handful of advisory locks, not one (or two, with its evidence) per claim. A
/// small one holds one per new claim and one on its agent; one between the two
/// also holds a bulk slot per 128 claims. Four ingests of the largest size that
/// takes pair locks fit a server's default lock table (64 entries x 100
/// connections), their relation locks included.
#[sqlx::test(migrations = "../../migrations")]
async fn a_large_ingest_holds_a_bounded_number_of_advisory_locks(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let viewer = epigraph_mcp::tools::viewer::request_viewer(&server, None)
        .await
        .expect("stdio viewer");
    record_locks_at_the_end_of_a_walk(&pool).await;
    let mut others = Vec::new();
    let mut pair_locks = Vec::new();
    let limit = i64::try_from(ClaimRepository::MAX_PAIR_LOCKS_PER_AGENT).expect("limit");
    // A document of one paragraph has this many claims beside its atoms.
    let nodes = new_claims(
        &extraction("10.9999/nodes", &["one".into()]),
        "10.9999/nodes",
    )
    .len()
        - 1;
    for (doi, atoms) in [
        ("10.9999/lock-count-small", 3),
        (
            "10.9999/lock-count-at-the-limit",
            ClaimRepository::MAX_PAIR_LOCKS_PER_AGENT - nodes,
        ),
        (
            "10.9999/lock-count-large",
            ClaimRepository::MAX_PAIR_LOCKS_PER_AGENT + 50,
        ),
    ] {
        let atoms: Vec<String> = (0..atoms)
            .map(|n| format!("Lock count atom {n} {}", Uuid::new_v4()))
            .collect();
        let doc = extraction(doi, &atoms);
        let new = i64::try_from(new_claims(&doc, doi).len()).expect("count");
        do_ingest_document(
            &server,
            &viewer,
            &doc,
            None,
            epigraph_core::VisibilityChoice::Private,
        )
        .await
        .map_err(|e| e.message.to_string())
        .expect("ingest");
        let (pairs, agents, other, entries) =
            locks_held_by(&pool, &format!("Prelock doc {doi}")).await;
        eprintln!(
            "{doi}: {new} new claims, {pairs} pair, {agents} agent, {other} other advisory locks, \
             {entries} lock-table entries"
        );
        assert_eq!(
            pairs,
            if new > limit { 0 } else { new },
            "{doi}: pair locks"
        );
        assert_eq!(agents, 1, "{doi}: the agent's lock");
        assert!(
            4 * entries < 64 * 100,
            "{doi}: four such ingests fit the default lock table: {entries} entries each"
        );
        pair_locks.push(pairs);
        others.push(other);
    }
    assert_eq!(pair_locks[1], limit, "the full number of pairs");
    let slots = limit / i64::from(ClaimRepository::LOCKS_PER_BULK_SLOT);
    assert_eq!(
        others,
        [others[0], others[0] + slots, others[0]],
        "but for the bulk slots, the walk's other advisory locks do not grow with the document"
    );
}

/// A public document holds one lock per text, whatever its size, and no agent's
/// lock: every agent's public creates share the text's lock, so nothing stands
/// in for many of them.
#[sqlx::test(migrations = "../../migrations")]
async fn a_large_public_ingest_holds_one_lock_per_new_text(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let viewer = epigraph_mcp::tools::viewer::request_viewer(&server, None)
        .await
        .expect("stdio viewer");
    record_locks_at_the_end_of_a_walk(&pool).await;
    let doi = "10.9999/lock-count-public";
    let atoms: Vec<String> = (0..ClaimRepository::MAX_PAIR_LOCKS_PER_AGENT + 50)
        .map(|n| format!("Public lock count atom {n} {}", Uuid::new_v4()))
        .collect();
    let doc = extraction(doi, &atoms);
    let mut keys = Vec::new();
    for (hash, _) in new_claims(&doc, doi) {
        keys.push(key_of(&pool, &hash).await);
    }
    keys.sort_unstable();
    keys.dedup();
    do_ingest_document(
        &server,
        &viewer,
        &doc,
        None,
        epigraph_core::VisibilityChoice::Public,
    )
    .await
    .map_err(|e| e.message.to_string())
    .expect("ingest");
    let (texts, agents, other, entries) = locks_held_by(&pool, &format!("Prelock doc {doi}")).await;
    eprintln!("{doi}: {texts} text, {agents} agent, {other} other, {entries} lock-table entries");
    assert_eq!(
        (texts, agents),
        (i64::try_from(keys.len()).expect("count"), 0),
        "the texts' locks alone"
    );
}

/// A document of `paragraphs` paragraphs with one atom each, in two sections,
/// that states `links` relationships between its atoms. The atoms' texts are
/// `tag`'s, the rest is this document's own.
fn long_document(doi: &str, tag: &str, paragraphs: usize, links: usize) -> DocumentExtraction {
    let path = |n: usize| {
        let (section, paragraph) = (n / (paragraphs / 2), n % (paragraphs / 2));
        format!("sections[{section}].paragraphs[{paragraph}].atoms[0]")
    };
    let mut json = serde_json::to_value(extraction(doi, &[])).expect("json");
    json["sections"] = (0..2)
        .map(|section| {
            let paragraphs: Vec<_> = (0..paragraphs / 2)
                .map(|n| {
                    serde_json::json!({
                        "text": format!("Long paragraph {section}.{n} {doi}"),
                        "atoms": [format!("Long atom {section}.{n} {tag}")],
                        "generality": [1], "confidence": 0.8
                    })
                })
                .collect();
            serde_json::json!({"title": format!("S{section}"), "paragraphs": paragraphs})
        })
        .collect();
    // Each atom supports the next one, then the one after that, and so on.
    json["relationships"] = (0..links)
        .map(|n| {
            let (from, step) = (n % paragraphs, 1 + n / paragraphs);
            serde_json::json!({
                "source_path": path(from), "target_path": path((from + step) % paragraphs),
                "relationship": "supports", "rationale": "stated", "strength": 0.5
            })
        })
        .collect();
    serde_json::from_value(json).expect("extraction")
}

/// `(links' own locks, bulk slots, lock-table entries of any kind)` that the
/// walk of `doc` holds at its end. The stamp that the probe waits for is
/// written once per document, so an earlier one goes first.
async fn link_locks_of(
    pool: &PgPool,
    server: &EpiGraphMcpFull,
    doc: &DocumentExtraction,
    visibility: epigraph_core::VisibilityChoice,
) -> (i64, i64, i64) {
    sqlx::raw_sql("DELETE FROM edges WHERE relationship = 'processed_by'; TRUNCATE lock_probe")
        .execute(pool)
        .await
        .expect("clear the probe");
    let viewer = epigraph_mcp::tools::viewer::request_viewer(server, None)
        .await
        .expect("stdio viewer");
    do_ingest_document(server, &viewer, doc, None, visibility)
        .await
        .map_err(|e| e.message.to_string())
        .expect("ingest");
    sqlx::query_as(
        "SELECT COALESCE(sum(held) FILTER (WHERE class = \
                    hashtext('epigraph.link_fact')::bigint & 4294967295), 0)::bigint, \
                COALESCE(sum(held) FILTER (WHERE class = \
                    hashtext('epigraph.claim_dedup_bulk')::bigint & 4294967295), 0)::bigint, \
                sum(held) FILTER (WHERE class = -1)::bigint \
           FROM lock_probe",
    )
    .fetch_one(pool)
    .await
    .expect("the probe")
}

/// What a document holds when it is sent again does not follow its length nor
/// the number of relationships it states: nothing of it is new.
#[sqlx::test(migrations = "../../migrations")]
async fn a_document_sent_again_holds_no_lock_per_link(pool: PgPool) {
    use epigraph_core::VisibilityChoice::{Private, Public};
    let server = app_role_server(&pool).await;
    record_locks_at_the_end_of_a_walk(&pool).await;
    for visibility in [Private, Public] {
        let mut entries = Vec::new();
        for (paragraphs, links) in [(4, 0), (200, 0), (200, 400)] {
            let tag = format!("{visibility:?}-{paragraphs}-{links}");
            let doc = long_document(&format!("10.9999/again-{tag}"), &tag, paragraphs, links);
            link_locks_of(&pool, &server, &doc, visibility).await;
            let (facts, slots, all) = link_locks_of(&pool, &server, &doc, visibility).await;
            assert_eq!((facts, slots), (0, 0), "{tag}");
            entries.push(all);
            // Nor for the document's own structure, where that is missing.
            let gone = sqlx::query(
                "DELETE FROM edges WHERE relationship IN \
                     ('decomposes_to', 'continues_argument', 'section_follows')",
            )
            .execute(&pool)
            .await
            .expect("remove the structure");
            assert!(gone.rows_affected() > paragraphs as u64, "{tag}");
            let (facts, slots, _) = link_locks_of(&pool, &server, &doc, visibility).await;
            assert_eq!((facts, slots), (0, 0), "{tag}: structure");
        }
        // The relations a walk touches vary a little; its links are hundreds.
        assert!(
            entries[1].max(entries[2]) < entries[0] + 100,
            "{visibility:?}: entries {entries:?}"
        );
    }
}

/// A new document that states many links between claims that are stored holds one
/// lock per link, within the bulk slots. A few need no slot. Without free slots
/// it is refused with the retryable conflict and leaves nothing, while a
/// document that is only sent again still lands.
#[sqlx::test(migrations = "../../migrations")]
async fn new_links_between_stored_claims_draw_on_the_bulk_slots(pool: PgPool) {
    use epigraph_core::VisibilityChoice::Public;
    let server = app_role_server(&pool).await;
    record_locks_at_the_end_of_a_walk(&pool).await;
    let tag = "stored";
    let first = long_document("10.9999/links-first", tag, 200, 0);
    link_locks_of(&pool, &server, &first, Public).await;
    // Its paragraphs are new, its atoms are stored.
    let stating = |doi: &str, links| long_document(doi, tag, 200, links);
    // 203 new nodes, so two slots without any link.
    let nodes = 1 + 2 + 200;
    let per_slot = i64::from(ClaimRepository::LOCKS_PER_BULK_SLOT);
    // As many links as a writer takes without a slot.
    let per_transaction: i64 =
        sqlx::query_scalar("SELECT current_setting('max_locks_per_transaction')::int8")
            .fetch_one(&pool)
            .await
            .expect("setting");
    let few = per_transaction / 4;
    let some = stating("10.9999/links-few", few as usize);
    let (facts, slots, _) = link_locks_of(&pool, &server, &some, Public).await;
    assert_eq!((facts, slots), (few, (nodes + per_slot - 1) / per_slot));
    // Those are stored now.
    let many = stating("10.9999/links-many", 400);
    let (facts, slots, _) = link_locks_of(&pool, &server, &many, Public).await;
    assert_eq!(facts, 400 - few);
    assert_eq!(slots, (nodes + facts + per_slot - 1) / per_slot);

    // Its nodes are stored, so it asks for slots for its links alone.
    let more = long_document("10.9999/links-first", tag, 200, 800);
    let holder = hold_every_slot(&pool).await;
    let viewer = epigraph_mcp::tools::viewer::request_viewer(&server, None)
        .await
        .expect("stdio viewer");
    let links = || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM edges WHERE relationship = 'supports'")
            .fetch_one(&pool)
            .await
            .expect("count")
    };
    let before = links().await;
    let send = |doc: &DocumentExtraction| {
        let params = serde_json::from_value(serde_json::json!({
            "extraction": doc, "visibility": "public"
        }))
        .expect("params");
        epigraph_mcp::tools::ingestion::ingest_document_inline(&server, &viewer, params, None)
    };
    send(&many).await.expect("nothing of it is new");
    let refused = send(&more).await.expect_err("no slots");
    assert_eq!(refused.message, epigraph_db::BULK_CLAIMS_RETRY);
    assert_eq!(
        refused.data.as_ref().map(|d| (&d["code"], &d["retryable"])),
        Some((
            &serde_json::json!("lock_conflict"),
            &serde_json::json!(true)
        )),
        "{refused:?}"
    );
    assert_eq!(links().await, before, "nothing was written");
    holder.rollback().await.expect("free the slots");
    send(&more).await.expect("the same call lands");
    assert_eq!(links().await, before + 400);
}

/// A transaction that holds every bulk slot of this server.
async fn hold_every_slot(pool: &PgPool) -> sqlx::Transaction<'static, sqlx::Postgres> {
    let mut holder = pool.begin().await.expect("begin");
    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtext('epigraph.claim_dedup_bulk'), i)::text \
           FROM generate_series(1, (SELECT current_setting('max_locks_per_transaction')::int4 \
                * (current_setting('max_connections')::int4 \
                   + current_setting('max_prepared_transactions')::int4) / 2 / $1)) AS i",
    )
    .bind(i32::try_from(ClaimRepository::LOCKS_PER_BULK_SLOT).expect("slot"))
    .execute(&mut *holder)
    .await
    .expect("hold every slot");
    holder
}

async fn papers(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM papers")
        .fetch_one(pool)
        .await
        .expect("count")
}

/// A document that gets no bulk slots is refused with the retryable conflict,
/// word for word, and leaves nothing. Sent again when they are free, it lands.
#[sqlx::test(migrations = "../../migrations")]
async fn a_large_ingest_without_slots_answers_a_retryable_conflict(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let viewer = epigraph_mcp::tools::viewer::request_viewer(&server, None)
        .await
        .expect("stdio viewer");
    let holder = hold_every_slot(&pool).await;
    let doi = "10.9999/no-slots";
    let atoms: Vec<String> = (0..130).map(|n| format!("No slots atom {n}")).collect();
    let send = || {
        let params = serde_json::from_value(serde_json::json!({
            "extraction": extraction(doi, &atoms), "visibility": "private"
        }))
        .expect("params");
        epigraph_mcp::tools::ingestion::ingest_document_inline(&server, &viewer, params, None)
    };
    let refused = send().await.expect_err("no slots");
    assert_eq!(refused.message, epigraph_db::BULK_CLAIMS_RETRY);
    assert_eq!(
        refused.data.as_ref().map(|d| (&d["code"], &d["retryable"])),
        Some((
            &serde_json::json!("lock_conflict"),
            &serde_json::json!(true)
        )),
        "{refused:?}"
    );
    assert_eq!(papers(&pool).await, 0, "nothing was written");
    holder.rollback().await.expect("free the slots");
    send().await.expect("the same call lands");
    assert_eq!(papers(&pool).await, 1);
}

/// A queued ingest was already answered `queued`, so nobody would see that
/// refusal. It tries again by itself, and lands once the slots are free.
#[sqlx::test(migrations = "../../migrations")]
async fn a_queued_ingest_without_slots_tries_again_by_itself(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let viewer = epigraph_mcp::tools::viewer::request_viewer(&server, None)
        .await
        .expect("stdio viewer");
    let holder = hold_every_slot(&pool).await;
    let atoms: Vec<String> = (0..130).map(|n| format!("Queued atom {n}")).collect();
    let params = serde_json::from_value(serde_json::json!({
        "extraction": extraction("10.9999/queued-no-slots", &atoms),
        "visibility": "private", "wait": false
    }))
    .expect("params");
    epigraph_mcp::tools::ingestion::ingest_document_inline(&server, &viewer, params, None)
        .await
        .expect("queued");
    // Past the first try's wait.
    tokio::time::sleep(ClaimRepository::BULK_SLOT_WAIT + Duration::from_secs(4)).await;
    let atoms_stored = || async {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM claims WHERE content LIKE 'Queued atom %'",
        )
        .fetch_one(&pool)
        .await
        .expect("count")
    };
    assert_eq!(atoms_stored().await, 0);
    holder.rollback().await.expect("free the slots");
    for _ in 0..120 {
        if atoms_stored().await == 130 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    panic!("the queued ingest never landed");
}

fn token(agent: Uuid) -> epigraph_auth::AuthContext {
    epigraph_auth::AuthContext {
        client_id: Uuid::new_v4(),
        agent_id: Some(agent),
        owner_id: Some(Uuid::new_v4()),
        client_type: epigraph_auth::ClientType::Agent,
        scopes: vec!["claims:write".to_string()],
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    }
}

/// An ingest that waits for its bulk slots holds a connection of the server's
/// pool, so a server runs only a quarter of its pool's size of them (here one of
/// five), and one per author. The next one, inline, spine or queued, its author's
/// own or another's, is refused at once with an answer that says to retry, and
/// leaves nothing. When the first has ended it lands.
#[sqlx::test(migrations = "../../migrations")]
async fn an_ingest_past_the_servers_limit_is_refused_to_be_retried(pool: PgPool) {
    use epigraph_mcp::errors::{AUTHOR_WALK_RUNNING, TOO_MANY_WALKS};
    use epigraph_mcp::tools::ingestion::{ingest_document_inline, ingest_document_spine};
    let server = app_role_server(&pool).await;
    let session = server.clone();
    let (first, _) = fixture::seed_agent_with_group(&pool, "walks first").await;
    let (second, _) = fixture::seed_agent_with_group(&pool, "walks second").await;
    let holder = hold_every_slot(&pool).await;
    let send = |server: EpiGraphMcpFull, agent: Uuid, doi: String, spine: bool, atoms, wait| async move {
        let auth = token(agent);
        let viewer = epigraph_mcp::tools::viewer::request_viewer(&server, Some(&auth))
            .await
            .expect("viewer");
        let atoms: Vec<String> = (0..atoms).map(|n| format!("{doi} atom {n}")).collect();
        let mut params = serde_json::json!({
            "extraction": extraction(&doi, &atoms), "visibility": "private"
        });
        if spine {
            let params = serde_json::from_value(params).expect("params");
            ingest_document_spine(&server, &viewer, params, Some(&auth)).await
        } else {
            params["wait"] = serde_json::json!(wait);
            let params = serde_json::from_value(params).expect("params");
            ingest_document_inline(&server, &viewer, params, Some(&auth)).await
        }
    };
    send(
        server.clone(),
        first,
        "10.9999/walk-first".into(),
        false,
        130,
        false,
    )
    .await
    .expect("queued, and waits for its slots");

    for (agent, text) in [(first, AUTHOR_WALK_RUNNING), (second, TOO_MANY_WALKS)] {
        for (spine, wait) in [(false, true), (false, false), (true, true)] {
            // Another session of the same server.
            let refused = send(
                session.clone(),
                agent,
                "10.9999/walk-next".into(),
                spine,
                2,
                wait,
            )
            .await
            .expect_err("one runs");
            assert_eq!(refused.message, text, "spine={spine} wait={wait}");
            assert_eq!(
                refused.data,
                Some(serde_json::json!({
                    "kind": "unavailable", "code": null, "retryable": true
                }))
            );
        }
    }
    assert_eq!(papers(&pool).await, 0, "nothing was written");

    holder.rollback().await.expect("free the slots");
    for _ in 0..120 {
        match send(
            session.clone(),
            second,
            "10.9999/walk-next".into(),
            false,
            2,
            true,
        )
        .await
        {
            Ok(_) => {
                assert_eq!(papers(&pool).await, 2, "both landed");
                send(
                    session.clone(),
                    first,
                    "10.9999/walk-spine".into(),
                    true,
                    2,
                    true,
                )
                .await
                .expect("the first author is free again");
                return;
            }
            Err(e) => assert_eq!(e.message, TOO_MANY_WALKS),
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    panic!("the first ingest never ended");
}
