//! PR-21: does `seal` actually seal, and does it leave a shadow?
//!
//! # Why this file is corpus-wide and not column-by-column
//!
//! FINAL-PLAN §6.5.4 records a previous revision of seal-commit that wrote a
//! ciphertext row, replaced `claims.content` with a sentinel, nulled
//! `claims.embedding` — and stopped. It passed its own audit, because the audit
//! was written over `claims` alone. What it left behind is the reason this file
//! exists, and the shape of the test is the lesson: **one assertion is taken
//! against a dump of the WHOLE database rather than against a list of columns
//! somebody remembered to name.** A per-column suite can only ever be as
//! complete as the list its author was working from, and the failure being
//! guarded against is precisely an incomplete list.
//!
//! The per-column assertions are still here, because a dump grep says *nothing
//! survived* and not *the right thing happened*, and because they name the
//! side channels — length, token count, ciphertext modulus — that survive a
//! dump grep by construction.
//!
//! # The dump assertion carries a positive control, and that is not optional
//!
//! `pg_dump … | grep -c <nonce>` returning `0` is also what you get from a
//! `pg_dump` that failed, from a dump of the wrong database, and from a grep
//! whose pattern never matched anything. So the test seeds TWO nonces, seals
//! one claim and leaves the other alone, and asserts against the SAME dump that
//! the sealed nonce is absent and the unsealed one is present. It also asserts
//! `pg_dump`'s exit status explicitly, and FAILS rather than skipping when the
//! binary is missing: a side-channel test that silently does not run is worse
//! than no test, because it reports green.
//!
//! # The client half is played with the real crates
//!
//! Sealing is client-driven and the server never holds a key, so a test of the
//! server half has to produce ciphertext the way the client does — padded by
//! `epigraph_privacy::pad`, bound to `entity_id || epoch || field_tag`. Hand
//! rolling those bytes here would assert this file's idea of the wire format
//! rather than the one `epigraph-privatize` writes.

mod viewer_fixture;

use epigraph_db::repos::atlas_map::{AtlasHierarchy, AtlasMap, LevelDoc, NewMapRun};
use epigraph_db::repos::privatization::{
    seal_manifest_evidence_properties, split_unsealed_evidence_properties, PrivatizationRepository,
    SealCommitEvidence, SealCommitItem, SealCommitVersion, SealedMemberCluster,
    UnsealCommitEvidence, UnsealCommitItem, UnsealCommitVersion, SEALED_EVIDENCE_CONTENT_HASH_KEY,
};
use epigraph_db::repos::seal_map_rows::SealMapRowsRepository;
use epigraph_db::AtlasMapRepository;
use epigraph_privacy::{encryptor::FieldTag, pad, unpad};
use sqlx::PgPool;
use std::process::Command;
use uuid::Uuid;

/// The bucket every fixture in this file seals at. FINAL-PLAN §6.5.4's default
/// and `docs/tenancy/progress.json`'s `Q5_pad_to`.
const PAD_TO: u32 = 256;

/// The epoch key the fixture "unwraps". A real client derives it with
/// `epigraph_crypto::derive_epoch_key` from a KMS handle or a wrapped share;
/// the server never sees either, so for the server's half a fixed 32 bytes is
/// the same input.
const EPOCH_KEY: [u8; 32] = [0x5a; 32];

/// The group key epoch every fixture seals under.
const EPOCH: i32 = 0;

/// The derived-extraction tables a seal empties.
///
/// One list, used BOTH to calibrate the fixture and to assert the result, so a
/// table can never be asserted-about without also being seeded. Keeping them
/// separate is how an assertion goes vacuous: `count(*) = 0` over a table the
/// fixture never wrote is true before the seal as well as after it.
const DERIVED_TABLES: &[&str] = &[
    "triples",
    "entity_mentions",
    "experiment_entity_mentions",
    "reasoning_traces",
    "challenges",
    "experiment_triples",
    "claim_embeddings",
];

// =========================================================================
// Fixture
// =========================================================================

/// A keyed `team` group old enough and admin'd enough to be a seal target,
/// plus its author agent.
///
/// Backdated 48 h and given three admins because migration 081's
/// `epigraph_privatization_plan_guard` requires both of a plan's target group,
/// and `kind='team'` with an active key epoch because its `mode='seal'` arm
/// requires those too. The seal MUTATION does not consult the guard — but a
/// group this test could seal into and the production surface could not would
/// make every assertion here true of a state that can never occur.
struct World {
    author: Uuid,
    group: Uuid,
}

async fn seed_world(pool: &PgPool) -> World {
    let (author, _) = viewer_fixture::seed_agent_with_group(pool, "seal-author").await;
    let (admin_b, _) = viewer_fixture::seed_agent_with_group(pool, "seal-admin-b").await;
    let (admin_c, _) = viewer_fixture::seed_agent_with_group(pool, "seal-admin-c").await;

    let group: Uuid = sqlx::query_scalar(
        "INSERT INTO groups (display_name, did_key, public_key, kind, status, \
                             created_by_agent_id, created_at) \
         VALUES ('seal target', 'did:epigraph:team:' || gen_random_uuid()::text, \
                 $2, 'team', 'active', $1, now() - interval '48 hours') \
         RETURNING id",
    )
    .bind(author)
    .bind(vec![0x11u8; 32])
    .fetch_one(pool)
    .await
    .expect("seed team group");

    for agent in [author, admin_b, admin_c] {
        sqlx::query(
            "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
             VALUES ($1, $2, ''::bytea, 0, 'admin')",
        )
        .bind(group)
        .bind(agent)
        .execute(pool)
        .await
        .expect("seed admin membership");
    }

    sqlx::query("INSERT INTO group_key_epochs (group_id, epoch, status) VALUES ($1, $2, 'active')")
        .bind(group)
        .bind(EPOCH)
        .execute(pool)
        .await
        .expect("seed active key epoch");

    World { author, group }
}

/// A `pgvector` literal: `[v,v,…]` with `dims` entries.
fn vector_literal(dims: usize, value: f32) -> String {
    let mut s = String::with_capacity(dims * 4 + 2);
    s.push('[');
    for i in 0..dims {
        if i > 0 {
            s.push(',');
        }
        s.push_str(&value.to_string());
    }
    s.push(']');
    s
}

/// A `visibility='group'` claim owned by the seal target, with one
/// `claim_versions` row, one `evidence` row, and one row in each derived
/// extraction table the seal DELETEs.
///
/// Group-visible rather than public because migration 081's
/// `claim_encryption_no_public_sealed` refuses to seal a claim that is still
/// public: restrict first, then seal.
async fn seed_sealable_claim(pool: &PgPool, world: &World, content: &str) -> Uuid {
    seed_sealable_claim_as(pool, world, world.author, content).await
}

/// [`seed_sealable_claim`] with an explicit author.
///
/// Needed because `(content_hash, agent_id)` is a dedup key: two claims with
/// IDENTICAL plaintext — the fixture the `[private]` collision regression
/// requires — must not share an author before they are sealed. Through
/// migration 149 `uq_claims_content_hash_agent` enforced that in the
/// database; from 150 the app-layer dedup lock does.
async fn seed_sealable_claim_as(pool: &PgPool, world: &World, author: Uuid, content: &str) -> Uuid {
    let claim = viewer_fixture::seed_group_claim(pool, author, world.group, content).await;

    sqlx::query(
        "INSERT INTO claim_versions (claim_id, version_number, content, truth_value, \
                                     created_by, visibility, owner_group_id) \
         VALUES ($1, 1, $2, 0.8, $3, 'group', $4)",
    )
    .bind(claim)
    .bind(content)
    .bind(author)
    .bind(world.group)
    .execute(pool)
    .await
    .expect("seed claim version");

    let evidence = viewer_fixture::seed_evidence(pool, claim, "document").await;
    sqlx::query("UPDATE evidence SET raw_content = $2, properties = $3 WHERE id = $1")
        .bind(evidence)
        .bind(content)
        .bind(serde_json::json!({ "source": content }))
        .execute(pool)
        .await
        .expect("give the evidence plaintext");

    // The trace's own `explanation` carries the CONTENT, not the fixture's
    // fixed string. `reasoning_traces.explanation` is a §6.5.4 leak surface, and
    // a trace seeded with boilerplate would satisfy the row-count assertion
    // while telling the `pg_dump` grep nothing.
    let trace = viewer_fixture::seed_reasoning_trace(pool, claim, "deductive").await;
    sqlx::query("UPDATE reasoning_traces SET explanation = $2 WHERE id = $1")
        .bind(trace)
        .bind(content)
        .execute(pool)
        .await
        .expect("give the trace the content");

    let entity: Uuid = sqlx::query_scalar(
        "INSERT INTO entities (canonical_name, type_top) VALUES ($1, 'Concept') RETURNING id",
    )
    .bind(format!("entity for {claim}"))
    .fetch_one(pool)
    .await
    .expect("seed entity");

    sqlx::query(
        "INSERT INTO triples (claim_id, subject_id, predicate, object_literal, confidence, \
                              extractor) \
         VALUES ($1, $2, 'mentions', $3, 0.9, 'test')",
    )
    .bind(claim)
    .bind(entity)
    .bind(content)
    .execute(pool)
    .await
    .expect("seed triple");

    // Both mention tables. `experiment_entity_mentions` is the one FINAL-PLAN
    // §6.5.4's DELETE list omits, and it carries the same `surface_form` the
    // list's `entity_mentions` does.
    sqlx::query(
        "INSERT INTO entity_mentions (claim_id, entity_id, surface_form, mention_role, \
                                      confidence, extractor) \
         VALUES ($1, $2, $3, 'subject', 0.9, 'test')",
    )
    .bind(claim)
    .bind(entity)
    .bind(content)
    .execute(pool)
    .await
    .expect("seed entity mention");

    let experiment_entity: Uuid = sqlx::query_scalar(
        "INSERT INTO experiment_entities (canonical_name, entity_type) \
         VALUES ($1, 'concept') RETURNING id",
    )
    .bind(format!("experiment entity for {claim}"))
    .fetch_one(pool)
    .await
    .expect("seed experiment entity");

    sqlx::query(
        "INSERT INTO experiment_entity_mentions (claim_id, entity_id, surface_form, \
                                                 mention_role, confidence) \
         VALUES ($1, $2, $3, 'subject', 0.9)",
    )
    .bind(claim)
    .bind(experiment_entity)
    .bind(content)
    .execute(pool)
    .await
    .expect("seed experiment entity mention");

    sqlx::query(
        "INSERT INTO challenges (claim_id, challenge_type, explanation, challenger_id, \
                                 visibility, owner_group_id) \
         VALUES ($1, 'methodological', $2, $3, 'group', $4)",
    )
    .bind(claim)
    .bind(content)
    .bind(author)
    .bind(world.group)
    .execute(pool)
    .await
    .expect("seed challenge");

    sqlx::query(
        "INSERT INTO experiment_triples (claim_id, subject_entity_id, predicate, \
                                         object_entity_id, confidence, visibility, \
                                         owner_group_id) \
         VALUES ($1, $2, $3, $2, 0.9, 'group', $4)",
    )
    .bind(claim)
    .bind(experiment_entity)
    .bind(content)
    .bind(world.group)
    .execute(pool)
    .await
    .expect("seed experiment triple");

    // A plaintext-derived ANN vector on BOTH vector columns, on both the claim
    // and its evidence. `embedding_3072` is absent from §6.5.4's TCB table and
    // is live in this schema; a seal that nulls one and not the other keeps a
    // plaintext-derived vector on a sealed row.
    for (table, id) in [("claims", claim), ("evidence", evidence)] {
        sqlx::query(&format!(
            "UPDATE {table} SET embedding = $2::vector, embedding_3072 = $3::vector \
              WHERE id = $1"
        ))
        .bind(id)
        .bind(vector_literal(1536, 0.5))
        .bind(vector_literal(3072, 0.25))
        .execute(pool)
        .await
        .expect("seed embeddings");
    }

    // The same content in the per-space store (420).
    sqlx::query(
        "INSERT INTO claim_embeddings (claim_id, space_id, vector) \
         SELECT $1, id, $2::vector FROM embedding_spaces WHERE name = 'openai-3-small-1536'",
    )
    .bind(claim)
    .bind(vector_literal(1536, 0.5))
    .execute(pool)
    .await
    .expect("seed a per-space vector");

    claim
}

/// Encrypt one claim's whole TCB, exactly as the CLI does.
async fn seal_payload(pool: &PgPool, claim: Uuid) -> SealCommitItem {
    let (content, labels, properties): (String, Vec<String>, serde_json::Value) =
        sqlx::query_as("SELECT content, labels, properties FROM claims WHERE id = $1")
            .bind(claim)
            .fetch_one(pool)
            .await
            .expect("read the plaintext");

    let ct = |bytes: &[u8], entity: Uuid, tag: FieldTag| -> Vec<u8> {
        let padded = pad(bytes, PAD_TO).expect("pad");
        epigraph_privacy::encrypt_content(&padded, &EPOCH_KEY, entity, EPOCH as u32, tag)
            .expect("encrypt")
            .to_bytes()
    };

    let content_ct = ct(content.as_bytes(), claim, FieldTag::Content);
    let content_hash = blake3::hash(&content_ct).as_bytes().to_vec();

    let versions: Vec<(Uuid, String)> =
        sqlx::query_as("SELECT id, content FROM claim_versions WHERE claim_id = $1 ORDER BY id")
            .bind(claim)
            .fetch_all(pool)
            .await
            .expect("read versions");

    // `source_url` and `content_hash` are folded into the properties the CLI
    // encrypts, as the seal manifest serves them.
    let evidence: Vec<(Uuid, Option<String>, serde_json::Value)> = sqlx::query_as::<
        _,
        (
            Uuid,
            Option<String>,
            serde_json::Value,
            Option<String>,
            Vec<u8>,
        ),
    >(
        "SELECT id, raw_content, properties, source_url, content_hash FROM evidence \
              WHERE claim_id = $1 ORDER BY id",
    )
    .bind(claim)
    .fetch_all(pool)
    .await
    .expect("read evidence")
    .into_iter()
    .map(|(id, raw, props, url, hash)| {
        (
            id,
            raw,
            seal_manifest_evidence_properties(&props, url.as_deref(), &hash),
        )
    })
    .collect();

    SealCommitItem {
        claim_id: claim,
        content_ct,
        labels_ct: ct(
            serde_json::to_string(&labels).unwrap().as_bytes(),
            claim,
            FieldTag::Labels,
        ),
        properties_ct: ct(
            properties.to_string().as_bytes(),
            claim,
            FieldTag::Properties,
        ),
        content_hash,
        versions: versions
            .into_iter()
            .map(|(id, content)| SealCommitVersion {
                content_ct: ct(content.as_bytes(), id, FieldTag::VersionContent),
                id,
            })
            .collect(),
        evidence: evidence
            .into_iter()
            .map(|(id, raw, props)| SealCommitEvidence {
                content_ct: ct(
                    raw.unwrap_or_default().as_bytes(),
                    id,
                    FieldTag::EvidenceContent,
                ),
                properties_ct: ct(
                    props.to_string().as_bytes(),
                    id,
                    FieldTag::EvidenceProperties,
                ),
                id,
            })
            .collect(),
    }
}

/// Run the seal mutation for `items` on a bypass connection.
async fn commit_seal(pool: &PgPool, world: &World, items: &[SealCommitItem]) -> Vec<Uuid> {
    let (scoped, _viewer) = viewer_fixture::bypass(pool).await;
    let (mut conn, _lease) = scoped
        .unscoped_for_maintenance(epigraph_db::visibility::SystemReason::PrivatizationApply)
        .await
        .expect("maintenance connection");
    let mut tx = sqlx::Connection::begin(&mut *conn)
        .await
        .expect("begin seal tx");
    let sealed =
        PrivatizationRepository::seal_claims_conn(&mut tx, world.group, EPOCH, items, None)
            .await
            .expect("seal");
    tx.commit().await.expect("commit seal");
    sealed
}

// =========================================================================
// Tests
// =========================================================================

/// Every per-column side channel §6.5.4 names, on one sealed claim.
#[sqlx::test(migrations = "../../migrations")]
async fn a_sealed_claim_keeps_no_plaintext_derived_column(pool: PgPool) {
    let world = seed_world(&pool).await;
    let claim = seed_sealable_claim(&pool, &world, "a confidential finding about a molecule").await;

    // CALIBRATION, BEFORE THE SEAL. Every table the loop below asserts is empty
    // must be NON-empty first. This is the exact failure the file's own thesis
    // names: an assertion list longer than the fixture's list passes trivially
    // for the difference, and the tables that go uncovered that way are the ones
    // nobody remembered to seed — which is the same set nobody remembered to
    // delete.
    for table in DERIVED_TABLES {
        let n: i64 =
            sqlx::query_scalar(&format!("SELECT count(*) FROM {table} WHERE claim_id = $1"))
                .bind(claim)
                .fetch_one(&pool)
                .await
                .expect("calibrate derived rows");
        assert_eq!(n, 1, "the fixture must seed a {table} row before the seal");
    }

    // `evidence.source_url` is plaintext the seal must take too. The fixture's
    // evidence has none, so give it one, and CALIBRATE it like the tables above.
    sqlx::query(
        "UPDATE evidence SET source_url = 'https://example.org/sealed' WHERE claim_id = $1",
    )
    .bind(claim)
    .execute(&pool)
    .await
    .expect("give the evidence a URL");
    let urls_before: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM evidence WHERE claim_id = $1 AND source_url IS NOT NULL",
    )
    .bind(claim)
    .fetch_one(&pool)
    .await
    .expect("calibrate evidence URLs");
    assert!(
        urls_before > 0,
        "the fixture must carry an evidence URL before the seal"
    );

    let payload = seal_payload(&pool, claim).await;
    let sealed = commit_seal(&pool, &world, std::slice::from_ref(&payload)).await;
    assert_eq!(sealed, vec![claim], "the seal reported the claim it sealed");

    let (content, n_tokens, embedding_present, embedding_3072_present, hash): (
        String,
        Option<i32>,
        bool,
        bool,
        Vec<u8>,
    ) = sqlx::query_as(
        "SELECT content, array_length(tsvector_to_array(content_tsv), 1), \
                embedding IS NOT NULL, embedding_3072 IS NOT NULL, content_hash \
           FROM claims WHERE id = $1",
    )
    .bind(claim)
    .fetch_one(&pool)
    .await
    .expect("read the sealed claim");

    assert_eq!(content, format!("[sealed:x{}]", claim.simple()));
    // The lexical side channel, and it is measured as a CONSTANT rather than as
    // a bound. `<= 2` is the plan's phrasing; the property is that the token
    // count does not vary with the id, because a count that did would be a
    // per-row signal in the GIN index. `assert_eq!` is what catches a sentinel
    // format whose token count is merely usually two — which is what the
    // hyphen-stripped-but-unprefixed spelling turned out to be.
    assert_eq!(
        n_tokens,
        Some(2),
        "the sentinel must lex to exactly two tokens, got {n_tokens:?} for {content}"
    );
    assert!(!embedding_present, "a sealed claim keeps no ANN vector");
    assert!(
        !embedding_3072_present,
        "a sealed claim keeps no 3072-d ANN vector either — the column §6.5.4's TCB table omits"
    );
    assert_eq!(
        hash,
        blake3::hash(&payload.content_ct).as_bytes().to_vec(),
        "content_hash is BLAKE3 over the ciphertext"
    );

    let (labels, properties): (Vec<String>, serde_json::Value) =
        sqlx::query_as("SELECT labels, properties FROM claims WHERE id = $1")
            .bind(claim)
            .fetch_one(&pool)
            .await
            .expect("read labels and properties");
    assert!(labels.is_empty(), "labels are emptied, not merely hidden");
    assert_eq!(properties, serde_json::json!({}));

    // `claim_versions` — the survivor §6.5.4 names first, and the one a
    // column-by-column suite written from the claims table alone would miss.
    let versions: Vec<String> =
        sqlx::query_scalar("SELECT content FROM claim_versions WHERE claim_id = $1")
            .bind(claim)
            .fetch_all(&pool)
            .await
            .expect("read versions");
    assert!(!versions.is_empty(), "the fixture seeded a version row");
    for v in &versions {
        assert_eq!(v, &format!("[sealed:x{}]", claim.simple()));
    }

    // Evidence, on both vector columns and the URL column.
    type SealedEvidenceRow = (
        Option<String>,
        bool,
        bool,
        serde_json::Value,
        Option<String>,
    );
    let evidence: Vec<SealedEvidenceRow> = sqlx::query_as(
        "SELECT raw_content, embedding IS NOT NULL, embedding_3072 IS NOT NULL, properties, \
                    source_url \
               FROM evidence WHERE claim_id = $1",
    )
    .bind(claim)
    .fetch_all(&pool)
    .await
    .expect("read evidence");
    assert!(!evidence.is_empty(), "the fixture seeded an evidence row");
    for (raw, emb, emb3072, props, url) in &evidence {
        assert_eq!(raw.as_deref(), Some("[sealed]"));
        assert!(!emb, "sealed evidence keeps no ANN vector");
        assert!(!emb3072, "sealed evidence keeps no 3072-d ANN vector");
        assert_eq!(props, &serde_json::json!({}));
        assert_eq!(url, &None, "sealed evidence keeps no plaintext source_url");
    }

    // The derived extractions are gone, INCLUDING the table §6.5.4's list omits.
    for table in DERIVED_TABLES {
        let n: i64 =
            sqlx::query_scalar(&format!("SELECT count(*) FROM {table} WHERE claim_id = $1"))
                .bind(claim)
                .fetch_one(&pool)
                .await
                .expect("count derived rows");
        assert_eq!(
            n, 0,
            "{table} still carries a derived row for a sealed claim"
        );
    }
}

/// The audit clause the previous revision got wrong: zero on BOTH tables.
#[sqlx::test(migrations = "../../migrations")]
async fn sealed_with_embedding_is_zero_on_claims_and_on_evidence(pool: PgPool) {
    let world = seed_world(&pool).await;
    let claim = seed_sealable_claim(&pool, &world, "an embedded confidential finding").await;
    // Another group's row on the claim, with its own embedding. The seal leaves
    // it in plaintext (ruling R-78), so its vector is legitimate and the
    // evidence clause must not count it.
    let (_other, other_group) = viewer_fixture::seed_agent_with_group(&pool, "audit-held").await;
    let held = seed_held_evidence(&pool, claim, other_group, "another group's embedded row").await;
    sqlx::query(
        "UPDATE evidence SET embedding = $2::vector, embedding_3072 = $3::vector WHERE id = $1",
    )
    .bind(held)
    .bind(vector_literal(1536, 0.5))
    .bind(vector_literal(3072, 0.25))
    .execute(&pool)
    .await
    .expect("embed the held row");

    // CALIBRATION. Before the seal both clauses must be NON-zero, or a green
    // result after it proves only that the fixture never embedded anything.
    let before_claims: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM claims c WHERE c.id = $1 \
           AND (c.embedding IS NOT NULL OR c.embedding_3072 IS NOT NULL)",
    )
    .bind(claim)
    .fetch_one(&pool)
    .await
    .expect("calibrate claims");
    let before_evidence: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM evidence e WHERE e.claim_id = $1 \
           AND (e.embedding IS NOT NULL OR e.embedding_3072 IS NOT NULL)",
    )
    .bind(claim)
    .fetch_one(&pool)
    .await
    .expect("calibrate evidence");
    assert_eq!(before_claims, 1, "the fixture must embed the claim");
    assert_eq!(
        before_evidence, 2,
        "the fixture must embed the owner's evidence and the held row"
    );

    let payload = seal_payload(&pool, claim).await;
    commit_seal(&pool, &world, &[payload]).await;

    // The CLAUDE.md clause, both halves, both vector columns.
    let claims_gap: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM claims c \
          WHERE (c.embedding IS NOT NULL OR c.embedding_3072 IS NOT NULL) \
            AND EXISTS (SELECT 1 FROM claim_encryption ce WHERE ce.claim_id = c.id)",
    )
    .fetch_one(&pool)
    .await
    .expect("sealed_with_embedding over claims");
    let evidence_gap: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM evidence e \
          WHERE (e.embedding IS NOT NULL OR e.embedding_3072 IS NOT NULL) \
            AND EXISTS (SELECT 1 FROM evidence_encryption ee WHERE ee.evidence_id = e.id)",
    )
    .fetch_one(&pool)
    .await
    .expect("sealed_with_embedding over evidence");

    assert_eq!(claims_gap, 0);
    assert_eq!(
        evidence_gap, 0,
        "the evidence clause counts only rows that are themselves sealed; another group's \
         plaintext row on a sealed claim keeps its vector legitimately"
    );
    let held_embedded: bool = sqlx::query_scalar(
        "SELECT embedding IS NOT NULL AND embedding_3072 IS NOT NULL FROM evidence WHERE id = $1",
    )
    .bind(held)
    .fetch_one(&pool)
    .await
    .expect("read the held row");
    assert!(
        held_embedded,
        "fixture: the held row kept its vectors through the seal"
    );
}

/// Length and hash: the two properties the sentinel format exists to give.
#[sqlx::test(migrations = "../../migrations")]
async fn ciphertext_length_and_content_hash_leak_nothing_about_the_plaintext(pool: PgPool) {
    let world = seed_world(&pool).await;

    // Two claims of wildly different length, and two whose plaintext is
    // IDENTICAL. The identical pair is the `[private]` collision regression:
    // a hash taken over a fixed sentinel would make them collide on the
    // `(content_hash, agent_id)` dedup key (`uq_claims_content_hash_agent`
    // through migration 149, the app-layer dedup lock from 150).
    let short = seed_sealable_claim(&pool, &world, "x").await;
    let long = seed_sealable_claim(&pool, &world, &"y".repeat(200)).await;
    let (twin_author, _) = viewer_fixture::seed_agent_with_group(&pool, "seal-twin").await;
    let twin_a = seed_sealable_claim(&pool, &world, "the very same words").await;
    let twin_b = seed_sealable_claim_as(&pool, &world, twin_author, "the very same words").await;

    let mut payloads = Vec::new();
    for claim in [short, long, twin_a, twin_b] {
        payloads.push(seal_payload(&pool, claim).await);
    }
    let sealed = commit_seal(&pool, &world, &payloads).await;
    assert_eq!(sealed.len(), 4);

    let lengths: Vec<(Uuid, i32)> = sqlx::query_as(
        "SELECT claim_id, octet_length(encrypted_content) FROM claim_encryption \
          WHERE claim_id = ANY($1) ORDER BY claim_id",
    )
    .bind(&sealed)
    .fetch_all(&pool)
    .await
    .expect("read ciphertext lengths");
    assert_eq!(lengths.len(), 4);
    for (id, len) in &lengths {
        assert_eq!(
            len % PAD_TO as i32,
            0,
            "octet_length(encrypted_content) % pad_to must be 0 for {id}, got {len}"
        );
    }
    let by_id = |want: Uuid| lengths.iter().find(|(id, _)| *id == want).unwrap().1;
    assert_eq!(
        by_id(short),
        by_id(long),
        "a 1-byte and a 200-byte plaintext must store the same ciphertext length at pad_to=256"
    );

    // `length(content)` is constant modulo the uuid, and the uuid is fixed
    // width, so it is constant outright.
    let content_lengths: Vec<i32> =
        sqlx::query_scalar("SELECT length(content) FROM claims WHERE id = ANY($1)")
            .bind(&sealed)
            .fetch_all(&pool)
            .await
            .expect("read sentinel lengths");
    assert_eq!(
        content_lengths
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        1
    );

    let hashes: Vec<Vec<u8>> =
        sqlx::query_scalar("SELECT content_hash FROM claims WHERE id = ANY($1)")
            .bind(vec![twin_a, twin_b])
            .fetch_all(&pool)
            .await
            .expect("read twin hashes");
    assert_eq!(hashes.len(), 2);
    assert_ne!(
        hashes[0], hashes[1],
        "two sealed claims with identical plaintext must not share a content_hash"
    );
}

/// The corpus-wide regression: nothing of the sealed plaintext survives
/// anywhere in the database.
#[sqlx::test(migrations = "../../migrations")]
async fn no_trace_of_a_sealed_claim_survives_a_full_data_dump(pool: PgPool) {
    let world = seed_world(&pool).await;

    // Two distinct 32-byte nonces. One claim is sealed; the other is the
    // POSITIVE CONTROL, and without it a broken `pg_dump` invocation would pass
    // this test.
    let sealed_nonce = format!("nonce{}", Uuid::new_v4().simple());
    let control_nonce = format!("nonce{}", Uuid::new_v4().simple());
    let sealed_claim =
        seed_sealable_claim(&pool, &world, &format!("secret text {sealed_nonce} ends")).await;
    let control =
        seed_sealable_claim(&pool, &world, &format!("public text {control_nonce} ends")).await;

    // `evidence.source_url` is a separate column with separate nonces, so the
    // control proves the dump reaches THIS column: the content nonces above are
    // in every other plaintext column already.
    let sealed_url_nonce = format!("nonce{}", Uuid::new_v4().simple());
    let control_url_nonce = format!("nonce{}", Uuid::new_v4().simple());
    for (claim, nonce) in [
        (sealed_claim, &sealed_url_nonce),
        (control, &control_url_nonce),
    ] {
        sqlx::query("UPDATE evidence SET source_url = $2 WHERE claim_id = $1")
            .bind(claim)
            .bind(format!("https://example.org/{nonce}"))
            .execute(&pool)
            .await
            .expect("give the evidence a URL");
    }

    let payload = seal_payload(&pool, sealed_claim).await;
    commit_seal(&pool, &world, &[payload]).await;

    let url = viewer_fixture::database_url_for(&pool).await;
    let out = Command::new("pg_dump")
        .arg("--data-only")
        .arg("--no-owner")
        .arg(&url)
        .output()
        .expect(
            "pg_dump must be on PATH. This assertion is the only corpus-wide control in the \
             suite; skipping it when the binary is absent would report green over an untested \
             seal.",
        );
    assert!(
        out.status.success(),
        "pg_dump failed ({}): {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    let dump = String::from_utf8_lossy(&out.stdout);
    assert!(
        dump.len() > 1024,
        "the dump is {} bytes, which is too small to have contained the fixture — the grep below \
         would pass vacuously",
        dump.len()
    );

    assert!(
        dump.matches(&control_nonce).count() > 0,
        "the POSITIVE CONTROL is missing from the dump: the instrument cannot detect plaintext, \
         so its silence about the sealed nonce means nothing"
    );
    assert_eq!(
        dump.matches(&sealed_nonce).count(),
        0,
        "the sealed claim's plaintext survives somewhere in the dump"
    );
    assert!(
        dump.matches(&control_url_nonce).count() > 0,
        "the POSITIVE CONTROL for evidence.source_url is missing from the dump"
    );
    assert_eq!(
        dump.matches(&sealed_url_nonce).count(),
        0,
        "the sealed claim's evidence URL survives in plaintext in the dump"
    );
}

/// Unseal restores the row, regenerates `content_tsv` with no code, and drops
/// the ciphertext.
#[sqlx::test(migrations = "../../migrations")]
async fn unseal_restores_the_row_and_the_generated_tsvector(pool: PgPool) {
    let world = seed_world(&pool).await;
    let plaintext = "a reversible confidential finding";
    let claim = seed_sealable_claim(&pool, &world, plaintext).await;
    let payload = seal_payload(&pool, claim).await;
    commit_seal(&pool, &world, std::slice::from_ref(&payload)).await;

    // The client's half of unseal: read the manifest, decrypt, unpad.
    let (scoped, _viewer) = viewer_fixture::bypass(&pool).await;
    let (mut conn, _lease) = scoped
        .unscoped_for_maintenance(epigraph_db::visibility::SystemReason::PrivatizationApply)
        .await
        .expect("maintenance connection");

    let recovered = {
        let decrypted = epigraph_privacy::decrypt_content(
            &epigraph_crypto::EncryptedPayload::from_bytes(&payload.content_ct).unwrap(),
            &EPOCH_KEY,
            claim,
            EPOCH as u32,
            FieldTag::Content,
        )
        .expect("decrypt");
        String::from_utf8(unpad(&decrypted, PAD_TO).expect("unpad")).expect("utf8")
    };
    assert_eq!(recovered, plaintext, "the ceremony round-trips");

    let versions: Vec<UnsealCommitVersion> = payload
        .versions
        .iter()
        .map(|v| UnsealCommitVersion {
            id: v.id,
            content: plaintext.to_string(),
        })
        .collect();
    let evidence: Vec<UnsealCommitEvidence> = payload
        .evidence
        .iter()
        .map(|e| UnsealCommitEvidence {
            id: e.id,
            raw_content: Some(plaintext.to_string()),
            properties: serde_json::json!({ "source": plaintext }),
        })
        .collect();

    let mut tx = sqlx::Connection::begin(&mut *conn)
        .await
        .expect("begin unseal tx");
    let restored = PrivatizationRepository::unseal_claims_conn(
        &mut tx,
        world.group,
        &[UnsealCommitItem {
            claim_id: claim,
            content: recovered.clone(),
            content_hash: blake3::hash(recovered.as_bytes()).as_bytes().to_vec(),
            labels: vec!["restored".to_string()],
            properties: serde_json::json!({ "back": true }),
            versions,
            evidence,
        }],
    )
    .await
    .expect("unseal");
    tx.commit().await.expect("commit unseal");
    assert_eq!(restored, vec![claim]);
    drop(conn);

    let (content, tokens, labels, properties): (
        String,
        Option<i32>,
        Vec<String>,
        serde_json::Value,
    ) = sqlx::query_as(
        "SELECT content, array_length(tsvector_to_array(content_tsv), 1), labels, properties \
               FROM claims WHERE id = $1",
    )
    .bind(claim)
    .fetch_one(&pool)
    .await
    .expect("read the unsealed claim");
    assert_eq!(content, plaintext);
    assert!(
        tokens.unwrap_or(0) > 2,
        "content_tsv must regenerate from the restored content with no bespoke code, got {tokens:?}"
    );
    assert_eq!(labels, vec!["restored".to_string()]);
    assert_eq!(properties, serde_json::json!({ "back": true }));

    let ciphertext_rows: i64 =
        sqlx::query_scalar("SELECT count(*) FROM claim_encryption WHERE claim_id = $1")
            .bind(claim)
            .fetch_one(&pool)
            .await
            .expect("count ciphertext rows");
    assert_eq!(ciphertext_rows, 0, "unseal drops the ciphertext row");

    // The embedding is NOT restored: the vector was destroyed, not stashed, and
    // the caller enqueues an embedding job. Asserted so nobody later reads the
    // NULL as a bug and "fixes" it by retaining the vector through a seal.
    let embedding_present: bool =
        sqlx::query_scalar("SELECT embedding IS NOT NULL FROM claims WHERE id = $1")
            .bind(claim)
            .fetch_one(&pool)
            .await
            .expect("read embedding");
    assert!(!embedding_present);
}

/// The seal writes the per-row digest sentinel exactly, and unseal takes a
/// restored body row's digest from the BODY, not from the carrier the client
/// sends back (backlog 12b68201).
///
/// The carrier (`$sealed_content_hash` inside the encrypted properties) exists
/// for a body-less row, whose writer-supplied digest the server cannot rebuild.
/// For a row with a body it is redundant, and trusting it lets an unsealing
/// client store a digest that is not BLAKE3 of the body it restores: the
/// `content_hash` = BLAKE3(`raw_content`) convention every evidence row keeps
/// (`POST /api/v1/evidence` refuses a mismatch) would be false for that row.
#[sqlx::test(migrations = "../../migrations")]
async fn unseal_derives_a_body_rows_digest_from_the_body_not_the_carrier(pool: PgPool) {
    use sha2::Digest;
    let world = seed_world(&pool).await;
    let plaintext = "a confidential finding whose digest follows its body";
    let claim = seed_sealable_claim(&pool, &world, plaintext).await;
    let payload = seal_payload(&pool, claim).await;
    commit_seal(&pool, &world, std::slice::from_ref(&payload)).await;

    let sealed: Vec<(Uuid, Vec<u8>)> =
        sqlx::query_as("SELECT id, content_hash FROM evidence WHERE claim_id = $1 ORDER BY id")
            .bind(claim)
            .fetch_all(&pool)
            .await
            .expect("read sealed digests");
    assert!(!sealed.is_empty(), "fixture: the claim has evidence");
    for (id, hash) in &sealed {
        let token = format!("[sealed:x{}]", id.simple());
        assert_eq!(
            hash.as_slice(),
            sha2::Sha256::digest(token.as_bytes()).as_slice(),
            "the seal writes SHA-256 of the row's id token, the expression 171's backfill uses"
        );
    }

    let forged = hex::encode(blake3::hash(b"a digest of some other body").as_bytes());
    let (scoped, _viewer) = viewer_fixture::bypass(&pool).await;
    let (mut conn, _lease) = scoped
        .unscoped_for_maintenance(epigraph_db::visibility::SystemReason::PrivatizationApply)
        .await
        .expect("maintenance connection");
    let mut tx = sqlx::Connection::begin(&mut *conn)
        .await
        .expect("begin unseal tx");
    PrivatizationRepository::unseal_claims_conn(
        &mut tx,
        world.group,
        &[UnsealCommitItem {
            claim_id: claim,
            content: plaintext.to_string(),
            content_hash: blake3::hash(plaintext.as_bytes()).as_bytes().to_vec(),
            labels: vec![],
            properties: serde_json::json!({}),
            versions: payload
                .versions
                .iter()
                .map(|v| UnsealCommitVersion {
                    id: v.id,
                    content: plaintext.to_string(),
                })
                .collect(),
            evidence: payload
                .evidence
                .iter()
                .map(|e| UnsealCommitEvidence {
                    id: e.id,
                    raw_content: Some(plaintext.to_string()),
                    properties: serde_json::json!({
                        "source": plaintext,
                        SEALED_EVIDENCE_CONTENT_HASH_KEY: forged,
                    }),
                })
                .collect(),
        }],
    )
    .await
    .expect("unseal");
    tx.commit().await.expect("commit unseal");
    drop(conn);

    let restored: Vec<(Vec<u8>, serde_json::Value)> = sqlx::query_as(
        "SELECT content_hash, properties FROM evidence WHERE claim_id = $1 ORDER BY id",
    )
    .bind(claim)
    .fetch_all(&pool)
    .await
    .expect("read restored evidence");
    for (hash, properties) in restored {
        assert_eq!(
            hash,
            blake3::hash(plaintext.as_bytes()).as_bytes().to_vec(),
            "a restored body row's digest is BLAKE3 of its body, whatever digest the \
             unsealing client carried"
        );
        assert!(
            properties.get(SEALED_EVIDENCE_CONTENT_HASH_KEY).is_none(),
            "the carrier key is stripped: {properties}"
        );
    }
}

/// A `properties` value that is not a JSON object has no key to carry the URL
/// or the digest under: the manifest serves it unchanged and the split finds
/// neither (so unseal falls back to the body's digest, or keeps the sentinel).
#[test]
fn non_object_evidence_properties_carry_nothing_through_a_seal() {
    let props = serde_json::json!(["not", "an", "object"]);
    let served = seal_manifest_evidence_properties(&props, Some("https://x.test/a"), &[7u8; 32]);
    assert_eq!(served, props, "served unchanged");
    let split = split_unsealed_evidence_properties(&served);
    assert_eq!(split.properties, props);
    assert_eq!(split.source_url, None);
    assert_eq!(split.content_hash, None);

    let object = seal_manifest_evidence_properties(
        &serde_json::json!({ "k": 1 }),
        Some("https://x.test/a"),
        &[7u8; 32],
    );
    let split = split_unsealed_evidence_properties(&object);
    assert_eq!(split.properties, serde_json::json!({ "k": 1 }));
    assert_eq!(split.source_url.as_deref(), Some("https://x.test/a"));
    assert_eq!(
        split.content_hash,
        Some(vec![7u8; 32]),
        "an object carries both"
    );
}

/// The seal mutation and the commit's TCB shape skip evidence a group other
/// than the claim's owner holds on the claim (operator ruling R-78: "evidence
/// can bear on multiple claims"), even when the commit names that row.
///
/// The route's own manifest never serves such a row (the API twin,
/// `privatization_seal.rs::a_seal_encrypts_only_the_claim_owners_evidence`);
/// this pins the two repository halves on their own, so a client that builds
/// its commit some other way still cannot seal another group's row.
#[sqlx::test(migrations = "../../migrations")]
async fn the_seal_skips_evidence_another_group_holds_on_the_claim(pool: PgPool) {
    let world = seed_world(&pool).await;
    let claim = seed_sealable_claim(&pool, &world, "a claim with another group's evidence").await;
    let (_other, other_group) = viewer_fixture::seed_agent_with_group(&pool, "r78-held").await;
    let body = format!("another group's evidence {}", Uuid::new_v4());
    let held: Uuid = sqlx::query_scalar(
        "INSERT INTO evidence (content_hash, evidence_type, raw_content, claim_id) \
         VALUES ($1, 'document', $2, $3) RETURNING id",
    )
    .bind(blake3::hash(body.as_bytes()).as_bytes().as_slice())
    .bind(&body)
    .bind(claim)
    .fetch_one(&pool)
    .await
    .expect("seed the held row");
    sqlx::query(
        "INSERT INTO evidence_visibility_pins (evidence_id, pinned_by, reason) \
         VALUES ($1, $2, 'test: held by another group')",
    )
    .bind(held)
    .bind(Uuid::new_v4())
    .execute(&pool)
    .await
    .expect("pin the held row");
    sqlx::query("UPDATE evidence SET owner_group_id = $2 WHERE id = $1")
        .bind(held)
        .bind(other_group)
        .execute(&pool)
        .await
        .expect("hold the row in the other group");

    let mut conn = pool.acquire().await.expect("acquire");
    let shape = PrivatizationRepository::seal_commit_rows_conn(&mut conn, &[claim], None)
        .await
        .expect("tcb shape");
    drop(conn);
    assert_eq!(shape.len(), 1);
    assert!(
        !shape[0].evidence.iter().any(|e| e.id == held),
        "the commit's TCB must not require another group's evidence"
    );
    assert_eq!(shape[0].evidence.len(), 1, "the owner's own row is in it");

    // `seal_payload` reads every evidence row of the claim, the held one too.
    let payload = seal_payload(&pool, claim).await;
    assert!(payload.evidence.iter().any(|e| e.id == held));
    commit_seal(&pool, &world, std::slice::from_ref(&payload)).await;

    let (raw, hash, sealed): (Option<String>, Vec<u8>, bool) = sqlx::query_as(
        "SELECT e.raw_content, e.content_hash, \
                EXISTS (SELECT 1 FROM evidence_encryption ee WHERE ee.evidence_id = e.id) \
           FROM evidence e WHERE e.id = $1",
    )
    .bind(held)
    .fetch_one(&pool)
    .await
    .expect("read the held row");
    assert_eq!(
        raw.as_deref(),
        Some(body.as_str()),
        "the seal blanked another group's evidence"
    );
    assert_eq!(hash, blake3::hash(body.as_bytes()).as_bytes().to_vec());
    assert!(!sealed, "the seal encrypted another group's evidence");
    let owners_rows_sealed: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM evidence e WHERE e.claim_id = $1 AND e.id <> $2 \
            AND EXISTS (SELECT 1 FROM evidence_encryption ee WHERE ee.evidence_id = e.id)",
    )
    .bind(claim)
    .bind(held)
    .fetch_one(&pool)
    .await
    .expect("count the owner's sealed rows");
    assert_eq!(owners_rows_sealed, 1, "the owner's own row is sealed");
}

/// Evidence on `claim` with `body`, held by `group` the way the operator
/// `hide` holds a row: a visibility pin (migration 110), then owner and
/// visibility.
async fn seed_held_evidence(pool: &PgPool, claim: Uuid, group: Uuid, body: &str) -> Uuid {
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO evidence (content_hash, evidence_type, raw_content, claim_id) \
         VALUES ($1, 'document', $2, $3) RETURNING id",
    )
    .bind(blake3::hash(body.as_bytes()).as_bytes().as_slice())
    .bind(body)
    .bind(claim)
    .fetch_one(pool)
    .await
    .expect("seed the held row");
    sqlx::query(
        "INSERT INTO evidence_visibility_pins (evidence_id, pinned_by, reason) \
         VALUES ($1, $2, 'test: held by another group')",
    )
    .bind(id)
    .bind(Uuid::new_v4())
    .execute(pool)
    .await
    .expect("pin the held row");
    sqlx::query("UPDATE evidence SET owner_group_id = $2, visibility = 'group' WHERE id = $1")
        .bind(id)
        .bind(group)
        .execute(pool)
        .await
        .expect("hold the row in the other group");
    id
}

/// Evidence row `id`'s `(raw_content, properties, content_hash, sealed)`,
/// where `sealed` is "has an `evidence_encryption` row".
async fn evidence_row_state(
    pool: &PgPool,
    id: Uuid,
) -> (Option<String>, serde_json::Value, Vec<u8>, bool) {
    sqlx::query_as(
        "SELECT e.raw_content, e.properties, e.content_hash, \
                EXISTS (SELECT 1 FROM evidence_encryption ee WHERE ee.evidence_id = e.id) \
           FROM evidence e WHERE e.id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .expect("read the evidence row")
}

/// The unseal mutation restores only evidence rows that hold a ciphertext row,
/// so an unseal item naming another group's (never sealed) row on the claim
/// leaves that row as it was: body, properties, digest.
///
/// The mirror of [`the_seal_skips_evidence_another_group_holds_on_the_claim`]
/// at the repository layer. Through the route the commit's exact-cover check
/// already refuses such an item (the API twin,
/// `privatization_seal.rs::an_unseal_commit_naming_another_groups_evidence_is_refused`);
/// this pins the mutation on its own terms.
#[sqlx::test(migrations = "../../migrations")]
async fn an_unseal_leaves_evidence_another_group_holds_untouched(pool: PgPool) {
    let world = seed_world(&pool).await;
    let plaintext = "a sealed claim with another group's plaintext row";
    let claim = seed_sealable_claim(&pool, &world, plaintext).await;
    let (_other, other_group) = viewer_fixture::seed_agent_with_group(&pool, "r78-unseal").await;
    let body = format!("another group's evidence, never sealed {}", Uuid::new_v4());
    let held = seed_held_evidence(&pool, claim, other_group, &body).await;

    let payload = seal_payload(&pool, claim).await;
    commit_seal(&pool, &world, std::slice::from_ref(&payload)).await;
    let before = evidence_row_state(&pool, held).await;
    assert_eq!(
        before.0.as_deref(),
        Some(body.as_str()),
        "fixture: the seal left the held row's body"
    );
    assert!(!before.3, "fixture: the held row has no ciphertext row");

    let (scoped, _viewer) = viewer_fixture::bypass(&pool).await;
    let (mut conn, _lease) = scoped
        .unscoped_for_maintenance(epigraph_db::visibility::SystemReason::PrivatizationApply)
        .await
        .expect("maintenance connection");
    let mut tx = sqlx::Connection::begin(&mut *conn)
        .await
        .expect("begin unseal tx");
    let mut evidence: Vec<UnsealCommitEvidence> = payload
        .evidence
        .iter()
        .filter(|e| e.id != held)
        .map(|e| UnsealCommitEvidence {
            id: e.id,
            raw_content: Some(plaintext.to_string()),
            properties: serde_json::json!({ "source": plaintext }),
        })
        .collect();
    evidence.push(UnsealCommitEvidence {
        id: held,
        raw_content: Some("a substitute body".to_string()),
        properties: serde_json::json!({ "substituted": true }),
    });
    let restored = PrivatizationRepository::unseal_claims_conn(
        &mut tx,
        world.group,
        &[UnsealCommitItem {
            claim_id: claim,
            content: plaintext.to_string(),
            content_hash: blake3::hash(plaintext.as_bytes()).as_bytes().to_vec(),
            labels: vec![],
            properties: serde_json::json!({}),
            versions: payload
                .versions
                .iter()
                .map(|v| UnsealCommitVersion {
                    id: v.id,
                    content: plaintext.to_string(),
                })
                .collect(),
            evidence,
        }],
    )
    .await
    .expect("unseal");
    tx.commit().await.expect("commit unseal");
    drop(conn);
    assert_eq!(
        restored,
        vec![claim],
        "control: the claim itself is unsealed"
    );

    assert_eq!(
        evidence_row_state(&pool, held).await,
        before,
        "an unseal item naming another group's unsealed row must not rewrite it"
    );
    let owners_restored: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM evidence WHERE claim_id = $1 AND id <> $2 AND raw_content = $3",
    )
    .bind(claim)
    .bind(held)
    .bind(plaintext)
    .fetch_one(&pool)
    .await
    .expect("count the owner's restored rows");
    assert_eq!(
        owners_restored, 1,
        "control: the owner's own row is restored"
    );
}

/// A second keyed `team` group, admin'd by the same author, old enough to be a
/// seal target.
///
/// [`seed_world`] builds exactly one, which is why the cross-group predicate
/// below had no fixture to run in. This is the sibling seed, not a rewrite of
/// the original.
async fn seed_sibling_group(pool: &PgPool, world: &World) -> Uuid {
    let group: Uuid = sqlx::query_scalar(
        "INSERT INTO groups (display_name, did_key, public_key, kind, status, \
                             created_by_agent_id, created_at) \
         VALUES ('sibling seal target', 'did:epigraph:team:' || gen_random_uuid()::text, \
                 $2, 'team', 'active', $1, now() - interval '48 hours') \
         RETURNING id",
    )
    .bind(world.author)
    .bind(vec![0x22u8; 32])
    .fetch_one(pool)
    .await
    .expect("seed the sibling team group");
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'admin')",
    )
    .bind(group)
    .bind(world.author)
    .execute(pool)
    .await
    .expect("seed the sibling group's admin membership");
    sqlx::query("INSERT INTO group_key_epochs (group_id, epoch, status) VALUES ($1, $2, 'active')")
        .bind(group)
        .bind(EPOCH)
        .execute(pool)
        .await
        .expect("seed the sibling group's active key epoch");
    group
}

/// `D-PR21-cross-group-ciphertext-untested` — an unseal cannot reach a claim
/// whose ciphertext is bound to a DIFFERENT group's key.
///
/// # The property
///
/// `unseal_claims_conn` is scoped by two predicates. The plan-membership one is
/// asserted at the route layer. This is the other: the row must carry a
/// `claim_encryption` row bound to the group the unseal is being performed for.
/// It shipped without a test, so a later refactor could have deleted it with
/// every test still green.
///
/// # Why the stakes are not the usual read-side stakes
///
/// An unseal writes CALLER-SUPPLIED plaintext and then drops the ciphertext.
/// The server holds no key, so it cannot tell the plaintext a commit supplies
/// from any other string — the binding is the only thing that decides whose key
/// the row belongs to, and once the ciphertext is dropped there is nothing left
/// to check it against.
///
/// # Measured at the repository, and why
///
/// The state occurs in production through overlapping plans: a seal-commit's
/// `ON CONFLICT (claim_id) DO NOTHING` leaves an earlier group's binding in
/// place, so a second group's plan can hold an item whose ciphertext is still
/// the first group's. The predicate itself is one statement, and asserting it
/// where it lives keeps the assertion about the predicate rather than about the
/// plan machinery that reaches it.
///
/// # WHAT IS PROVEN HERE, STATED NARROWLY
///
/// The predicate FILTERS: the foreign-bound row is not in the returned set, and
/// its content, version and ciphertext are left exactly as they were. That is a
/// property of this statement, and it is the property the assertions below
/// measure. It is not the same statement as an end-to-end refusal: the route
/// answers such a claim with a `409`, which
/// `privatization_seal.rs::an_unseal_commit_counts_only_claims_with_no_ciphertext_as_done`
/// (`epigraph-api`) asserts. This test is deliberately not evidence about that.
///
/// # Both directions, over one row
///
/// The refusal is asserted first and the SAME row is then unsealed by its own
/// group. A predicate that refused everything — the silent failure mode for a
/// scoping control — would pass the first half alone.
#[sqlx::test(migrations = "../../migrations")]
async fn an_unseal_cannot_reach_a_claim_bound_to_another_groups_key(pool: PgPool) {
    let world = seed_world(&pool).await;
    let sibling = seed_sibling_group(&pool, &world).await;
    let plaintext = "a finding bound to one group's key and no other";
    let claim = seed_sealable_claim(&pool, &world, plaintext).await;
    let payload = seal_payload(&pool, claim).await;
    commit_seal(&pool, &world, std::slice::from_ref(&payload)).await;

    let stub = format!("[sealed:x{}]", claim.simple());
    let item = |content: &str| UnsealCommitItem {
        claim_id: claim,
        content: content.to_string(),
        content_hash: blake3::hash(content.as_bytes()).as_bytes().to_vec(),
        labels: vec!["restored".to_string()],
        properties: serde_json::json!({ "back": true }),
        versions: payload
            .versions
            .iter()
            .map(|v| UnsealCommitVersion {
                id: v.id,
                content: content.to_string(),
            })
            .collect(),
        evidence: payload
            .evidence
            .iter()
            .map(|e| UnsealCommitEvidence {
                id: e.id,
                raw_content: Some(content.to_string()),
                properties: serde_json::json!({ "source": content }),
            })
            .collect(),
    };

    let (scoped, _viewer) = viewer_fixture::bypass(&pool).await;
    let (mut conn, _lease) = scoped
        .unscoped_for_maintenance(epigraph_db::visibility::SystemReason::PrivatizationApply)
        .await
        .expect("maintenance connection");

    // The sibling group asks to unseal a row it does not hold the binding for,
    // supplying plaintext the server cannot check.
    let mut tx = sqlx::Connection::begin(&mut *conn)
        .await
        .expect("begin the cross-group unseal");
    let restored =
        PrivatizationRepository::unseal_claims_conn(&mut tx, sibling, &[item("substituted")])
            .await
            .expect("the statement runs; it is the row set that must be empty");
    tx.commit().await.expect("commit");
    assert_eq!(
        restored,
        Vec::<Uuid>::new(),
        "an unseal performed for one group must restore NOTHING bound to another group's key"
    );

    let (content, ciphertext_rows): (String, i64) = sqlx::query_as(
        "SELECT c.content, \
                (SELECT count(*) FROM claim_encryption ce WHERE ce.claim_id = c.id) \
           FROM claims c WHERE c.id = $1",
    )
    .bind(claim)
    .fetch_one(&pool)
    .await
    .expect("read the claim");
    assert_eq!(
        content, stub,
        "the refused unseal must leave the sealed stub in place, not the supplied plaintext"
    );
    assert_eq!(
        ciphertext_rows, 1,
        "the ciphertext is the only remaining copy of that plaintext; a refused unseal must not \
         drop it"
    );
    let version_content: String =
        sqlx::query_scalar("SELECT content FROM claim_versions WHERE claim_id = $1")
            .bind(claim)
            .fetch_one(&pool)
            .await
            .expect("read the version");
    assert_eq!(
        version_content, stub,
        "the refusal must cover the version rows too; restoring them would leak the plaintext \
         the head row refused"
    );

    // The positive direction, on the same row: its OWN group can unseal it.
    let mut tx = sqlx::Connection::begin(&mut *conn)
        .await
        .expect("begin the owning group's unseal");
    let restored =
        PrivatizationRepository::unseal_claims_conn(&mut tx, world.group, &[item(plaintext)])
            .await
            .expect("unseal");
    tx.commit().await.expect("commit");
    assert_eq!(
        restored,
        vec![claim],
        "the group that holds the binding must still be able to unseal; a predicate that \
         refused everyone would pass the assertions above"
    );
    drop(conn);

    let content: String = sqlx::query_scalar("SELECT content FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(&pool)
        .await
        .expect("read the restored claim");
    assert_eq!(content, plaintext);
}

/// A commit that omits a version or an evidence row is REFUSED, not applied to
/// the rest.
///
/// The refusal itself is the route's; what this asserts is the fact the route
/// refuses ON — that the database, not the manifest, is the authority on what
/// the TCB contains for a claim at commit time.
#[sqlx::test(migrations = "../../migrations")]
async fn the_tcb_shape_is_read_from_the_database_not_from_the_manifest(pool: PgPool) {
    let world = seed_world(&pool).await;
    let claim = seed_sealable_claim(&pool, &world, "a claim that grows a version").await;
    let payload = seal_payload(&pool, claim).await;
    assert_eq!(payload.versions.len(), 1);
    assert_eq!(payload.evidence.len(), 1);

    // A row inserted AFTER the manifest was served. A commit checked against
    // the manifest would call itself complete; a commit checked against the
    // database sees two versions and one covered.
    sqlx::query(
        "INSERT INTO claim_versions (claim_id, version_number, content, truth_value, \
                                     created_by, visibility, owner_group_id) \
         VALUES ($1, 2, 'a later revision', 0.8, $2, 'group', $3)",
    )
    .bind(claim)
    .bind(world.author)
    .bind(world.group)
    .execute(&pool)
    .await
    .expect("seed a late version");

    let (scoped, _viewer) = viewer_fixture::bypass(&pool).await;
    let (mut conn, _lease) = scoped
        .unscoped_for_maintenance(epigraph_db::visibility::SystemReason::PrivatizationSelection)
        .await
        .expect("maintenance connection");
    let shape = PrivatizationRepository::seal_commit_rows_conn(&mut conn, &[claim], None)
        .await
        .expect("tcb shape");
    assert_eq!(shape.len(), 1);
    assert_eq!(
        shape[0].versions.len(),
        2,
        "the shape must see the row inserted after the manifest was served"
    );
    let covered: std::collections::BTreeSet<Uuid> = payload.versions.iter().map(|v| v.id).collect();
    assert!(
        shape[0].versions.iter().any(|v| !covered.contains(&v.id)),
        "an uncovered TCB member must be visible to the commit's completeness check"
    );
}

/// Seal-then-declassify is refused unconditionally, and no GUC reaches it.
///
/// Migration 074's `epigraph_claims_block_widening` arm (a) already ships this
/// and `tenancy_required.rs` already covers the guard on its own terms. It is
/// re-asserted here against a claim sealed by THIS module's mutation, because
/// the property PR-21 owns is that its seal produces a row the guard actually
/// refuses — not that the guard exists.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_sealed_by_this_path_can_never_be_declassified(pool: PgPool) {
    let world = seed_world(&pool).await;
    let claim = seed_sealable_claim(&pool, &world, "sealed and staying that way").await;
    let payload = seal_payload(&pool, claim).await;
    commit_seal(&pool, &world, &[payload]).await;

    let world_group = viewer_fixture::world_group(&pool).await;
    let mut tx = pool.begin().await.expect("begin");
    // The GUC is set, and set in the same transaction, so the assertion is
    // about arm (a) having NO override rather than about the override being
    // absent from the test.
    sqlx::query("SET LOCAL epigraph.allow_declassify = 'yes'")
        .execute(&mut *tx)
        .await
        .expect("arm the declassification GUC");
    let err = sqlx::query(
        "UPDATE claims SET visibility = 'public', owner_group_id = $2 \
                            WHERE id = $1",
    )
    .bind(claim)
    .bind(world_group)
    .execute(&mut *tx)
    .await
    .expect_err("declassifying a sealed claim must be refused");

    let code = err
        .as_database_error()
        .and_then(sqlx::error::DatabaseError::code)
        .map(std::borrow::Cow::into_owned);
    assert_eq!(
        code.as_deref(),
        Some("42501"),
        "expected an insufficient-privilege refusal, got {err}"
    );
}

/// Re-delivering a commit is a no-op, not a second seal under a fresh key.
#[sqlx::test(migrations = "../../migrations")]
async fn a_redelivered_seal_commit_changes_nothing(pool: PgPool) {
    let world = seed_world(&pool).await;
    let claim = seed_sealable_claim(&pool, &world, "delivered twice").await;
    let payload = seal_payload(&pool, claim).await;

    let first = commit_seal(&pool, &world, std::slice::from_ref(&payload)).await;
    assert_eq!(first, vec![claim]);
    let hash_after_first: Vec<u8> =
        sqlx::query_scalar("SELECT content_hash FROM claims WHERE id = $1")
            .bind(claim)
            .fetch_one(&pool)
            .await
            .expect("read hash");

    let second = commit_seal(&pool, &world, std::slice::from_ref(&payload)).await;
    assert!(
        second.is_empty(),
        "a claim that already carries a ciphertext row is skipped whole"
    );
    let hash_after_second: Vec<u8> =
        sqlx::query_scalar("SELECT content_hash FROM claims WHERE id = $1")
            .bind(claim)
            .fetch_one(&pool)
            .await
            .expect("read hash");
    assert_eq!(hash_after_first, hash_after_second);
}

/// The reseal completion test: a rotation leaves every ciphertext row bound to
/// the retired epoch, and only a real re-seal clears the flag.
#[sqlx::test(migrations = "../../migrations")]
async fn a_rotation_does_not_move_a_ciphertext_row_and_the_count_says_so(pool: PgPool) {
    let world = seed_world(&pool).await;
    let claim = seed_sealable_claim(&pool, &world, "sealed under epoch zero").await;
    let payload = seal_payload(&pool, claim).await;
    commit_seal(&pool, &world, &[payload]).await;

    let (scoped, _viewer) = viewer_fixture::bypass(&pool).await;
    let (mut conn, _lease) = scoped
        .unscoped_for_maintenance(epigraph_db::visibility::SystemReason::PrivatizationReseal)
        .await
        .expect("maintenance connection");

    assert_eq!(
        PrivatizationRepository::stale_epoch_seal_count_conn(&mut conn, world.group)
            .await
            .expect("count"),
        0,
        "nothing is stale before a rotation"
    );

    sqlx::query(
        "UPDATE group_key_epochs SET status = 'retired', retired_at = now() \
                  WHERE group_id = $1 AND epoch = $2",
    )
    .bind(world.group)
    .bind(EPOCH)
    .execute(&mut *conn)
    .await
    .expect("retire the epoch");
    sqlx::query("INSERT INTO group_key_epochs (group_id, epoch, status) VALUES ($1, $2, 'active')")
        .bind(world.group)
        .bind(EPOCH + 1)
        .execute(&mut *conn)
        .await
        .expect("create the next epoch");
    sqlx::query("UPDATE groups SET reseal_required_at = now() WHERE id = $1")
        .bind(world.group)
        .execute(&mut *conn)
        .await
        .expect("mark reseal required");

    let stale = PrivatizationRepository::stale_epoch_seal_count_conn(&mut conn, world.group)
        .await
        .expect("count");
    assert!(
        stale > 0,
        "rotation gates only future ciphertext: every row sealed under the retired epoch is \
         still bound to it, and the count is what says so out loud"
    );

    // The flag stays set while anything is stale — the handler's precondition.
    let flagged: bool =
        sqlx::query_scalar("SELECT reseal_required_at IS NOT NULL FROM groups WHERE id = $1")
            .bind(world.group)
            .fetch_one(&mut *conn)
            .await
            .expect("read the flag");
    assert!(flagged);
}

/// The SHARED embedding write refuses a sealed claim, and still writes an
/// unsealed one.
///
/// # Why this is asserted on `store_embedding` and not only on its by-id sibling
///
/// `store_embedding_if_unsealed` is the statement the restore job uses, and it
/// carried the seal predicate from the start. It is not the only statement that
/// can put a vector on a claim: `store_embedding` is the write every other
/// producer in the workspace shares — the MCP submit/memorize/ingest paths, the
/// backfill tool, the backfill binary, and the by-id route whose caller supplies
/// the vector itself. Their ENUMERATORS exclude sealed rows, so for them the
/// predicate changes nothing; the by-id caller has no enumerator, and a claim id
/// is not a capability to compute a vector over ciphertext.
///
/// The positive arm is not decoration. A predicate that refused everything is
/// the silent failure mode here — every negative assertion would still pass, and
/// the corpus would simply stop being embedded.
#[sqlx::test(migrations = "../../migrations")]
async fn the_shared_embedding_write_refuses_a_sealed_claim(pool: PgPool) {
    let world = seed_world(&pool).await;
    let plain = seed_sealable_claim(&pool, &world, "ordinary, embeddable").await;
    let sealed = seed_sealable_claim(&pool, &world, "confidential, not embeddable").await;

    let payload = seal_payload(&pool, sealed).await;
    commit_seal(&pool, &world, &[payload]).await;

    // The seal nulls the column, so "still NULL" below is measured against a
    // known starting point rather than against a column nobody ever wrote.
    let cleared: Option<bool> =
        sqlx::query_scalar("SELECT embedding IS NULL FROM claims WHERE id = $1")
            .bind(sealed)
            .fetch_one(&pool)
            .await
            .expect("read the sealed claim's vector column");
    assert_eq!(cleared, Some(true), "the seal must have nulled the vector");

    let vector = vector_literal(1536, 0.125);

    let wrote = epigraph_db::ClaimRepository::store_embedding(&pool, plain, &vector)
        .await
        .expect("store a vector on an unsealed claim");
    assert!(
        wrote,
        "the unsealed claim must still be embeddable; a statement that refuses \
         everything passes every negative assertion in this test"
    );

    let refused = epigraph_db::ClaimRepository::store_embedding(&pool, sealed, &vector)
        .await
        .expect("the refusal is a zero-row UPDATE, not an error");
    assert!(
        !refused,
        "the shared embedding write must report no row for a sealed claim"
    );

    let after: Option<bool> =
        sqlx::query_scalar("SELECT embedding IS NULL FROM claims WHERE id = $1")
            .bind(sealed)
            .fetch_one(&pool)
            .await
            .expect("re-read the sealed claim's vector column");
    assert_eq!(
        after,
        Some(true),
        "a sealed claim carrying a vector is the audit's page-the-on-call \
         condition, not a degraded restoration"
    );
}

/// The restore write applies the READ's population rules, `is_current` included.
///
/// The pair exists because the read and the write are separated by a provider
/// round trip. `claim_text_for_embedding` declines a superseded claim; if the
/// write did not, a supersede landing inside that window would put the vector
/// back on the row the supersede had just nulled — `stale_present` in CLAUDE.md's
/// audit, with nothing downstream to clean it up.
#[sqlx::test(migrations = "../../migrations")]
async fn the_restore_write_refuses_a_claim_superseded_since_the_text_was_read(pool: PgPool) {
    let world = seed_world(&pool).await;
    let current = seed_sealable_claim(&pool, &world, "still the current revision").await;
    let stale = seed_sealable_claim(&pool, &world, "superseded mid-flight").await;

    let (_scoped, bypass) = viewer_fixture::bypass(&pool).await;
    let vector = vector_literal(1536, 0.375);
    let mut conn = pool.acquire().await.expect("acquire");

    let wrote = epigraph_db::ClaimRepository::store_embedding_if_unsealed(
        &mut conn, &bypass, current, &vector,
    )
    .await
    .expect("store a vector on a current claim");
    assert!(
        wrote,
        "a current, unsealed claim must still be embeddable by the restore write"
    );

    // What `ClaimRepository::supersede` does to the loser, reduced to the
    // columns `chk_deprecated_no_embedding` constrains (both ANN columns,
    // migration 144; the fixture seeded a vector in each) and the delete of its
    // per-space vectors, which 420 checks at COMMIT.
    sqlx::query(
        "WITH dropped AS (DELETE FROM claim_embeddings WHERE claim_id = $1) \
         UPDATE claims SET is_current = false, embedding = NULL, embedding_3072 = NULL \
          WHERE id = $1",
    )
    .bind(stale)
    .execute(&pool)
    .await
    .expect("supersede the claim out from under the in-flight job");

    let refused = epigraph_db::ClaimRepository::store_embedding_if_unsealed(
        &mut conn, &bypass, stale, &vector,
    )
    .await
    .expect("the refusal is a zero-row UPDATE, not an error");
    assert!(
        !refused,
        "the restore write must report no row for a superseded claim"
    );

    let after: Option<bool> =
        sqlx::query_scalar("SELECT embedding IS NULL FROM claims WHERE id = $1")
            .bind(stale)
            .fetch_one(&pool)
            .await
            .expect("re-read the superseded claim's vector column");
    assert_eq!(
        after,
        Some(true),
        "every claim with is_current = false should have embedding = NULL"
    );
}

/// Stamp `conn` for `agent` exactly as `ScopedPool::begin_as` would.
async fn stamp_as(conn: &mut sqlx::PgConnection, pool: &PgPool, agent: Uuid) {
    let v = epigraph_db::visibility::Viewer::resolve(pool, agent)
        .await
        .expect("resolve viewer");
    let csv = |ids: &[Uuid]| {
        ids.iter()
            .map(Uuid::to_string)
            .collect::<Vec<_>>()
            .join(",")
    };
    let groups = csv(v.group_bind().expect("scoped viewer"));
    let writable = csv(v.writable_groups());
    sqlx::query(
        "SELECT set_config('epigraph.group_ids', $1, false), \
                set_config('epigraph.writable_group_ids', $2, false), \
                set_config('epigraph.principal_id', $3, false)",
    )
    .bind(groups)
    .bind(writable)
    .bind(agent.to_string())
    .execute(&mut *conn)
    .await
    .expect("stamp session gucs");
}

/// Operator ruling R-5: sealing a claim KEEPS an outsider-owned challenge
/// (`writer_owned`, migration 168) instead of deleting it, and deletes an
/// insider's (inherited) challenge as before.
///
/// The flow is the real one: the claim starts PUBLIC in the seal target's
/// group, an outsider challenges it as the non-bypassing application role
/// (168's attach rule makes the row the outsider's), an insider challenge
/// inherits the claim's tenancy, the claim is RESTRICTED (081 refuses to seal
/// a public claim), then sealed. The outsider's row is byte-identical after
/// the seal, the insider's is gone, and the kept row stays hidden from every
/// non-reader of the claim by 168's `challenges_claim_readable` (the stranger
/// and the outsider itself read nothing; a member of the claim's group, the
/// positive control, reads it).
#[sqlx::test(migrations = "../../migrations")]
async fn a_seal_keeps_an_outsiders_challenge_and_deletes_an_insiders(pool: PgPool) {
    let world = seed_world(&pool).await;
    let (outsider, outsider_group) =
        viewer_fixture::seed_agent_with_group(&pool, "seal-outsider").await;
    let (stranger, _) = viewer_fixture::seed_agent_with_group(&pool, "seal-stranger").await;
    let claim = Uuid::new_v4();
    let hash: Vec<u8> = claim.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id) \
         VALUES ($1, 'a public finding, later sealed', $2, 0.5, $3, true, 'public', $4)",
    )
    .bind(claim)
    .bind(&hash)
    .bind(world.author)
    .bind(world.group)
    .execute(&pool)
    .await
    .expect("seed a public claim in the seal target's group");

    let p = pool.clone();
    let theirs: Uuid = viewer_fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
        stamp_as(&mut conn, &p, outsider).await;
        let id = epigraph_db::ChallengeRepository::create(
            &mut *conn,
            claim,
            Some(outsider),
            "factual_error",
            "the outsider's own objection",
        )
        .await;
        (conn, id)
    })
    .await
    .expect("the outsider's challenge lands");
    let insiders: Uuid = sqlx::query_scalar(
        "INSERT INTO challenges (claim_id, challenger_id, challenge_type, explanation, state) \
         VALUES ($1, $2, 'factual_error', 'an insider objection', 'pending') RETURNING id",
    )
    .bind(claim)
    .bind(world.author)
    .fetch_one(&pool)
    .await
    .expect("an insider's challenge inherits the claim's tenancy");

    sqlx::query("UPDATE claims SET visibility = 'group' WHERE id = $1")
        .bind(claim)
        .execute(&pool)
        .await
        .expect("restrict the claim before sealing it");

    let row = |id: Uuid| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, serde_json::Value>(
                "SELECT to_jsonb(ch) FROM challenges ch WHERE ch.id = $1",
            )
            .bind(id)
            .fetch_optional(&pool)
            .await
            .expect("read a challenge")
        }
    };
    // CALIBRATION, BEFORE THE SEAL: both rows exist, the outsider's is
    // writer-owned and public, the insider's followed the claim.
    let before = row(theirs).await.expect("the outsider's row exists");
    assert_eq!(before["writer_owned"], true);
    assert_eq!(before["owner_group_id"], outsider_group.to_string());
    assert_eq!(before["visibility"], "public");
    let insider_before = row(insiders).await.expect("the insider's row exists");
    assert_eq!(insider_before["writer_owned"], false);
    assert_eq!(insider_before["owner_group_id"], world.group.to_string());

    let payload = seal_payload(&pool, claim).await;
    let sealed = commit_seal(&pool, &world, std::slice::from_ref(&payload)).await;
    assert_eq!(sealed, vec![claim], "CALIBRATION: the claim was sealed");

    assert_eq!(
        row(theirs).await,
        Some(before),
        "the seal must KEEP the outsider's challenge, unchanged (R-5)"
    );
    assert_eq!(
        row(insiders).await,
        None,
        "the insider's inherited challenge is deleted as before"
    );

    let p = pool.clone();
    let author = world.author;
    let seen = viewer_fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
        let mut out = Vec::new();
        for (who, agent) in [
            ("stranger", stranger),
            ("outsider", outsider),
            ("claim group member", author),
        ] {
            stamp_as(&mut conn, &p, agent).await;
            let n: i64 = sqlx::query_scalar("SELECT count(*) FROM challenges WHERE id = $1")
                .bind(theirs)
                .fetch_one(&mut *conn)
                .await
                .expect("read the kept challenge");
            out.push((who, n));
        }
        (conn, out)
    })
    .await;
    assert_eq!(
        seen,
        vec![("stranger", 0), ("outsider", 0), ("claim group member", 1)],
        "the kept row is read only with the sealed claim"
    );
}

/// Rulings R-3 x R-5: after a seal, the challenge the seal KEPT (an
/// outsider's public, writer-owned row on a now sealed claim) is still
/// resolvable by the claim's owner, and by nobody else, and it is no existence
/// oracle for the sealed claim through the resolution definer either.
///
/// A stranger and the outsider itself (neither can read the sealed claim)
/// get exactly the `(sqlstate, text)` a random id gets, and nothing is
/// written or audited; a writer of the claim's group then sets the status,
/// which lands with an audit row naming it, and every non-resolution column
/// of the kept row is unchanged. A definer that judged readability by the
/// CHALLENGE row (public) instead of its claim would answer the stranger with
/// the owner refusal (42501) instead of "not found".
#[sqlx::test(migrations = "../../migrations")]
async fn a_sealed_claims_kept_challenge_is_resolved_only_by_the_claims_owner(pool: PgPool) {
    let world = seed_world(&pool).await;
    let (outsider, _) = viewer_fixture::seed_agent_with_group(&pool, "seal-res-outsider").await;
    let (stranger, _) = viewer_fixture::seed_agent_with_group(&pool, "seal-res-stranger").await;
    let claim = Uuid::new_v4();
    let hash: Vec<u8> = claim.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id) \
         VALUES ($1, 'a public finding, sealed, then its challenge resolved', $2, 0.5, $3, \
                 true, 'public', $4)",
    )
    .bind(claim)
    .bind(&hash)
    .bind(world.author)
    .bind(world.group)
    .execute(&pool)
    .await
    .expect("seed a public claim in the seal target's group");
    let p = pool.clone();
    let theirs: Uuid = viewer_fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
        stamp_as(&mut conn, &p, outsider).await;
        let id = epigraph_db::ChallengeRepository::create(
            &mut *conn,
            claim,
            Some(outsider),
            "factual_error",
            "the outsider's objection, kept by the seal",
        )
        .await;
        (conn, id)
    })
    .await
    .expect("the outsider's challenge lands");
    sqlx::query("UPDATE claims SET visibility = 'group' WHERE id = $1")
        .bind(claim)
        .execute(&pool)
        .await
        .expect("restrict the claim before sealing it");
    let payload = seal_payload(&pool, claim).await;
    let sealed = commit_seal(&pool, &world, std::slice::from_ref(&payload)).await;
    assert_eq!(sealed, vec![claim], "CALIBRATION: the claim was sealed");

    let row = |id: Uuid| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, serde_json::Value>(
                "SELECT to_jsonb(ch) FROM challenges ch WHERE ch.id = $1",
            )
            .bind(id)
            .fetch_one(&pool)
            .await
            .expect("read a challenge")
        }
    };
    let audit = |id: Uuid| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, Option<Uuid>>(
                "SELECT agent_id FROM security_events \
                  WHERE event_type = 'challenges.claim_owner_resolution' \
                    AND details->>'challenge_id' = $1::text",
            )
            .bind(id)
            .fetch_all(&pool)
            .await
            .expect("read the resolution audit")
        }
    };
    let before = row(theirs).await;
    assert_eq!(
        (before["writer_owned"].clone(), before["visibility"].clone()),
        (serde_json::json!(true), serde_json::json!("public")),
        "CALIBRATION: the seal kept the outsider's public, writer-owned row"
    );

    let sqlstate = |e: &epigraph_db::DbError| {
        e.unclassified_database_error()
            .and_then(|d| d.code())
            .map(|c| c.into_owned())
    };
    let missing = Uuid::new_v4();
    let p = pool.clone();
    let answers = viewer_fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
        let mut out = Vec::new();
        for (who, agent) in [("stranger", stranger), ("outsider", outsider)] {
            stamp_as(&mut conn, &p, agent).await;
            let hidden = epigraph_db::ChallengeRepository::resolve_as_claim_owner(
                &mut *conn, theirs, "accepted", None,
            )
            .await;
            let random = epigraph_db::ChallengeRepository::resolve_as_claim_owner(
                &mut *conn, missing, "accepted", None,
            )
            .await;
            out.push((who, hidden, random));
        }
        (conn, out)
    })
    .await;
    for (who, hidden, random) in &answers {
        let hidden = hidden.as_ref().expect_err("a non-reader resolves nothing");
        let random = random.as_ref().expect_err("a random id resolves nothing");
        assert_eq!(
            (sqlstate(hidden), hidden.to_string()),
            (sqlstate(random), random.to_string()),
            "{who}: the sealed claim's kept challenge answers exactly as a random id"
        );
    }
    assert_eq!(row(theirs).await, before, "the refusals wrote nothing");
    assert!(
        audit(theirs).await.is_empty(),
        "the refusals audited nothing"
    );

    let p = pool.clone();
    let author = world.author;
    let landed = viewer_fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
        stamp_as(&mut conn, &p, author).await;
        let r = epigraph_db::ChallengeRepository::resolve_as_claim_owner(
            &mut *conn,
            theirs,
            "accepted",
            Some(&serde_json::json!({ "reason": "sealed, still answered" })),
        )
        .await;
        (conn, r)
    })
    .await;
    landed.expect("a writer of the sealed claim's group sets the kept challenge's status");
    let after = row(theirs).await;
    assert_eq!(after["state"], "accepted");
    assert_eq!(after["resolved_by"], author.to_string());
    assert_eq!(
        audit(theirs).await,
        vec![Some(author)],
        "one audit row naming the resolver"
    );
    let strip = |mut v: serde_json::Value| {
        for col in ["state", "resolved_by", "resolved_at", "resolution_details"] {
            v.as_object_mut().expect("a row object").remove(col);
        }
        v
    };
    assert_eq!(
        strip(after),
        strip(before),
        "every non-resolution column of the kept row is unchanged"
    );
}

#[test]
fn the_fixture_seeds_exactly_the_tables_the_seal_deletes() {
    assert_eq!(
        DERIVED_TABLES,
        epigraph_db::repos::privatization::SEAL_DELETE_TABLES,
        "the fixture's derived-table list and the seal mutation's DELETE list disagree"
    );
}

// =========================================================================
// The theme channel (backlog f43ef0a6)
// =========================================================================

/// A `pgvector` literal whose even entries are `1` and odd entries `0`
/// (`phase = 0`), or the reverse (`phase = 1`). Two phases are ORTHOGONAL, so
/// the centroid of one of each is at a measurable cosine distance from both;
/// [`vector_literal`]'s constant vectors all point the same way and would make
/// any centroid assertion vacuous.
fn alternating_literal(dims: usize, phase: usize) -> String {
    let body: Vec<&str> = (0..dims)
        .map(|i| {
            if (i + phase).is_multiple_of(2) {
                "1"
            } else {
                "0"
            }
        })
        .collect();
    format!("[{}]", body.join(","))
}

async fn seed_theme(pool: &PgPool, label: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO claim_themes (label, description) VALUES ($1, 'seal fixture') RETURNING id",
    )
    .bind(label)
    .fetch_one(pool)
    .await
    .expect("seed theme")
}

async fn place_in_theme(pool: &PgPool, claim: Uuid, theme: Uuid, phase: usize) {
    sqlx::query("UPDATE claims SET theme_id = $2, embedding = $3::vector WHERE id = $1")
        .bind(claim)
        .bind(theme)
        .bind(alternating_literal(1536, phase))
        .execute(pool)
        .await
        .expect("place the claim in the theme");
}

/// `(claim_count, centroid IS NULL, cosine distance from centroid to the
/// phase-`phase` vector)`; the distance is `None` when the centroid is NULL.
async fn theme_state(pool: &PgPool, theme: Uuid, phase: usize) -> (i32, bool, Option<f64>) {
    sqlx::query_as(
        "SELECT claim_count, centroid IS NULL, (centroid <=> $2::vector)::float8 \
           FROM claim_themes WHERE id = $1",
    )
    .bind(theme)
    .bind(alternating_literal(1536, phase))
    .fetch_one(pool)
    .await
    .expect("read theme")
}

async fn recompute(pool: &PgPool, theme: Uuid) {
    let mut conn = pool.acquire().await.expect("a superuser connection");
    epigraph_db::ClaimThemeRepository::recompute_centroids(&mut conn, Some(&[theme]))
        .await
        .expect("recompute centroid");
}

/// A sealed claim leaves its theme, and the theme's centroid and count no
/// longer include it, in the seal's own transaction.
#[sqlx::test(migrations = "../../migrations")]
async fn a_seal_takes_the_sealed_vector_out_of_its_themes_centroid_and_count(pool: PgPool) {
    let world = seed_world(&pool).await;
    let sealed = seed_sealable_claim(&pool, &world, "the sealed theme member").await;
    let kept = seed_sealable_claim(&pool, &world, "the theme member that stays").await;
    let theme = seed_theme(&pool, "seal-mixed-theme").await;
    place_in_theme(&pool, sealed, theme, 0).await;
    place_in_theme(&pool, kept, theme, 1).await;
    recompute(&pool, theme).await;

    // CALIBRATION: before the seal the centroid averages BOTH members, so it
    // is measurably far from the kept member's vector alone.
    let (count, null, distance) = theme_state(&pool, theme, 1).await;
    assert_eq!(count, 2, "fixture: two embedded members");
    assert!(!null, "fixture: the theme has a centroid");
    let distance = distance.expect("a centroid");
    assert!(
        distance > 0.2,
        "fixture: the two-member centroid is not the kept vector (distance {distance})"
    );

    let payload = seal_payload(&pool, sealed).await;
    assert_eq!(commit_seal(&pool, &world, &[payload]).await, vec![sealed]);

    let theme_of: Option<Uuid> = sqlx::query_scalar("SELECT theme_id FROM claims WHERE id = $1")
        .bind(sealed)
        .fetch_one(&pool)
        .await
        .expect("read sealed theme_id");
    assert_eq!(theme_of, None, "the sealed claim leaves its theme");

    let (count, null, distance) = theme_state(&pool, theme, 1).await;
    assert_eq!(count, 1, "the count no longer includes the sealed member");
    assert!(
        !null,
        "the theme keeps a centroid over its remaining member"
    );
    let distance = distance.expect("a centroid");
    assert!(
        distance < 1e-6,
        "the centroid is the remaining member's vector alone (distance {distance})"
    );

    let kept_theme: Option<Uuid> = sqlx::query_scalar("SELECT theme_id FROM claims WHERE id = $1")
        .bind(kept)
        .fetch_one(&pool)
        .await
        .expect("read kept theme_id");
    assert_eq!(
        kept_theme,
        Some(theme),
        "an unsealed member stays in the theme"
    );
}

/// The worst case: a theme whose only embedded member is sealed. Its centroid
/// IS the sealed vector until it is recomputed, so the seal must clear it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_seal_clears_the_centroid_of_a_theme_it_leaves_with_no_embedded_member(pool: PgPool) {
    let world = seed_world(&pool).await;
    let sealed = seed_sealable_claim(&pool, &world, "the only theme member").await;
    let theme = seed_theme(&pool, "seal-singleton-theme").await;
    place_in_theme(&pool, sealed, theme, 0).await;
    recompute(&pool, theme).await;

    // CALIBRATION: the one-member centroid is exactly the sealed vector.
    let (count, null, distance) = theme_state(&pool, theme, 0).await;
    assert_eq!(count, 1, "fixture: one embedded member");
    assert!(!null, "fixture: the theme has a centroid");
    assert!(
        distance.expect("a centroid") < 1e-6,
        "fixture: a one-member centroid is that member's vector"
    );

    let payload = seal_payload(&pool, sealed).await;
    assert_eq!(commit_seal(&pool, &world, &[payload]).await, vec![sealed]);

    let (count, null, _) = theme_state(&pool, theme, 0).await;
    assert_eq!(count, 0, "no embedded member remains");
    assert!(
        null,
        "a centroid that was the sealed vector must not survive the seal"
    );
}

/// What an application session reads of a theme's text, and how many
/// security events of `event_type` it reads, stamped as `agent`.
async fn app_view(
    pool: &PgPool,
    agent: Uuid,
    theme: Uuid,
    event_type: &str,
) -> (Option<(String, String, String)>, i64) {
    let p = pool.clone();
    let event_type = event_type.to_string();
    viewer_fixture::as_role(pool, "epigraph_app", |mut conn| async move {
        stamp_as(&mut conn, &p, agent).await;
        let text: Option<(String, String, String)> = sqlx::query_as(
            "SELECT label, description, properties::text FROM claim_themes WHERE id = $1",
        )
        .bind(theme)
        .fetch_optional(&mut *conn)
        .await
        .expect("read the theme as the application role");
        let events: i64 =
            sqlx::query_scalar("SELECT count(*) FROM security_events WHERE event_type = $1")
                .bind(&event_type)
                .fetch_one(&mut *conn)
                .await
                .expect("read security events as the application role");
        (conn, (text, events))
    })
    .await
}

/// Backlog ab53f23d: a seal records which themes it took a member out of, so
/// the maintenance relabel can re-derive exactly those labels, and records it
/// where no group member's application session reads it. It writes nothing a
/// reader of the theme could see: `label`, `description` and `properties` are
/// unchanged.
///
/// The session is the seal target group's member (the fixture's author, who
/// is not an instance admin). An instance admin's is
/// `an_instance_admin_does_not_read_the_themes_its_seal_touched`, and an
/// elevated one's is in `elevated_arms.rs`.
///
/// Calibrations: the member's application session reads the theme row (so
/// "unchanged" is not "unreadable") and reads its OWN security events (so
/// "no record" is not "no SELECT"); a theme the seal did not touch is not
/// recorded, and the maintenance role reads the record.
#[sqlx::test(migrations = "../../migrations")]
async fn a_seal_records_the_themes_it_touched_where_only_maintenance_reads_them(pool: PgPool) {
    use epigraph_db::repos::privatization::{
        SEAL_THEMES_TOUCHED_EVENT, SEAL_TOUCHED_THEME_IDS_KEY,
    };
    const CONTROL_EVENT: &str = "test.ab53f23d_control";

    let world = seed_world(&pool).await;
    let sealed = seed_sealable_claim(&pool, &world, "the sealed member of a labelled theme").await;
    let kept = seed_sealable_claim(&pool, &world, "a member of another theme").await;
    let touched = seed_theme(&pool, "seal-relabel-touched").await;
    let untouched = seed_theme(&pool, "seal-relabel-untouched").await;
    place_in_theme(&pool, sealed, touched, 0).await;
    place_in_theme(&pool, kept, untouched, 1).await;
    recompute(&pool, touched).await;
    recompute(&pool, untouched).await;
    sqlx::query("UPDATE claim_themes SET properties = '{\"source\": \"fixture\"}' WHERE id = $1")
        .bind(touched)
        .execute(&pool)
        .await
        .expect("give the theme properties");
    // The actor's own attributed event: what its session CAN read.
    sqlx::query(
        "INSERT INTO security_events (event_type, agent_id, success, details) \
         VALUES ($1, $2, true, '{}'::jsonb)",
    )
    .bind(CONTROL_EVENT)
    .bind(world.author)
    .execute(&pool)
    .await
    .expect("seed the actor's own security event");

    let (before, _) = app_view(&pool, world.author, touched, SEAL_THEMES_TOUCHED_EVENT).await;
    assert!(
        before.is_some(),
        "CALIBRATION: the actor's application session reads the theme row"
    );

    let payload = seal_payload(&pool, sealed).await;
    assert_eq!(commit_seal(&pool, &world, &[payload]).await, vec![sealed]);

    let (after, recorded) = app_view(&pool, world.author, touched, SEAL_THEMES_TOUCHED_EVENT).await;
    assert_eq!(
        after, before,
        "the seal must not change what a reader sees of the theme's label, description or \
         properties"
    );
    assert_eq!(
        recorded, 0,
        "a group member's application session must not read the touched-theme record"
    );
    let (_, own) = app_view(&pool, world.author, touched, CONTROL_EVENT).await;
    assert_eq!(
        own, 1,
        "CALIBRATION: the same session reads its own security event, so the 0 above is the \
         record's own posture"
    );

    let rows: Vec<serde_json::Value> =
        viewer_fixture::as_role(&pool, "epigraph_maintenance", |mut conn| async move {
            let rows: Vec<serde_json::Value> = sqlx::query_scalar(
                "SELECT details FROM security_events WHERE event_type = $1 ORDER BY created_at",
            )
            .bind(SEAL_THEMES_TOUCHED_EVENT)
            .fetch_all(&mut *conn)
            .await
            .expect("read the record as the maintenance role");
            (conn, rows)
        })
        .await;
    assert_eq!(
        rows,
        vec![serde_json::json!({ SEAL_TOUCHED_THEME_IDS_KEY: [touched.to_string()] })],
        "the maintenance role reads one record naming exactly the touched theme, and not {untouched}"
    );
}

/// Migration 445 (backlog ab53f23d): the seal routes require an instance
/// admin, and that admin's own application session does not read which themes
/// the seal touched, though it reads every other unattributed event. The seal
/// itself runs as `epigraph_maintenance` here, under row security, so this
/// also proves that 445's insert policy admits the real writer, and its read
/// policy the relabel run's session.
///
/// Verified to fail without 445: the admin's session reads the record.
#[sqlx::test(migrations = "../../migrations")]
async fn an_instance_admin_does_not_read_the_themes_its_seal_touched(pool: PgPool) {
    use epigraph_db::repos::privatization::SEAL_THEMES_TOUCHED_EVENT;
    const CONTROL_EVENT: &str = "test.ab53f23d_admin_control";

    let world = seed_world(&pool).await;
    viewer_fixture::make_custodian(&pool, world.author).await;
    let sealed = seed_sealable_claim(&pool, &world, "sealed by an instance admin").await;
    let touched = seed_theme(&pool, "seal-record-admin").await;
    place_in_theme(&pool, sealed, touched, 0).await;
    recompute(&pool, touched).await;
    let items = [seal_payload(&pool, sealed).await];
    // The migrations grant the role no DELETE on the tables a seal empties
    // (`docs/deploy.md`, "The maintenance role's grants"); the deployment's
    // sealing login has it. Row security still applies to the role.
    sqlx::query("GRANT DELETE ON ALL TABLES IN SCHEMA public TO epigraph_maintenance")
        .execute(&pool)
        .await
        .expect("what a sealing login holds beyond the migrations' grants");

    let group = world.group;
    let recorded: i64 =
        viewer_fixture::as_role(&pool, "epigraph_maintenance", |mut conn| async move {
            let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");
            let done =
                PrivatizationRepository::seal_claims_conn(&mut tx, group, EPOCH, &items, None)
                    .await
                    .expect("the maintenance role seals under row security");
            assert_eq!(done, vec![sealed]);
            sqlx::query(
                "INSERT INTO security_events (event_type, agent_id, success, details) \
                 VALUES ($1, NULL, true, '{}'::jsonb)",
            )
            .bind(CONTROL_EVENT)
            .execute(&mut *tx)
            .await
            .expect("an unattributed control event");
            tx.commit().await.expect("commit the seal");
            let n =
                sqlx::query_scalar("SELECT count(*) FROM security_events WHERE event_type = $1")
                    .bind(SEAL_THEMES_TOUCHED_EVENT)
                    .fetch_one(&mut *conn)
                    .await
                    .expect("read the record as the maintenance role");
            (conn, n)
        })
        .await;
    assert_eq!(recorded, 1, "the maintenance role reads the seal's record");

    let (_, control) = app_view(&pool, world.author, touched, CONTROL_EVENT).await;
    assert_eq!(
        control, 1,
        "CALIBRATION: the custodian's application session reads an unattributed event, so its \
         standing admin arm is live"
    );
    let (_, record) = app_view(&pool, world.author, touched, SEAL_THEMES_TOUCHED_EVENT).await;
    assert_eq!(
        record, 0,
        "the sealing admin's own application session must not read which themes the seal touched"
    );
}

/// Migration 445 (backlog ab53f23d): an application session cannot write a
/// touched-theme record, unattributed or as itself, nor a look-alike that
/// differs in case or surrounding blanks. Calibration: the same session
/// writes the same unattributed row under another `privatization.` type, so
/// neither the grant nor the prefix is what refuses.
///
/// Verified to fail without 445: every one of the inserts is admitted.
#[sqlx::test(migrations = "../../migrations")]
async fn an_application_session_cannot_forge_a_touched_theme_record(pool: PgPool) {
    use epigraph_db::repos::privatization::{
        SEAL_THEMES_TOUCHED_EVENT, SEAL_TOUCHED_THEME_IDS_KEY,
    };
    let (agent, _) = viewer_fixture::seed_agent_with_group(&pool, "seal-record-forger").await;
    for (event_type, author, admitted) in [
        ("privatization.test_control".to_string(), None, true),
        (SEAL_THEMES_TOUCHED_EVENT.to_string(), None, false),
        (SEAL_THEMES_TOUCHED_EVENT.to_string(), Some(agent), false),
        (SEAL_THEMES_TOUCHED_EVENT.to_uppercase(), None, false),
        (format!(" {SEAL_THEMES_TOUCHED_EVENT} "), None, false),
    ] {
        let p = pool.clone();
        let label = format!("{event_type:?} as {author:?}");
        let result = viewer_fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
            stamp_as(&mut conn, &p, agent).await;
            let r = sqlx::query(
                "INSERT INTO security_events (event_type, agent_id, success, details) \
                 VALUES ($1, $2, true, jsonb_build_object($3::text, jsonb_build_array($4::uuid)))",
            )
            .bind(event_type)
            .bind(author)
            .bind(SEAL_TOUCHED_THEME_IDS_KEY)
            .bind(Uuid::new_v4())
            .execute(&mut *conn)
            .await;
            (conn, r)
        })
        .await;
        let code = result
            .as_ref()
            .err()
            .and_then(|e| e.as_database_error())
            .and_then(|e| e.code().map(|c| c.to_string()));
        if admitted {
            assert!(
                result.is_ok(),
                "CALIBRATION: {label} is admitted: {result:?}"
            );
        } else {
            assert_eq!(code.as_deref(), Some("42501"), "{label}: {result:?}");
        }
    }
}

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

/// Migrate `pool` through `max`.
async fn migrate_to(pool: &PgPool, max: i64) {
    let migrator = sqlx::migrate::Migrator {
        migrations: std::borrow::Cow::Owned(
            MIGRATOR
                .migrations
                .iter()
                .filter(|m| m.version <= max)
                .cloned()
                .collect(),
        ),
        ignore_missing: false,
        locking: true,
        no_tx: false,
    };
    let mut conn = pool.acquire().await.expect("acquire");
    migrator.run(&mut *conn).await.expect("migrate");
    // 001's pg_dump header leaves session-level SETs behind.
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
}

/// Every policy on `security_events`, with its kind, command, roles and both
/// expressions.
async fn security_event_policies(pool: &PgPool) -> std::collections::BTreeSet<String> {
    sqlx::query_scalar::<_, String>(
        "SELECT p.polname || ' ' || p.polcmd::text || ' ' || p.polpermissive::text || ' ' \
                || p.polroles::text || ' ' \
                || coalesce(pg_get_expr(p.polqual, p.polrelid), '-') || ' ' \
                || coalesce(pg_get_expr(p.polwithcheck, p.polrelid), '-') \
           FROM pg_policy p WHERE p.polrelid = 'public.security_events'::regclass",
    )
    .fetch_all(pool)
    .await
    .expect("policies")
    .into_iter()
    .collect()
}

/// `docs/runbooks/445-undo.sql`, run twice, returns `security_events`'
/// policies to those below 445, and 445 re-applies to the same state, twice.
/// 445 only adds policies: every one that existed is unchanged.
#[sqlx::test(migrations = false)]
async fn the_445_undo_restores_the_policies_below_445(pool: PgPool) {
    let repo_file = |rel: &str| {
        let path = format!("{}/../../{rel}", env!("CARGO_MANIFEST_DIR"));
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
    };
    migrate_to(&pool, 444).await;
    let before = security_event_policies(&pool).await;
    migrate_to(&pool, 445).await;
    let through = security_event_policies(&pool).await;
    assert!(before.is_subset(&through), "445 changes no existing policy");
    assert_eq!(
        through.difference(&before).count(),
        2,
        "CALIBRATION: 445 adds two policies"
    );

    let undo = repo_file("docs/runbooks/445-undo.sql");
    for run in ["first", "second"] {
        sqlx::raw_sql(&undo)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("the {run} run of the undo applies: {e}"));
        assert_eq!(security_event_policies(&pool).await, before, "{run} run");
    }
    let up = repo_file("migrations/445_seal_theme_record_maintenance_only.sql");
    for run in ["first", "second"] {
        let mut tx = pool.begin().await.expect("begin");
        sqlx::raw_sql(&up)
            .execute(&mut *tx)
            .await
            .unwrap_or_else(|e| panic!("the {run} re-run of 445 applies: {e}"));
        tx.commit().await.expect("commit");
        assert_eq!(
            security_event_policies(&pool).await,
            through,
            "{run} re-run"
        );
    }
}

/// A seal stamps its record with the time it writes it, not with its
/// transaction's start (backlog ab53f23d): a clock reading taken AFTER the
/// seal's transaction began and before it took the privatization lock is
/// earlier than the record. That is what lets a relabel run hand its own
/// reading to the next run as the cutoff. The lock is the one the script
/// takes: it is free before `begin_batch_conn` and held until the commit.
///
/// Verified to fail with the column default (`now()`) as the stamp.
#[sqlx::test(migrations = "../../migrations")]
async fn a_seal_stamps_its_theme_record_when_it_writes_it(pool: PgPool) {
    use epigraph_db::repos::privatization::{PRIVATIZATION_LOCK_KEY, SEAL_THEMES_TOUCHED_EVENT};

    /// Whether another session could take the privatization lock now.
    async fn lock_is_free(pool: &PgPool) -> bool {
        sqlx::query_scalar("SELECT pg_try_advisory_xact_lock(hashtext($1))")
            .bind(PRIVATIZATION_LOCK_KEY)
            .fetch_one(pool)
            .await
            .expect("try the lock")
    }

    let world = seed_world(&pool).await;
    let sealed = seed_sealable_claim(&pool, &world, "sealed by a slow transaction").await;
    let touched = seed_theme(&pool, "seal-record-stamp").await;
    place_in_theme(&pool, sealed, touched, 0).await;
    recompute(&pool, touched).await;
    let items = [seal_payload(&pool, sealed).await];

    let mut tx = pool.begin().await.expect("begin the seal");
    sqlx::query("SELECT now()")
        .execute(&mut *tx)
        .await
        .expect("fix the seal transaction's start");
    assert!(lock_is_free(&pool).await, "no batch holds the lock yet");
    let cutoff: String = sqlx::query_scalar("SELECT clock_timestamp()::text")
        .fetch_one(&pool)
        .await
        .expect("a relabel run's cutoff, on another connection");
    PrivatizationRepository::begin_batch_conn(&mut tx)
        .await
        .expect("take the privatization lock");
    PrivatizationRepository::seal_claims_conn(&mut tx, world.group, EPOCH, &items, None)
        .await
        .expect("seal");
    assert!(
        !lock_is_free(&pool).await,
        "the seal holds the lock past the record's write"
    );
    let began_before: bool = sqlx::query_scalar("SELECT now() < $1::timestamptz")
        .bind(&cutoff)
        .fetch_one(&mut *tx)
        .await
        .expect("the seal's start");
    tx.commit().await.expect("commit the seal");
    assert!(
        began_before,
        "CALIBRATION: the seal's transaction began before the cutoff"
    );

    let selected: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM security_events \
          WHERE event_type = $1 AND created_at >= $2::timestamptz",
    )
    .bind(SEAL_THEMES_TOUCHED_EVENT)
    .bind(&cutoff)
    .fetch_one(&pool)
    .await
    .expect("read the record from the cutoff");
    assert_eq!(
        selected, 1,
        "the next run's cutoff selects the seal's record"
    );
}

/// The relabel script reads the record the seal writes: its event type,
/// details key and lock are the Rust constants' text (backlog ab53f23d). The script's
/// own test (`tests/theme/test_label_sealed_since.py`) seeds rows with the
/// script's constants, so without this pin the two halves could each pass
/// while naming different records.
#[test]
fn the_relabel_script_reads_the_record_the_seal_writes() {
    use epigraph_db::repos::privatization::{
        PRIVATIZATION_LOCK_KEY, SEAL_THEMES_TOUCHED_EVENT, SEAL_TOUCHED_THEME_IDS_KEY,
    };
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../scripts/label_themes_llm.py"
    );
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read {path}: {e}"));
    for (name, want) in [
        ("SEAL_THEMES_TOUCHED_EVENT", SEAL_THEMES_TOUCHED_EVENT),
        ("SEAL_TOUCHED_THEME_IDS_KEY", SEAL_TOUCHED_THEME_IDS_KEY),
        ("PRIVATIZATION_LOCK_KEY", PRIVATIZATION_LOCK_KEY),
    ] {
        let prefix = format!("{name} = \"");
        let line = text
            .lines()
            .find(|l| l.starts_with(&prefix))
            .unwrap_or_else(|| panic!("{path} defines {name} at module level"));
        let value = line[prefix.len()..]
            .strip_suffix('"')
            .unwrap_or_else(|| panic!("one plain string literal: {line}"));
        assert_eq!(
            value, want,
            "{path}'s {name} drifted from the Rust constant"
        );
    }
}

// The themes a seal empties (backlog 288801f8)
// -------------------------------------------------------------------------

async fn theme_of(pool: &PgPool, claim: Uuid) -> Option<Uuid> {
    sqlx::query_scalar("SELECT theme_id FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("read theme_id")
}

/// A member that waits for its embedding: themed, with none stored at either
/// width.
async fn place_unembedded(pool: &PgPool, claim: Uuid, theme: Uuid) {
    sqlx::query(
        "UPDATE claims SET theme_id = $2, embedding = NULL, embedding_3072 = NULL WHERE id = $1",
    )
    .bind(claim)
    .bind(theme)
    .execute(pool)
    .await
    .expect("place an unembedded member");
}

/// After real seals, the maintenance role settles the themes they left with
/// no centroid: one with no embedded member is retired (its row deleted, its
/// unembedded member unthemed), one whose waiting member was embedded since is
/// re-seeded from it. A theme that still has a centroid, and one with none
/// that no seal's record names (just created), are left alone. The read-only
/// listing names the same themes and writes nothing, a second settle finds
/// nothing, and an application session is refused.
#[sqlx::test(migrations = "../../migrations")]
async fn themes_a_seal_emptied_are_retired_or_reseeded_by_maintenance(pool: PgPool) {
    use epigraph_db::repos::claim_theme::{SealEmptiedThemes, SettledThemes};
    use epigraph_db::ClaimThemeRepository;

    let world = seed_world(&pool).await;
    let retired = seed_theme(&pool, "seal-emptied-retired").await;
    let reseeded = seed_theme(&pool, "seal-emptied-reseeded").await;
    let alive = seed_theme(&pool, "seal-touched-alive").await;
    let mut sealed = Vec::new();
    for (i, theme) in [retired, reseeded, alive].into_iter().enumerate() {
        let claim = seed_sealable_claim(&pool, &world, &format!("sealed member {i}")).await;
        place_in_theme(&pool, claim, theme, 0).await;
        sealed.push(claim);
    }
    let left_behind = seed_sealable_claim(&pool, &world, "never embedded").await;
    place_unembedded(&pool, left_behind, retired).await;
    let waiting = seed_sealable_claim(&pool, &world, "embedded after the seal").await;
    place_unembedded(&pool, waiting, reseeded).await;
    let kept = seed_sealable_claim(&pool, &world, "the live theme's other member").await;
    place_in_theme(&pool, kept, alive, 1).await;
    for theme in [retired, reseeded, alive] {
        recompute(&pool, theme).await;
    }

    let mut payloads = Vec::new();
    for claim in &sealed {
        payloads.push(seal_payload(&pool, *claim).await);
    }
    assert_eq!(commit_seal(&pool, &world, &payloads).await.len(), 3);
    let fresh = seed_theme(&pool, "just created, no centroid yet").await;
    place_in_theme(&pool, waiting, reseeded, 1).await;
    for theme in [retired, reseeded] {
        assert!(
            theme_state(&pool, theme, 1).await.1,
            "CALIBRATION: the seal left {theme} with no centroid"
        );
    }

    let want = SealEmptiedThemes {
        reseed: vec![reseeded],
        retire: vec![retired],
        unrecorded: vec![fresh],
        ..SealEmptiedThemes::default()
    };
    let (_scoped, bypass) = viewer_fixture::bypass(&pool).await;
    let viewer = &bypass;
    let public = &viewer_fixture::public_viewer(&pool).await;
    let (listed, untouched, ungranted, settled, again) =
        viewer_fixture::as_role(&pool, "epigraph_maintenance", |mut conn| async move {
            let listed = ClaimThemeRepository::seal_emptied_themes(&mut conn).await;
            let untouched: i64 =
                sqlx::query_scalar("SELECT count(*) FROM claim_themes WHERE centroid IS NULL")
                    .fetch_one(&mut *conn)
                    .await
                    .expect("count the themes with no centroid");
            // A viewer that may not write the leftover member: it re-seeds,
            // which leaves only the retirement to the settle after it.
            let ungranted =
                ClaimThemeRepository::settle_seal_emptied_themes(&mut conn, public, 1).await;
            let settled =
                ClaimThemeRepository::settle_seal_emptied_themes(&mut conn, viewer, 1).await;
            let again =
                ClaimThemeRepository::settle_seal_emptied_themes(&mut conn, viewer, 1).await;
            (conn, (listed, untouched, ungranted, settled, again))
        })
        .await;
    assert_eq!(listed.expect("list"), want);
    assert_eq!(untouched, 3, "the listing writes nothing");
    assert_eq!(
        ungranted.expect("settle without write authority"),
        SettledThemes {
            reseeded: vec![reseeded],
            unrecorded: vec![fresh],
            ..SettledThemes::default()
        },
        "a theme keeps its row while it holds a member the viewer may not write"
    );
    assert_eq!(
        settled.expect("settle"),
        SettledThemes {
            retired: vec![retired],
            unthemed_claims: vec![left_behind],
            unrecorded: vec![fresh],
            ..SettledThemes::default()
        }
    );
    assert_eq!(
        again.expect("settle again"),
        SettledThemes {
            unrecorded: vec![fresh],
            ..SettledThemes::default()
        },
        "a second settle finds nothing to do"
    );

    let mut left: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM claim_themes")
        .fetch_all(&pool)
        .await
        .expect("list themes");
    left.sort_unstable();
    let mut expected = vec![reseeded, alive, fresh];
    expected.sort_unstable();
    assert_eq!(left, expected, "only the emptied theme is deleted");
    assert_eq!(theme_of(&pool, left_behind).await, None);
    assert_eq!(theme_of(&pool, waiting).await, Some(reseeded));
    let (count, null, distance) = theme_state(&pool, reseeded, 1).await;
    assert_eq!((count, null), (1, false), "re-seeded from its one member");
    assert!(
        distance.expect("a centroid") < 1e-6,
        "the centroid is the embedded member's vector, not the sealed one's"
    );
    assert_eq!(theme_of(&pool, kept).await, Some(alive));

    viewer_fixture::grant_app_privileges(&pool, "epigraph_app").await;
    let refused = viewer_fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
        let r = ClaimThemeRepository::settle_seal_emptied_themes(&mut conn, viewer, 1).await;
        (conn, r)
    })
    .await;
    assert!(
        matches!(refused, Err(epigraph_db::DbError::InvalidData { .. })),
        "an application session must be refused, not see nothing to do: {refused:?}"
    );
}

/// Run a settle on its own maintenance connection beside `other`, an open
/// transaction of another session: `other` acts, the settle is started, and
/// once it waits on a lock (or has finished), `then` runs in `other`'s
/// transaction, which commits. Returns the settle's outcome and `then`'s.
async fn settle_beside(
    pool: &PgPool,
    mut other: sqlx::Transaction<'static, sqlx::Postgres>,
    then: Option<(Uuid, Vec<SealCommitItem>)>,
) -> (
    Result<epigraph_db::repos::claim_theme::SettledThemes, epigraph_db::DbError>,
    Result<Vec<Uuid>, epigraph_db::DbError>,
) {
    let settle_pool = pool.clone();
    let (tell_pid, pid) = tokio::sync::oneshot::channel::<i32>();
    let settle = tokio::spawn(async move {
        let (_scoped, viewer) = viewer_fixture::bypass(&settle_pool).await;
        let mut conn = settle_pool.acquire().await.expect("a connection");
        // The settle pins its own isolation level.
        sqlx::query("SET default_transaction_isolation = 'repeatable read'")
            .execute(&mut *conn)
            .await
            .expect("set the session's default");
        let me: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *conn)
            .await
            .expect("the settle's pid");
        tell_pid.send(me).expect("hand the pid over");
        epigraph_db::ClaimThemeRepository::settle_seal_emptied_themes(&mut conn, &viewer, 10).await
    });
    let pid = pid.await.expect("the settle started");
    for _ in 0..200 {
        let waiting: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
              WHERE pid = $1 AND wait_event_type = 'Lock')",
        )
        .bind(pid)
        .fetch_one(pool)
        .await
        .expect("look at the settle");
        if waiting || settle.is_finished() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let acted = match &then {
        Some((group, items)) => {
            PrivatizationRepository::seal_claims_conn(&mut other, *group, EPOCH, items, None).await
        }
        None => Ok(Vec::new()),
    };
    if acted.is_ok() {
        other.commit().await.expect("commit the other session");
    } else {
        other.rollback().await.expect("roll the other session back");
    }
    (settle.await.expect("the settle task"), acted)
}

/// A theme with no centroid that a seal's record names, whose two waiting
/// members have no embedding.
async fn emptied_theme(pool: &PgPool, world: &World, name: &str) -> (Uuid, [Uuid; 2]) {
    let theme = seed_theme(pool, name).await;
    let sealed = seed_sealable_claim(pool, world, &format!("{name}: sealed member")).await;
    place_in_theme(pool, sealed, theme, 0).await;
    let mut waiting = [Uuid::nil(); 2];
    for (i, slot) in waiting.iter_mut().enumerate() {
        *slot = seed_sealable_claim(pool, world, &format!("{name}: waiting member {i}")).await;
        place_unembedded(pool, *slot, theme).await;
    }
    recompute(pool, theme).await;
    let payload = seal_payload(pool, sealed).await;
    assert_eq!(commit_seal(pool, world, &[payload]).await, vec![sealed]);
    assert!(
        theme_state(pool, theme, 0).await.1,
        "CALIBRATION: the seal left {theme} with no centroid"
    );
    (theme, waiting)
}

/// A settle waits for a privatization batch that holds the batch lock, and
/// lists the themes as that batch left them: the theme's last embedded member
/// is sealed by the batch, so the theme is retired, not re-seeded.
#[sqlx::test(migrations = "../../migrations")]
async fn a_settle_waits_for_a_running_batch_and_reads_what_it_committed(pool: PgPool) {
    let world = seed_world(&pool).await;
    let (theme, [member, other]) = emptied_theme(&pool, &world, "settled after a batch").await;
    place_in_theme(&pool, member, theme, 1).await;
    let payload = seal_payload(&pool, member).await;

    let mut batch = pool.begin().await.expect("begin the batch");
    PrivatizationRepository::begin_batch_conn(&mut batch)
        .await
        .expect("take the batch lock");
    let done =
        PrivatizationRepository::seal_claims_conn(&mut batch, world.group, EPOCH, &[payload], None)
            .await
            .expect("seal in the batch");
    assert_eq!(done, vec![member]);
    let (settled, _) = settle_beside(&pool, batch, None).await;

    let settled = settled.expect("settle");
    assert_eq!(settled.reseeded, Vec::<Uuid>::new());
    assert_eq!(settled.retired, vec![theme]);
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM claim_themes WHERE id = $1")
        .bind(theme)
        .fetch_one(&pool)
        .await
        .expect("look the theme up");
    assert_eq!(rows, 0, "the retired theme's row is deleted");
    assert_eq!(theme_of(&pool, member).await, None);
    assert_eq!(theme_of(&pool, other).await, None);
}

/// A settle takes the batch lock before any row lock: a batch that already
/// holds a waiting member of a theme to retire, and then changes a theme to
/// re-seed, finishes, and so does the settle after it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_settle_takes_the_batch_lock_before_any_row(pool: PgPool) {
    let world = seed_world(&pool).await;
    let (retired, [held, _]) = emptied_theme(&pool, &world, "to retire").await;
    let (reseeded, [stays, sealed]) = emptied_theme(&pool, &world, "to re-seed").await;
    place_in_theme(&pool, stays, reseeded, 1).await;
    place_in_theme(&pool, sealed, reseeded, 0).await;
    let payload = seal_payload(&pool, sealed).await;

    let mut batch = pool.begin().await.expect("begin the batch");
    PrivatizationRepository::begin_batch_conn(&mut batch)
        .await
        .expect("take the batch lock");
    sqlx::query("SELECT id FROM claims WHERE id = $1 FOR UPDATE")
        .bind(held)
        .execute(&mut *batch)
        .await
        .expect("lock the waiting member");
    let (settled, sealed_now) =
        settle_beside(&pool, batch, Some((world.group, vec![payload]))).await;

    assert_eq!(sealed_now.expect("the batch finishes"), vec![sealed]);
    assert_eq!(settled.expect("the settle finishes").retired, vec![retired]);
    let (count, null, distance) = theme_state(&pool, reseeded, 1).await;
    assert_eq!((count, null), (1, false));
    assert!(
        distance.expect("a centroid") < 1e-6,
        "the theme's centroid is its one embedded member's vector"
    );
}

/// One settle on a maintenance connection, retiring at most `max_retired`.
async fn settle(
    pool: &PgPool,
    max_retired: usize,
) -> epigraph_db::repos::claim_theme::SettledThemes {
    let (_scoped, viewer) = viewer_fixture::bypass(pool).await;
    let mut conn = pool.acquire().await.expect("a connection");
    epigraph_db::ClaimThemeRepository::settle_seal_emptied_themes(&mut conn, &viewer, max_retired)
        .await
        .expect("settle")
}

/// With more themes to retire than the limit, a settle retires none of them,
/// unthemes no member and names them all; the re-seed still happens. At the
/// limit it retires them.
#[sqlx::test(migrations = "../../migrations")]
async fn a_settle_over_its_limit_retires_no_theme(pool: PgPool) {
    let world = seed_world(&pool).await;
    let (first, members) = emptied_theme(&pool, &world, "first of two").await;
    let (second, _) = emptied_theme(&pool, &world, "second of two").await;
    let (reseeded, [embedded, _]) = emptied_theme(&pool, &world, "to re-seed").await;
    place_in_theme(&pool, embedded, reseeded, 1).await;
    let mut both = vec![first, second];
    both.sort_unstable();

    let over = settle(&pool, 1).await;
    assert_eq!(over.over_limit, both);
    assert_eq!(over.retired, Vec::<Uuid>::new());
    assert_eq!(over.unthemed_claims, Vec::<Uuid>::new());
    assert_eq!(over.reseeded, vec![reseeded]);
    for member in members {
        assert_eq!(theme_of(&pool, member).await, Some(first));
    }

    let at = settle(&pool, 2).await;
    assert_eq!((at.retired, at.over_limit), (both, Vec::new()));
    assert_eq!(at.unthemed_claims.len(), 4, "two members of each");
}

/// A theme still used at 3072 dimensions is not retired: neither one with a
/// member that has an `embedding_3072`, nor one with a `centroid_3072`. Both
/// keep their members and are reported.
#[sqlx::test(migrations = "../../migrations")]
async fn a_theme_used_at_3072_dimensions_is_not_retired(pool: PgPool) {
    let world = seed_world(&pool).await;
    let (by_member, waiting) = emptied_theme(&pool, &world, "a 3072-d member").await;
    give_3072(&pool, waiting[0], 0).await;
    let (by_centroid, others) = emptied_theme(&pool, &world, "a 3072-d centroid").await;
    sqlx::query("UPDATE claim_themes SET centroid_3072 = $2::vector WHERE id = $1")
        .bind(by_centroid)
        .bind(alternating_literal(3072, 0))
        .execute(&pool)
        .await
        .expect("give the theme a centroid_3072");
    let mut both = vec![by_member, by_centroid];
    both.sort_unstable();

    let settled = settle(&pool, 10).await;
    assert_eq!(settled.kept_3072, both);
    assert_eq!(settled.retired, Vec::<Uuid>::new());
    assert_eq!(settled.unthemed_claims, Vec::<Uuid>::new());
    for (theme, members) in [(by_member, waiting), (by_centroid, others)] {
        for member in members {
            assert_eq!(theme_of(&pool, member).await, Some(theme));
        }
    }
}

/// A write another session makes while a settle runs is kept: each write of
/// the settle re-checks the condition it was listed under.
#[sqlx::test(migrations = "../../migrations")]
async fn a_settle_keeps_what_another_session_wrote_meanwhile(pool: PgPool) {
    let world = seed_world(&pool).await;
    let set_centroid = "UPDATE claim_themes SET centroid = $2::vector WHERE id = $1";
    let embed = "UPDATE claims SET embedding = $2::vector WHERE id = $1";
    let embed_3072 = "UPDATE claims SET embedding_3072 = $2::vector WHERE id = $1";
    let set_centroid_3072 = "UPDATE claim_themes SET centroid_3072 = $2::vector WHERE id = $1";
    let beside = |sql: &'static str, id: Uuid, dims: usize| {
        let pool = pool.clone();
        async move {
            let mut other = pool.begin().await.expect("begin the other session");
            sqlx::query(sql)
                .bind(id)
                .bind(alternating_literal(dims, 0))
                .execute(&mut *other)
                .await
                .expect("the other session's write");
            settle_beside(&pool, other, None).await.0.expect("settle")
        }
    };

    // A theme to re-seed got a centroid: that one stays.
    let (theme, [member, _]) = emptied_theme(&pool, &world, "re-seed, then a centroid").await;
    place_in_theme(&pool, member, theme, 1).await;
    let settled = beside(set_centroid, theme, 1536).await;
    assert_eq!(settled.reseeded, Vec::<Uuid>::new());
    let (_, _, distance) = theme_state(&pool, theme, 0).await;
    assert!(
        distance.expect("a centroid") < 1e-6,
        "the other session's centroid was overwritten"
    );

    // A theme to retire got a centroid, at either width: its row stays.
    for (sql, dims) in [(set_centroid, 1536), (set_centroid_3072, 3072)] {
        let (theme, _) = emptied_theme(&pool, &world, &format!("retire, then {dims}")).await;
        let settled = beside(sql, theme, dims).await;
        assert_eq!(settled.retired, Vec::<Uuid>::new(), "{dims}");
        let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM claim_themes WHERE id = $1")
            .bind(theme)
            .fetch_one(&pool)
            .await
            .expect("look the theme up");
        assert_eq!(rows, 1, "a theme that got a {dims}-d centroid was deleted");
    }

    // A member of a theme to retire got an embedding, at either width: it
    // keeps its theme, whose row stays; the other member is unthemed.
    for (sql, dims) in [(embed, 1536), (embed_3072, 3072)] {
        let (theme, [member, waiting]) =
            emptied_theme(&pool, &world, &format!("retire, then embed {dims}")).await;
        let settled = beside(sql, member, dims).await;
        assert_eq!(settled.retired, Vec::<Uuid>::new(), "{dims}");
        assert_eq!(settled.unthemed_claims, vec![waiting], "{dims}");
        assert_eq!(theme_of(&pool, member).await, Some(theme), "{dims}");
        // Settled, so the next round's settle does not wait on this theme.
        settle(&pool, 10).await;
    }
}

// =========================================================================
// The theme channel at 3072 dimensions (backlog 288801f8)
// =========================================================================

/// Gives `claim` a phase-`phase` `embedding_3072`.
async fn give_3072(pool: &PgPool, claim: Uuid, phase: usize) {
    sqlx::query("UPDATE claims SET embedding_3072 = $2::vector WHERE id = $1")
        .bind(claim)
        .bind(alternating_literal(3072, phase))
        .execute(pool)
        .await
        .expect("give the claim a 3072-d embedding");
}

/// Seeds `centroid_3072` the way `scripts/seed_themes_from_textbooks.py` does:
/// the mean of the members' `embedding_3072`.
async fn seed_centroid_3072_from_members(pool: &PgPool, theme: Uuid) {
    sqlx::query(
        "UPDATE claim_themes t SET centroid_3072 = \
           (SELECT avg(c.embedding_3072)::vector(3072) FROM claims c \
             WHERE c.theme_id = t.id AND c.embedding_3072 IS NOT NULL) \
         WHERE t.id = $1",
    )
    .bind(theme)
    .execute(pool)
    .await
    .expect("seed centroid_3072");
}

/// `(centroid_3072 IS NULL, cosine distance to the phase-`phase` 3072 vector)`.
async fn theme_state_3072(pool: &PgPool, theme: Uuid, phase: usize) -> (bool, Option<f64>) {
    sqlx::query_as(
        "SELECT centroid_3072 IS NULL, (centroid_3072 <=> $2::vector)::float8 \
           FROM claim_themes WHERE id = $1",
    )
    .bind(theme)
    .bind(alternating_literal(3072, phase))
    .fetch_one(pool)
    .await
    .expect("read theme 3072")
}

/// A seeded `centroid_3072` CAN derive from a claim that is later sealed: the
/// textbook seed averages members' `embedding_3072`. A one-member theme's
/// `centroid_3072` is then the sealed vector, so the seal must clear it, as it
/// clears the 1536-d centroid.
#[sqlx::test(migrations = "../../migrations")]
async fn a_seal_clears_a_centroid_3072_that_was_the_sealed_vector(pool: PgPool) {
    let world = seed_world(&pool).await;
    let sealed = seed_sealable_claim(&pool, &world, "the only seeded member").await;
    let theme = seed_theme(&pool, "seal-singleton-3072").await;
    place_in_theme(&pool, sealed, theme, 0).await;
    give_3072(&pool, sealed, 0).await;
    recompute(&pool, theme).await;
    seed_centroid_3072_from_members(&pool, theme).await;

    // CALIBRATION: the seeded centroid_3072 is exactly the member's vector.
    let (null, distance) = theme_state_3072(&pool, theme, 0).await;
    assert!(!null, "fixture: the theme has a centroid_3072");
    assert!(
        distance.expect("a centroid_3072") < 1e-6,
        "fixture: a one-member centroid_3072 is that member's vector"
    );

    let payload = seal_payload(&pool, sealed).await;
    assert_eq!(commit_seal(&pool, &world, &[payload]).await, vec![sealed]);

    let (null, _) = theme_state_3072(&pool, theme, 0).await;
    assert!(
        null,
        "a centroid_3072 that was the sealed vector must not survive the seal"
    );
}

/// With a member left, `centroid_3072` is recomputed over it alone; a theme
/// whose `centroid_3072` was never set keeps it NULL (the seal does not start
/// populating the column the search route counts).
#[sqlx::test(migrations = "../../migrations")]
async fn a_seal_recomputes_a_set_centroid_3072_and_leaves_an_unset_one_null(pool: PgPool) {
    let world = seed_world(&pool).await;
    let sealed = seed_sealable_claim(&pool, &world, "the sealed 3072 member").await;
    let kept = seed_sealable_claim(&pool, &world, "the 3072 member that stays").await;
    let theme = seed_theme(&pool, "seal-mixed-3072").await;
    place_in_theme(&pool, sealed, theme, 0).await;
    place_in_theme(&pool, kept, theme, 1).await;
    give_3072(&pool, sealed, 0).await;
    give_3072(&pool, kept, 1).await;
    recompute(&pool, theme).await;
    seed_centroid_3072_from_members(&pool, theme).await;

    let sealed_too = seed_sealable_claim(&pool, &world, "the unseeded theme member").await;
    let kept_too = seed_sealable_claim(&pool, &world, "the unseeded member that stays").await;
    let unseeded = seed_theme(&pool, "seal-unseeded-3072").await;
    place_in_theme(&pool, sealed_too, unseeded, 0).await;
    place_in_theme(&pool, kept_too, unseeded, 1).await;
    give_3072(&pool, sealed_too, 0).await;
    give_3072(&pool, kept_too, 1).await;
    recompute(&pool, unseeded).await;

    // CALIBRATION: the two-member centroid_3072 is far from the kept vector.
    let (null, distance) = theme_state_3072(&pool, theme, 1).await;
    assert!(!null, "fixture: the theme has a centroid_3072");
    let distance = distance.expect("a centroid_3072");
    assert!(
        distance > 0.2,
        "fixture: the two-member centroid_3072 is not the kept vector (distance {distance})"
    );
    assert!(
        theme_state_3072(&pool, unseeded, 1).await.0,
        "fixture: the second theme has no centroid_3072"
    );

    let payloads = vec![
        seal_payload(&pool, sealed).await,
        seal_payload(&pool, sealed_too).await,
    ];
    let mut done = commit_seal(&pool, &world, &payloads).await;
    done.sort();
    let mut expected = vec![sealed, sealed_too];
    expected.sort();
    assert_eq!(done, expected);

    let (null, distance) = theme_state_3072(&pool, theme, 1).await;
    assert!(
        !null,
        "the theme keeps a centroid_3072 over its remaining member"
    );
    let distance = distance.expect("a centroid_3072");
    assert!(
        distance < 1e-6,
        "the centroid_3072 is the remaining member's vector alone (distance {distance})"
    );
    assert!(
        theme_state_3072(&pool, unseeded, 1).await.0,
        "an unset centroid_3072 stays NULL"
    );
}

// =========================================================================
// The k-means cluster channel (backlog 06cdffaa)
// =========================================================================

/// The clustering run every cluster fixture below writes under.
const CLUSTER_RUN: Uuid = Uuid::from_u128(0x06cd_ffaa);

/// Put `claim` in cluster `cluster` of [`CLUSTER_RUN`] (`claim_clusters`).
async fn place_in_cluster(pool: &PgPool, claim: Uuid, cluster: i32) {
    sqlx::query(
        "INSERT INTO claim_clusters (claim_id, cluster_id, centroid_distance, \
            second_centroid_dist, boundary_ratio, silhouette_score, cluster_run_id) \
         VALUES ($1, $2, 0.1, 0.2, 0.5, 0.5, $3)",
    )
    .bind(claim)
    .bind(cluster)
    .bind(CLUSTER_RUN)
    .execute(pool)
    .await
    .expect("place the claim in the cluster");
}

/// Store cluster `cluster`'s centroid in every centroid column a run can
/// carry: the 32-d UMAP centroid (222), the legacy padded one (001) and the
/// 3072-d one (027).
async fn store_cluster_centroid(pool: &PgPool, cluster: i32) {
    sqlx::query(
        "INSERT INTO cluster_centroids (cluster_run_id, cluster_id, umap_centroid, centroid, \
                                        centroid_3072, claim_count) \
         VALUES ($1, $2, $3::vector, $4::vector, $5::vector, 1)",
    )
    .bind(CLUSTER_RUN)
    .bind(cluster)
    .bind(alternating_literal(32, 0))
    .bind(alternating_literal(1536, 0))
    .bind(alternating_literal(3072, 0))
    .execute(pool)
    .await
    .expect("store the cluster centroid");
}

/// The cluster ids of [`CLUSTER_RUN`] that still hold a centroid row.
async fn clusters_with_a_centroid(pool: &PgPool) -> Vec<i32> {
    sqlx::query_scalar(
        "SELECT cluster_id FROM cluster_centroids WHERE cluster_run_id = $1 ORDER BY cluster_id",
    )
    .bind(CLUSTER_RUN)
    .fetch_all(pool)
    .await
    .expect("read the run's centroids")
}

/// The members of [`CLUSTER_RUN`] that still hold a membership row, as
/// `(cluster, claim)`.
async fn cluster_members(pool: &PgPool) -> Vec<(i32, Uuid)> {
    sqlx::query_as(
        "SELECT cluster_id, claim_id FROM claim_clusters WHERE cluster_run_id = $1 \
          ORDER BY cluster_id, claim_id",
    )
    .bind(CLUSTER_RUN)
    .fetch_all(pool)
    .await
    .expect("read the run's memberships")
}

/// A k-means centroid averages its members' vectors, the sealed one's too, in
/// a table with no tenancy and no policy, and it cannot be recomputed in SQL
/// (the members' UMAP coordinates are not stored). The seal therefore deletes,
/// in its own transaction, the centroid of every cluster with a sealed member
/// and every membership row of that cluster, an unsealed member's included. A
/// cluster with no sealed member keeps both.
///
/// Verified to fail: without the seal's cluster step, all three centroids
/// survive; with the step limited to clusters whose members are all sealed,
/// cluster 1 survives; with the membership DELETE limited to the sealed
/// claims, the unsealed member of cluster 1 keeps its row.
#[sqlx::test(migrations = "../../migrations")]
async fn a_seal_deletes_every_cluster_with_a_sealed_member(pool: PgPool) {
    let world = seed_world(&pool).await;
    let sealed = seed_sealable_claim(&pool, &world, "the only member of cluster zero").await;
    let co_sealed = seed_sealable_claim(&pool, &world, "a sealed member of cluster one").await;
    let beside = seed_sealable_claim(&pool, &world, "the unsealed member of cluster one").await;
    let apart = seed_sealable_claim(&pool, &world, "the only member of cluster two").await;
    for (claim, cluster) in [(sealed, 0), (co_sealed, 1), (beside, 1), (apart, 2)] {
        place_in_cluster(&pool, claim, cluster).await;
    }
    for cluster in [0, 1, 2] {
        store_cluster_centroid(&pool, cluster).await;
    }
    assert_eq!(
        clusters_with_a_centroid(&pool).await,
        vec![0, 1, 2],
        "CALIBRATION: every cluster of the run holds a centroid before the seal"
    );
    assert_eq!(cluster_members(&pool).await.len(), 4, "CALIBRATION");

    let items = [
        seal_payload(&pool, sealed).await,
        seal_payload(&pool, co_sealed).await,
    ];
    let mut done = commit_seal(&pool, &world, &items).await;
    done.sort();
    let mut want = vec![sealed, co_sealed];
    want.sort();
    assert_eq!(done, want, "CALIBRATION: both claims were sealed");

    assert_eq!(
        clusters_with_a_centroid(&pool).await,
        vec![2],
        "a cluster with a sealed member keeps no centroid, whether its other members are sealed \
         (0) or not (1); a cluster with none (2) keeps its own"
    );
    assert_eq!(
        cluster_members(&pool).await,
        vec![(2, apart)],
        "nor does it keep a membership row, of a sealed or an unsealed member"
    );

    // A re-delivered commit finds the ciphertext rows and does nothing more.
    assert!(commit_seal(&pool, &world, &items).await.is_empty());
    assert_eq!(clusters_with_a_centroid(&pool).await, vec![2]);
}

/// The one-off pass: the read reports exactly the clusters with a sealed
/// member and the rows the delete then removes, and writes nothing; the delete
/// reports the same and removes those rows and no other; a second delete finds
/// nothing.
///
/// Verified to fail: with the two statements' cluster text limited to clusters
/// whose members are all sealed, cluster 1 is not reported.
#[sqlx::test(migrations = "../../migrations")]
async fn the_one_off_pass_finds_and_deletes_the_clusters_with_a_sealed_member(pool: PgPool) {
    let world = seed_world(&pool).await;
    let sealed = seed_sealable_claim(&pool, &world, "alone in cluster zero").await;
    let co_sealed = seed_sealable_claim(&pool, &world, "in cluster one").await;
    let no_centroid = seed_sealable_claim(&pool, &world, "in cluster two").await;
    let beside = seed_sealable_claim(&pool, &world, "never sealed, in cluster one").await;
    let apart = seed_sealable_claim(&pool, &world, "never sealed, in cluster three").await;
    let items = [
        seal_payload(&pool, sealed).await,
        seal_payload(&pool, co_sealed).await,
        seal_payload(&pool, no_centroid).await,
    ];
    assert_eq!(commit_seal(&pool, &world, &items).await.len(), 3);

    // Memberships and centroids written after the seal, as the clustering
    // script writes them.
    for (claim, cluster) in [
        (sealed, 0),
        (co_sealed, 1),
        (beside, 1),
        (no_centroid, 2),
        (apart, 3),
    ] {
        place_in_cluster(&pool, claim, cluster).await;
    }
    for cluster in [0, 1, 3] {
        store_cluster_centroid(&pool, cluster).await;
    }

    let (scoped, _viewer) = viewer_fixture::bypass(&pool).await;
    let (mut conn, _lease) = scoped
        .unscoped_for_maintenance(epigraph_db::visibility::SystemReason::PrivatizationApply)
        .await
        .expect("maintenance connection");

    let want: Vec<SealedMemberCluster> = [(0, 1, 1), (1, 1, 2), (2, 0, 1)]
        .into_iter()
        .map(|(cluster_id, centroids, memberships)| SealedMemberCluster {
            cluster_run_id: CLUSTER_RUN,
            cluster_id,
            centroids,
            memberships,
        })
        .collect();
    let found = PrivatizationRepository::clusters_with_sealed_members_conn(&mut conn, None)
        .await
        .expect("the dry-run read");
    assert_eq!(found, want);
    assert_eq!(
        (
            clusters_with_a_centroid(&pool).await,
            cluster_members(&pool).await.len()
        ),
        (vec![0, 1, 3], 5),
        "the read writes nothing"
    );

    let deleted =
        PrivatizationRepository::delete_clusters_with_sealed_members_conn(&mut conn, None)
            .await
            .expect("the delete");
    assert_eq!(deleted, want, "the delete reports what the read did");
    assert_eq!(clusters_with_a_centroid(&pool).await, vec![3]);
    assert_eq!(cluster_members(&pool).await, vec![(3, apart)]);
    let again = PrivatizationRepository::delete_clusters_with_sealed_members_conn(&mut conn, None)
        .await
        .expect("the second delete");
    assert!(again.is_empty(), "{again:?}");
}

// =========================================================================
// The claim map: stored cluster labels and membership rows (backlog 06cdffaa)
// =========================================================================

/// Store `label` for cluster `cluster` of clustering run `run`, written
/// `minutes_ago` from `members` claims. A script writes a run's (or a split's)
/// labels in one transaction, so labels written together share a time.
async fn store_cluster_label(
    pool: &PgPool,
    (run, cluster): (Uuid, i32),
    label: &str,
    members: i32,
    minutes_ago: i32,
) {
    sqlx::query(
        "INSERT INTO cluster_labels (cluster_run_id, cluster_id, label, sample_count, created_at) \
         VALUES ($1, $2, $3, $4, timestamptz '2026-01-01' - make_interval(mins => $5))",
    )
    .bind(run)
    .bind(cluster)
    .bind(label)
    .bind(members)
    .bind(minutes_ago)
    .execute(pool)
    .await
    .expect("store the cluster label");
}

/// The labels of clustering run `run`, by cluster id.
async fn cluster_labels(pool: &PgPool, run: Uuid) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT label FROM cluster_labels WHERE cluster_run_id = $1 ORDER BY cluster_id",
    )
    .bind(run)
    .fetch_all(pool)
    .await
    .expect("read the labels")
}

/// One graph run holding `claims` in one cluster and one neighbourhood.
async fn place_on_map(pool: &PgPool, claims: &[Uuid]) {
    let (run, cluster, hood) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    sqlx::query("INSERT INTO graph_cluster_runs (run_id, cluster_count) VALUES ($1, 1)")
        .bind(run)
        .execute(pool)
        .await
        .expect("seed the run");
    sqlx::query("INSERT INTO graph_clusters (id, run_id, label, size) VALUES ($1, $2, 'all', 2)")
        .bind(cluster)
        .bind(run)
        .execute(pool)
        .await
        .expect("seed the graph cluster");
    sqlx::query(
        "WITH t AS (INSERT INTO claim_themes (label) VALUES ('map theme') RETURNING id) \
         INSERT INTO graph_neighborhoods (id, run_id, theme_id, label, size) \
         SELECT $1, $2, t.id, 'all', 2 FROM t",
    )
    .bind(hood)
    .bind(run)
    .execute(pool)
    .await
    .expect("seed the neighbourhood");
    for (table, column, to) in [
        ("claim_cluster_membership", "cluster_id", cluster),
        ("claim_neighborhood_membership", "neighborhood_id", hood),
    ] {
        sqlx::query(&format!(
            "INSERT INTO {table} (claim_id, run_id, {column}) \
             SELECT c, $2, $3 FROM unnest($1::uuid[]) c"
        ))
        .bind(claims)
        .bind(run)
        .bind(to)
        .execute(pool)
        .await
        .unwrap_or_else(|e| panic!("seed {table}: {e}"));
    }
}

/// `claim`'s row counts in the graph map's two membership tables.
async fn map_rows(pool: &PgPool, claim: Uuid) -> (i64, i64) {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM claim_cluster_membership WHERE claim_id = $1), \
                (SELECT count(*) FROM claim_neighborhood_membership WHERE claim_id = $1)",
    )
    .bind(claim)
    .fetch_one(pool)
    .await
    .expect("count the map rows")
}

/// A seal replaces the stored label of every cluster the sealed claim belongs
/// to (alone or beside an unsealed member) and of another cluster whose label
/// quotes it; a label written with them whose members are all readable stays.
///
/// Verified to fail: without the seal's label step the first two survive; with
/// `HAS_SEALED_MEMBER` requiring every member sealed, the mixed cluster's
/// label survives; without `QUOTES_CLAIM`, the two quoting labels survive;
/// matching the excerpt without its separators replaces the last one.
#[sqlx::test(migrations = "../../migrations")]
async fn a_seal_replaces_the_stored_labels_of_its_claims_clusters(pool: PgPool) {
    let world = seed_world(&pool).await;
    // Longer than the 100 characters a label takes of a claim, and holding the
    // label's own separator.
    let text = format!("the alpha result; {}", "measured twice ".repeat(12));
    let alone = seed_sealable_claim(&pool, &world, &text).await;
    let beside = seed_sealable_claim(&pool, &world, "the beta result").await;
    place_in_cluster(&pool, alone, 0).await;
    let prefixed = seed_sealable_claim(&pool, &world, "DS: the epsilon result").await;
    place_in_cluster(&pool, beside, 1).await;
    for (content, cluster) in [("c1", 1), ("c2", 2), ("c3", 3), ("c4", 4), ("c5", 5)] {
        let readable = seed_sealable_claim(&pool, &world, content).await;
        place_in_cluster(&pool, readable, cluster).await;
    }
    let excerpt: String = text.chars().take(100).collect();
    for (cluster, label, members) in [
        (0, excerpt.clone(), 1),
        (1, "beta and gamma results".into(), 2),
        (
            2,
            format!("the gamma result; {excerpt}; the delta result"),
            1,
        ),
        (3, "DS: the beta result; the delta result".into(), 1),
        // Shares words with a sealed claim, quotes none.
        (4, "the beta result of another study".into(), 1),
        // The claim's own text starts with the script's prefix.
        (5, "DS: the epsilon result; the delta result".into(), 1),
    ] {
        store_cluster_label(&pool, (CLUSTER_RUN, cluster), &label, members, 0).await;
    }

    let items = [
        seal_payload(&pool, alone).await,
        seal_payload(&pool, beside).await,
        seal_payload(&pool, prefixed).await,
    ];
    assert_eq!(commit_seal(&pool, &world, &items).await.len(), 3);

    assert_eq!(
        cluster_labels(&pool, CLUSTER_RUN).await,
        [
            "cluster-0",
            "cluster-1",
            "cluster-2",
            "cluster-3",
            "the beta result of another study",
            "cluster-5"
        ],
    );
}

/// A seal also replaces the labels whose source members `claim_clusters` no
/// longer tells: those of a superseded run, of a cluster split since its label
/// was written (whatever it still holds), and of a cluster with fewer members
/// than its label records, or none. So does a name `refine_clusters.py` stored
/// for a sibling of the sealed claim's cluster. Another label of the newest
/// write whose members are all there and readable stays.
///
/// Verified to fail: without `UNTRACED` all three survive; without its "no
/// newer label" half, the split parent's survives; without its member count,
/// the short cluster's survives; without that count's floor of one, the empty
/// cluster's; without the seal's `REFINED` arm, the refined sibling's.
#[sqlx::test(migrations = "../../migrations")]
async fn a_seal_replaces_the_labels_whose_source_members_cannot_be_told(pool: PgPool) {
    let world = seed_world(&pool).await;
    let sealed = seed_sealable_claim(&pool, &world, "moved by the split").await;
    // Cluster 0 was split: `sealed` went to 10, one member stayed.
    place_in_cluster(&pool, sealed, 10).await;
    for (content, cluster) in [
        ("stayed", 0),
        ("s1", 11),
        ("s2", 12),
        ("s3", 12),
        ("s4", 14),
    ] {
        let readable = seed_sealable_claim(&pool, &world, content).await;
        place_in_cluster(&pool, readable, cluster).await;
    }
    // Names, as the LLM or the operator writes them: they quote no claim.
    let superseded = Uuid::new_v4();
    store_cluster_label(&pool, (superseded, 0), "Superseded Name", 1, 50).await;
    // The assign phase refreshes `sample_count`, so the count alone looks whole.
    store_cluster_label(&pool, (CLUSTER_RUN, 0), "Parent Name", 1, 40).await;
    store_cluster_label(&pool, (CLUSTER_RUN, 10), "First Child", 1, 0).await;
    store_cluster_label(&pool, (CLUSTER_RUN, 11), "Short Child", 2, 0).await;
    store_cluster_label(&pool, (CLUSTER_RUN, 12), "Readable Child", 2, 0).await;
    store_cluster_label(&pool, (CLUSTER_RUN, 13), "Empty Child", 0, 0).await;
    store_cluster_label(&pool, (CLUSTER_RUN, 14), "Refined: Sibling", 1, 0).await;

    let items = [seal_payload(&pool, sealed).await];
    assert_eq!(commit_seal(&pool, &world, &items).await, vec![sealed]);

    assert_eq!(cluster_labels(&pool, superseded).await, ["cluster-0"]);
    assert_eq!(
        cluster_labels(&pool, CLUSTER_RUN).await,
        [
            "cluster-0",
            "cluster-10",
            "cluster-11",
            "Readable Child",
            "cluster-13",
            "cluster-14"
        ],
    );
}

/// A seal deletes the sealed claim's graph cluster and neighbourhood rows of
/// EVERY run, and no other claim's (a claim sealed earlier included), and the
/// name of each of its neighbourhoods becomes the placeholder; another
/// neighbourhood keeps its name.
///
/// Verified to fail: without the seal's graph step both runs' rows stay;
/// without its label statement the names stay; without the claim list on the
/// DELETE the earlier claim's later rows go too.
#[sqlx::test(migrations = "../../migrations")]
async fn a_seal_takes_its_claims_off_the_graph_map(pool: PgPool) {
    let world = seed_world(&pool).await;
    let sealed = seed_sealable_claim(&pool, &world, "leaves the map").await;
    let kept = seed_sealable_claim(&pool, &world, "stays on the map").await;
    place_on_map(&pool, &[sealed, kept]).await;
    place_on_map(&pool, &[sealed, kept]).await;
    place_on_map(&pool, &[kept]).await;
    assert_eq!(map_rows(&pool, sealed).await, (2, 2), "CALIBRATION");
    // Sealed first, and placed by a run that read it before that.
    let earlier = seed_sealable_claim(&pool, &world, "sealed before").await;
    let items = [seal_payload(&pool, earlier).await];
    assert_eq!(commit_seal(&pool, &world, &items).await, vec![earlier]);
    place_on_map(&pool, &[earlier]).await;

    let items = [seal_payload(&pool, sealed).await];
    assert_eq!(commit_seal(&pool, &world, &items).await, vec![sealed]);
    assert_eq!(map_rows(&pool, earlier).await, (1, 1));

    assert_eq!(map_rows(&pool, sealed).await, (0, 0));
    assert_eq!(map_rows(&pool, kept).await, (3, 3));
    let named: Vec<(bool, i64)> = sqlx::query_as(
        "SELECT h.label = 'all', count(*) FROM graph_neighborhoods h \
          WHERE h.label = 'all' OR h.label = 'neighborhood-0' \
          GROUP BY 1 ORDER BY 1",
    )
    .fetch_all(&pool)
    .await
    .expect("read the neighbourhood labels");
    assert_eq!(named, [(false, 2), (true, 2)]);
}

/// The two documents of a stored Atlas run, by level: the theme's group and
/// its one leaf, which draws `nodes` (`(kind, id, label)`). Every place that
/// repeats a level's name holds `name`.
fn atlas_docs(
    leaf: Uuid,
    nodes: &[(&str, Uuid, &str)],
    name: Option<&str>,
) -> [serde_json::Value; 2] {
    let nodes: Vec<_> = nodes
        .iter()
        .map(|(kind, id, label)| serde_json::json!({"kind": kind, "id": id, "label": label}))
        .collect();
    let unnamed = name.is_none();
    [
        serde_json::json!({
            "kind": "group", "name": name, "needs_naming": unnamed, "breadcrumbs": [],
            "children": [{"id": leaf, "name": name, "needs_naming": unnamed, "x": 0.5}],
            "targets": [{"level_id": leaf, "name": name}],
        }),
        serde_json::json!({
            "kind": "leaf", "name": name, "needs_naming": unnamed, "nodes": nodes,
            "breadcrumbs": [{"depth": 0, "name": name}],
            "outgoing": [{"count": 2, "target": {"level_id": leaf, "name": name}}],
        }),
    ]
}

/// The name [`write_atlas_run`] gives every level.
const ATLAS_NAME: &str = "Drawn secrets";

/// Write a run of `map` with the [`atlas_docs`] of `nodes`, built at the
/// counters as they are now.
async fn write_atlas_run(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::Viewer,
    map: AtlasMap,
    (theme, leaf): (Uuid, Uuid),
    nodes: &[(&str, Uuid, &str)],
) -> Uuid {
    let epochs = AtlasMapRepository::map_epochs(conn, viewer, map)
        .await
        .expect("map_epochs");
    let run = NewMapRun {
        map,
        algo: "test-v1".into(),
        params: serde_json::json!({"cap": 100, "naming": {"keys": {"meaning/x": "ab"}}}),
        epochs,
    };
    let run = AtlasMapRepository::write_run(conn, &run)
        .await
        .expect("write_run");
    let root = Uuid::new_v4();
    let place = [(root, None, 0), (leaf, Some(root), 1)];
    for ((group_id, parent_group_id, level), payload) in
        place
            .into_iter()
            .zip(atlas_docs(leaf, nodes, Some(ATLAS_NAME)))
    {
        let doc = LevelDoc {
            hierarchy: AtlasHierarchy::Meaning,
            group_id,
            parent_group_id,
            theme_id: theme,
            level,
            schema_version: 1,
            payload,
        };
        AtlasMapRepository::put_level(conn, run, &doc)
            .await
            .expect("put_level");
    }
    run
}

/// [`write_atlas_run`], committed, and finished if `finish`.
async fn store_atlas_run(
    pool: &PgPool,
    map: AtlasMap,
    at: (Uuid, Uuid),
    nodes: &[(&str, Uuid, &str)],
    finish: bool,
) -> Uuid {
    let (_scoped, system) = viewer_fixture::bypass(pool).await;
    let mut tx = pool.begin().await.expect("begin the build");
    let run = write_atlas_run(&mut tx, &system, map, at, nodes).await;
    if finish {
        AtlasMapRepository::finish_run(&mut tx, run)
            .await
            .expect("finish_run");
    }
    tx.commit().await.expect("commit the build");
    run
}

/// A stored run: its documents by level, and whether it has a naming record.
async fn stored_atlas_run(pool: &PgPool, run: Uuid) -> (Vec<serde_json::Value>, bool) {
    let docs =
        sqlx::query_scalar("SELECT payload FROM atlas_map_levels WHERE run_id = $1 ORDER BY level")
            .bind(run)
            .fetch_all(pool)
            .await
            .expect("the stored documents");
    let params: serde_json::Value =
        sqlx::query_scalar("SELECT params FROM atlas_map_runs WHERE id = $1")
            .bind(run)
            .fetch_one(pool)
            .await
            .expect("the run");
    assert_eq!(params["cap"], 100);
    (docs, params.get("naming").is_some())
}

/// The public counters, as a used database has them: a public row left once.
async fn seed_public_counters(pool: &PgPool) {
    sqlx::query(
        "INSERT INTO readable_set_epochs (owner_group_id, visibility, n, left_n, n_xact) \
         VALUES ($1, 'public', 1, 1, pg_current_xact_id()) ON CONFLICT DO NOTHING",
    )
    .bind(Uuid::nil())
    .execute(pool)
    .await
    .expect("the public counters");
}

/// The run the map's readers get the leaf from now, and whether it may be
/// served: the routes refuse a run that `nothing_left` does not hold for.
async fn served_atlas_run(pool: &PgPool, map: AtlasMap, leaf: Uuid) -> (Uuid, bool) {
    let (_scoped, system) = viewer_fixture::bypass(pool).await;
    let mut conn = pool.acquire().await.expect("connection");
    let level = AtlasMapRepository::level_for_viewer(
        &mut conn,
        &system,
        map,
        AtlasHierarchy::Meaning,
        leaf,
    )
    .await
    .expect("level_for_viewer")
    .expect("the map has a finished run");
    (level.run_id, level.nothing_left)
}

/// After a seal no run built before it that drew the claim is served: not the
/// latest, not an older one, not one that was still building, and not another
/// team's (which drew the claim while it was public). Those documents keep no
/// text of the claim or its evidence and no name, and the runs no naming
/// record; the other nodes keep their text. A run built after the seal is
/// served, and a map that never drew the claim is untouched.
///
/// Verified to fail: without the seal's Atlas step the runs stay served with
/// the text; without its counter statement the texts go and the runs stay
/// served; without the evidence half the evidence label stays; limited to the
/// sealing group's maps the other team's run keeps the text; each place a name
/// is repeated is compared.
#[sqlx::test(migrations = "../../migrations")]
async fn a_seal_takes_its_claims_text_out_of_the_stored_atlas_maps(pool: PgPool) {
    let world = seed_world(&pool).await;
    let sealed = seed_sealable_claim(&pool, &world, "the drawn secret").await;
    let kept = seed_sealable_claim(&pool, &world, "drawn and readable").await;
    let evidence: Uuid = sqlx::query_scalar("SELECT id FROM evidence WHERE claim_id = $1")
        .bind(sealed)
        .fetch_one(&pool)
        .await
        .expect("the claim's evidence");
    seed_public_counters(&pool).await;
    let at = (seed_theme(&pool, "atlas theme").await, Uuid::new_v4());
    let sibling = AtlasMap::Team(seed_sibling_group(&pool, &world).await);
    let map = AtlasMap::Team(world.group);
    let nodes = [
        ("claim", kept, "drawn and readable"),
        ("claim", sealed, "the drawn secret"),
        ("evidence", evidence, "the drawn secret"),
    ];
    let older = store_atlas_run(&pool, map, at, &nodes, true).await;
    let latest = store_atlas_run(&pool, map, at, &nodes, true).await;
    let building = store_atlas_run(&pool, map, at, &nodes, false).await;
    let others = store_atlas_run(&pool, sibling, at, &nodes[1..2], true).await;
    let public = store_atlas_run(&pool, AtlasMap::Public, at, &nodes[..1], true).await;
    assert_eq!(served_atlas_run(&pool, map, at.1).await, (latest, true));
    assert_eq!(served_atlas_run(&pool, sibling, at.1).await, (others, true));

    let items = [seal_payload(&pool, sealed).await];
    assert_eq!(commit_seal(&pool, &world, &items).await, vec![sealed]);

    let gone = [
        nodes[0],
        ("claim", sealed, "(no text)"),
        ("evidence", evidence, "(no text)"),
    ];
    for run in [older, latest, building] {
        assert_eq!(
            stored_atlas_run(&pool, run).await,
            (atlas_docs(at.1, &gone, None).to_vec(), false)
        );
    }
    assert_eq!(
        stored_atlas_run(&pool, others).await,
        (atlas_docs(at.1, &gone[1..2], None).to_vec(), false)
    );
    assert_eq!(
        stored_atlas_run(&pool, public).await,
        (
            atlas_docs(at.1, &nodes[..1], Some(ATLAS_NAME)).to_vec(),
            true
        )
    );

    let delete = |run: Uuid| {
        let pool = pool.clone();
        async move {
            let mut conn = pool.acquire().await.expect("connection");
            AtlasMapRepository::delete_run(&mut conn, map, run)
                .await
                .expect("delete_run")
        }
    };
    assert_eq!(served_atlas_run(&pool, map, at.1).await, (latest, false));
    assert_eq!(delete(latest).await, 1);
    assert_eq!(served_atlas_run(&pool, map, at.1).await, (older, false));
    let mut conn = pool.acquire().await.expect("connection");
    AtlasMapRepository::finish_run(&mut conn, building)
        .await
        .expect("the build finishes after the seal");
    drop(conn);
    assert_eq!(served_atlas_run(&pool, map, at.1).await, (building, false));

    assert_eq!(
        served_atlas_run(&pool, sibling, at.1).await,
        (others, false)
    );
    assert_eq!(
        served_atlas_run(&pool, AtlasMap::Public, at.1).await,
        (public, true)
    );
    let next = store_atlas_run(&pool, map, at, &nodes[..1], true).await;
    assert_eq!(served_atlas_run(&pool, map, at.1).await, (next, true));
}

/// The node labels the leaf of a stored run holds, and the leaf's name.
async fn stored_leaf(pool: &PgPool, run: Uuid) -> (Vec<String>, Option<String>) {
    let leaf = stored_atlas_run(pool, run).await.0.remove(1);
    let labels = leaf["nodes"].as_array().expect("nodes").iter();
    (
        labels
            .map(|n| n["label"].as_str().expect("label").to_string())
            .collect(),
        leaf["name"].as_str().map(str::to_string),
    )
}

/// A seal clears every stored run that drew its claim, and withdraws a map only
/// for the run its readers are served or a newer one being built. Here only an
/// older public run, and an abandoned build older than the served run, drew the
/// claim: both lose its text and their names, and the public map and another
/// team's stay served as they were. An undo that brings the older run back
/// serves it without the text.
///
/// Verified to fail: with every changed run's map withdrawn, both maps are
/// refused; with only the served run cleared, the older one keeps the text; with
/// any unfinished run counted, the abandoned one withdraws the maps.
#[sqlx::test(migrations = "../../migrations")]
async fn a_seal_leaves_a_map_served_whose_older_runs_only_it_cleared(pool: PgPool) {
    let world = seed_world(&pool).await;
    let sealed = seed_sealable_claim(&pool, &world, "the drawn secret").await;
    let kept = seed_sealable_claim(&pool, &world, "drawn and readable").await;
    seed_public_counters(&pool).await;
    let at = (seed_theme(&pool, "atlas theme").await, Uuid::new_v4());
    let sibling = AtlasMap::Team(seed_sibling_group(&pool, &world).await);
    let drew = [("claim", sealed, "the drawn secret")];
    let others = [("claim", kept, "drawn and readable")];
    let older = store_atlas_run(&pool, AtlasMap::Public, at, &drew, true).await;
    let abandoned = store_atlas_run(&pool, AtlasMap::Public, at, &drew, false).await;
    let public = store_atlas_run(&pool, AtlasMap::Public, at, &others, true).await;
    let team = store_atlas_run(&pool, sibling, at, &others, true).await;

    let items = [seal_payload(&pool, sealed).await];
    assert_eq!(commit_seal(&pool, &world, &items).await, vec![sealed]);

    for run in [older, abandoned] {
        assert_eq!(
            stored_atlas_run(&pool, run).await,
            (
                atlas_docs(at.1, &[("claim", sealed, "(no text)")], None).to_vec(),
                false
            )
        );
    }
    let untouched = (vec!["drawn and readable".into()], Some(ATLAS_NAME.into()));
    for (map, run) in [(AtlasMap::Public, public), (sibling, team)] {
        assert_eq!(
            served_atlas_run(&pool, map, at.1).await,
            (run, true),
            "{map:?}"
        );
        assert_eq!(stored_leaf(&pool, run).await, untouched, "{map:?}");
    }

    let mut conn = pool.acquire().await.expect("connection");
    let undone = AtlasMapRepository::delete_run(&mut conn, AtlasMap::Public, public)
        .await
        .expect("delete_run");
    assert_eq!(undone, 1);
    assert_eq!(
        served_atlas_run(&pool, AtlasMap::Public, at.1).await.0,
        older
    );
    assert_eq!(
        stored_leaf(&pool, older).await,
        (vec!["(no text)".into()], None)
    );
}

/// A seal withdraws a map when the run its readers are served drew the claim,
/// and when an unfinished run newer than that one did, also once that build
/// finishes. The map is not the sealing group's, whose own is always withdrawn.
/// A run built after the seal is served.
///
/// Verified to fail: with no counter moved for a changed map, both cases stay
/// served; without the unfinished arm, the second does.
#[sqlx::test(migrations = "../../migrations")]
async fn a_seal_withdraws_a_map_whose_served_or_coming_run_drew_its_claim(pool: PgPool) {
    let world = seed_world(&pool).await;
    let kept = seed_sealable_claim(&pool, &world, "drawn and readable").await;
    seed_public_counters(&pool).await;
    let at = (seed_theme(&pool, "atlas theme").await, Uuid::new_v4());
    let others = [("claim", kept, "drawn and readable")];
    let sibling = AtlasMap::Team(seed_sibling_group(&pool, &world).await);
    for map in [AtlasMap::Public, sibling] {
        for unfinished in [false, true] {
            let text = format!("the drawn secret of {map:?} {unfinished}");
            let sealed = seed_sealable_claim(&pool, &world, &text).await;
            let drew = [("claim", sealed, text.as_str())];
            let mut served = store_atlas_run(&pool, map, at, &others, true).await;
            let run = store_atlas_run(&pool, map, at, &drew, !unfinished).await;
            if !unfinished {
                served = run;
            }
            assert_eq!(served_atlas_run(&pool, map, at.1).await, (served, true));

            let items = [seal_payload(&pool, sealed).await];
            assert_eq!(commit_seal(&pool, &world, &items).await, vec![sealed]);
            assert_eq!(
                served_atlas_run(&pool, map, at.1).await,
                (served, false),
                "{text}"
            );
            assert_eq!(
                stored_leaf(&pool, run).await,
                (vec!["(no text)".into()], None),
                "{text}"
            );
            if unfinished {
                let mut conn = pool.acquire().await.expect("connection");
                AtlasMapRepository::finish_run(&mut conn, run)
                    .await
                    .expect("the build finishes after the seal");
                drop(conn);
                assert_eq!(served_atlas_run(&pool, map, at.1).await, (run, false));
            }
            let next = store_atlas_run(&pool, map, at, &others, true).await;
            assert_eq!(served_atlas_run(&pool, map, at.1).await, (next, true));
        }
    }
}

/// A build of the sealing group's map that read the claim before the seal, and
/// writes its run after it, publishes the run without the text, and the run is
/// not served, although no stored run drew the claim when it was sealed.
///
/// Verified to fail: without the counter of the group's own map moved in any
/// case, the run is published with the text and served.
#[sqlx::test(migrations = "../../migrations")]
async fn a_seal_reaches_a_build_of_its_groups_map_that_stored_nothing_yet(pool: PgPool) {
    let world = seed_world(&pool).await;
    let sealed = seed_sealable_claim(&pool, &world, "the drawn secret").await;
    seed_public_counters(&pool).await;
    let at = (seed_theme(&pool, "atlas theme").await, Uuid::new_v4());
    let map = AtlasMap::Team(world.group);
    let (_scoped, system) = viewer_fixture::bypass(&pool).await;
    let mut conn = pool.acquire().await.expect("connection");
    let read = AtlasMapRepository::map_epochs(&mut conn, &system, map)
        .await
        .expect("map_epochs");
    drop(conn);

    let items = [seal_payload(&pool, sealed).await];
    assert_eq!(commit_seal(&pool, &world, &items).await, vec![sealed]);

    let mut tx = pool.begin().await.expect("begin the publish");
    AtlasMapRepository::lock_map_for_publish(&mut tx, map)
        .await
        .expect("the publish lock");
    let nodes = [("claim", sealed, "the drawn secret")];
    let run = write_atlas_run(&mut tx, &system, map, at, &nodes).await;
    // The run records the counters its build read.
    sqlx::query(
        "UPDATE atlas_map_runs SET map_left_epoch = $2, public_left_epoch = $3 WHERE id = $1",
    )
    .bind(run)
    .bind(read.map_left)
    .bind(read.public_left)
    .execute(&mut *tx)
    .await
    .expect("the counters of the build's read");
    SealMapRowsRepository::clear_atlas_run_since_conn(&mut tx, &system, map, run, read)
        .await
        .expect("clear_atlas_run_since_conn");
    AtlasMapRepository::finish_run(&mut tx, run)
        .await
        .expect("finish_run");
    tx.commit().await.expect("commit the publish");
    assert_eq!(
        stored_leaf(&pool, run).await,
        (vec!["(no text)".into()], None)
    );
    assert_eq!(served_atlas_run(&pool, map, at.1).await, (run, false));
}

/// Record `resolution` as the answer to a challenge on `settled`, or, with
/// `other`, as the answer of `settled`'s own side to its conflict with `other`.
async fn record_resolution(
    pool: &PgPool,
    world: &World,
    resolution: Uuid,
    settled: Uuid,
    other: Option<Uuid>,
    level: i32,
) {
    sqlx::query(
        "INSERT INTO claim_resolutions (resolution_claim_id, subject_kind, subject_key, claim_lo, \
                claim_hi, settled_claim_id, verdict, decided_challenge_id, seq, opens, level, \
                own_home, owner_group_id, visibility) \
         VALUES ($1, CASE WHEN $3::uuid IS NULL THEN 'challenge' ELSE 'conflict' END, \
                 'fixture:' || $1::text, LEAST($2, $3), \
                 CASE WHEN $3 IS NOT NULL THEN GREATEST($2, $3) END, $2, 'rejected', \
                 gen_random_uuid(), 1, true, $4, $3 IS NOT NULL, $5, 'group')",
    )
    .bind(resolution)
    .bind(settled)
    .bind(other)
    .bind(level)
    .bind(world.group)
    .execute(pool)
    .await
    .expect("record the resolution");
}

/// A seal blanks the resolutions about its claim, at every level, and their
/// evidence (migration 471), and their nodes in the stored Atlas runs lose
/// their text with it. A resolution the seal leaves as it was keeps its text:
/// one about another claim, and one kept to the other side of a conflict. A
/// run that drew only resolutions blanked by an earlier seal is not touched.
///
/// Verified to fail: without the resolutions the three nodes keep their text;
/// without the search's recursion the second level does; without their evidence
/// the evidence node does; with every blanked resolution counted, whichever
/// seal blanked it, the last run loses its name.
#[sqlx::test(migrations = "../../migrations")]
async fn a_seal_takes_the_text_of_resolutions_about_its_claims_out_of_the_atlas(pool: PgPool) {
    let world = seed_world(&pool).await;
    let seed = |text: &'static str| seed_sealable_claim(&pool, &world, text);
    let (sealed, earlier, open) = (
        seed("the sealed claim").await,
        seed("sealed before it").await,
        seed("never sealed").await,
    );
    let (answer, answer_to_it) = (seed("the answer").await, seed("the answer to it").await);
    let (old, elsewhere, own_side) = (
        seed("the earlier answer").await,
        seed("an answer elsewhere").await,
        seed("the other side's answer").await,
    );
    record_resolution(&pool, &world, answer, sealed, None, 1).await;
    record_resolution(&pool, &world, answer_to_it, answer, None, 2).await;
    record_resolution(&pool, &world, old, earlier, None, 1).await;
    record_resolution(&pool, &world, elsewhere, open, None, 1).await;
    record_resolution(&pool, &world, own_side, open, Some(sealed), 1).await;
    let evidence: Uuid = sqlx::query_scalar("SELECT id FROM evidence WHERE claim_id = $1")
        .bind(answer)
        .fetch_one(&pool)
        .await
        .expect("the answer's evidence");
    let items = [seal_payload(&pool, earlier).await];
    assert_eq!(commit_seal(&pool, &world, &items).await, vec![earlier]);

    let at = (seed_theme(&pool, "atlas theme").await, Uuid::new_v4());
    let map = AtlasMap::Team(world.group);
    let nodes = [
        ("claim", answer, "the answer"),
        ("claim", answer_to_it, "the answer to it"),
        ("evidence", evidence, "the answer"),
        ("claim", elsewhere, "an answer elsewhere"),
        ("claim", own_side, "the other side's answer"),
    ];
    let run = store_atlas_run(&pool, map, at, &nodes, true).await;
    let blank = [("claim", old, "[sealed:x]")];
    let after_earlier = store_atlas_run(&pool, map, at, &blank, true).await;

    let items = [seal_payload(&pool, sealed).await];
    assert_eq!(commit_seal(&pool, &world, &items).await, vec![sealed]);

    let blanked: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM claims WHERE id = ANY($1) AND content LIKE '[sealed:x%' ORDER BY id",
    )
    .bind(&[answer, answer_to_it, elsewhere, own_side][..])
    .fetch_all(&pool)
    .await
    .expect("the blanked resolutions");
    let mut want = vec![answer, answer_to_it];
    want.sort_unstable();
    assert_eq!(blanked, want, "CALIBRATION: what the seal itself blanked");
    assert_eq!(
        stored_leaf(&pool, run).await,
        (
            [
                "(no text)",
                "(no text)",
                "(no text)",
                "an answer elsewhere",
                "the other side's answer",
            ]
            .map(String::from)
            .to_vec(),
            None
        )
    );
    assert_eq!(
        stored_leaf(&pool, after_earlier).await,
        (vec!["[sealed:x]".into()], Some(ATLAS_NAME.into()))
    );
}

/// A seal waits for a run of any map that is being published, and then clears
/// it: here another team's, whose write began first and commits while the seal
/// waits for that map's publish lock.
///
/// Verified to fail: without the lock the seal ends first and the published
/// run keeps the text and the names.
#[sqlx::test(migrations = "../../migrations")]
async fn a_seal_waits_for_a_map_that_is_being_published(pool: PgPool) {
    let world = seed_world(&pool).await;
    let sealed = seed_sealable_claim(&pool, &world, "the drawn secret").await;
    seed_public_counters(&pool).await;
    let at = (seed_theme(&pool, "atlas theme").await, Uuid::new_v4());
    let map = AtlasMap::Team(seed_sibling_group(&pool, &world).await);
    let items = [seal_payload(&pool, sealed).await];

    let (_scoped, system) = viewer_fixture::bypass(&pool).await;
    let mut tx = pool.begin().await.expect("begin the publish");
    AtlasMapRepository::lock_map_for_publish(&mut tx, map)
        .await
        .expect("the publish lock");
    let nodes = [("claim", sealed, "the drawn secret")];
    let run = write_atlas_run(&mut tx, &system, map, at, &nodes).await;
    AtlasMapRepository::finish_run(&mut tx, run)
        .await
        .expect("finish_run");
    let publish = async {
        for _ in 0..600 {
            let waiting: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_locks \
                   WHERE locktype = 'advisory' AND NOT granted \
                     AND database = (SELECT oid FROM pg_database WHERE datname = current_database()))",
            )
            .fetch_one(&pool)
            .await
            .expect("pg_locks");
            if waiting {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        tx.commit().await.expect("commit the publish");
    };
    let (committed, ()) = tokio::join!(commit_seal(&pool, &world, &items), publish);
    assert_eq!(committed, vec![sealed]);
    assert_eq!(
        stored_atlas_run(&pool, run).await,
        (
            atlas_docs(at.1, &[("claim", sealed, "(no text)")], None).to_vec(),
            false
        )
    );
    assert_eq!(served_atlas_run(&pool, map, at.1).await, (run, false));
}
