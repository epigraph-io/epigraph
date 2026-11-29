//! Every `ClaimRepository` reader and writer that returns a `Claim` returns the
//! row's STORED `content_hash`, `signature`, signer key, `is_current` and
//! `supersedes` (backlog `cb9f050b`).
//!
//! Before this, those `Claim`s were built by `claim_from_row`, which recomputed
//! `content_hash` from the body, set `public_key = [0; 32]`, `signature = None`,
//! `is_current = true` and `supersedes = None` whatever the row held. Only the
//! two single-claim readers post-fixed the values. So a create read back a
//! different digest from the one it wrote, a signed row listed as unsigned, and
//! a dedup hit on a retired row reported it current.
//!
//! Hermetic `#[sqlx::test]` databases. Every arm compares the returned `Claim`
//! with the columns read back by plain SQL, and first checks that the stored
//! values differ from the old placeholders, so the comparison cannot pass by
//! coincidence.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_core::{AgentId, Claim, ClaimId, TenancyDecl, TraceId, TruthValue};
use epigraph_crypto::{AgentSigner, ContentHasher, SignedEntity};
use epigraph_db::{ClaimListFilter, ClaimRepository, CreatedWindow, LabelQuery};
use sqlx::PgPool;
use uuid::Uuid;

/// What the `claims` row holds, read without the repository.
#[derive(Debug, sqlx::FromRow)]
struct Stored {
    content: String,
    content_hash: Vec<u8>,
    signature: Option<Vec<u8>>,
    signer_key: Option<Vec<u8>>,
    is_current: bool,
    supersedes: Option<Uuid>,
}

async fn stored(pool: &PgPool, id: Uuid) -> Stored {
    sqlx::query_as::<_, Stored>(
        "SELECT c.content, c.content_hash, c.signature, a.public_key AS signer_key, \
                COALESCE(c.is_current, true) AS is_current, c.supersedes \
         FROM claims c LEFT JOIN agents a ON a.id = c.signer_id WHERE c.id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .expect("read the stored row")
}

/// The returned `Claim` carries exactly the row's stored values.
fn assert_is_the_row(what: &str, claim: &Claim, row: &Stored) {
    assert_eq!(
        claim.content_hash.as_slice(),
        row.content_hash.as_slice(),
        "{what}: content_hash is the stored column, not blake3(content)"
    );
    assert_eq!(
        claim.signature.map(|s| s.to_vec()),
        row.signature,
        "{what}: signature is the stored column"
    );
    let want_key = row.signer_key.clone().unwrap_or_else(|| vec![0u8; 32]);
    assert_eq!(
        claim.public_key.to_vec(),
        want_key,
        "{what}: public_key is the signer's agents.public_key"
    );
    assert_eq!(claim.is_current, row.is_current, "{what}: is_current");
    assert_eq!(
        claim.supersedes.map(|s| s.as_uuid()),
        row.supersedes,
        "{what}: supersedes"
    );
}

/// An agent whose registered key is `signer`'s, with its personal group.
async fn seed_signing_agent(pool: &PgPool, label: &str, signer: &AgentSigner) -> (Uuid, Uuid) {
    let (agent, group) = fixture::seed_agent_with_group(pool, label).await;
    sqlx::query("UPDATE agents SET public_key = $2 WHERE id = $1")
        .bind(agent)
        .bind(signer.public_key().as_slice())
        .execute(pool)
        .await
        .expect("register the signer's key");
    (agent, group)
}

/// A claim signed the way the MCP write path signs one: a v1 claim-tagged
/// signature over `blake3(content)`, which is what the store gate keeps.
fn signed_claim(content: &str, author: Uuid, signer: &AgentSigner) -> Claim {
    let mut claim = Claim::new(
        content.to_string(),
        AgentId::from_uuid(author),
        signer.public_key(),
        TruthValue::new(0.7).expect("truth"),
    );
    claim.content_hash = ContentHasher::hash(content.as_bytes());
    claim.signature = Some(signer.sign_entity(SignedEntity::Claim, &claim.content_hash));
    claim
}

#[sqlx::test(migrations = "../../migrations")]
async fn create_strict_signed_returns_the_signature_and_key_it_stored(pool: PgPool) {
    let signer = AgentSigner::from_bytes(&[0x5a; 32]).expect("signer");
    let (agent, group) = seed_signing_agent(&pool, "row-projection-strict", &signer).await;
    let claim = signed_claim("a strictly created signed claim", agent, &signer);

    let mut conn = pool.acquire().await.expect("acquire");
    let created = ClaimRepository::create_strict_signed(
        &mut conn,
        &claim,
        TenancyDecl::public(group),
        Some(agent),
    )
    .await
    .expect("create_strict_signed");
    drop(conn);

    let row = stored(&pool, claim.id.as_uuid()).await;
    assert!(
        row.signature.is_some() && row.signer_key.is_some(),
        "calibration: the gate stored the signature and signer"
    );
    assert_is_the_row("create_strict_signed", &created, &row);
}

#[sqlx::test(migrations = "../../migrations")]
async fn create_signed_conn_returns_the_signature_and_key_it_stored(pool: PgPool) {
    let signer = AgentSigner::from_bytes(&[0x5b; 32]).expect("signer");
    let (agent, group) = seed_signing_agent(&pool, "row-projection-create", &signer).await;
    let claim = signed_claim("a deduplicated create, signed", agent, &signer);

    let mut conn = pool.acquire().await.expect("acquire");
    let (created, inserted) = ClaimRepository::create_signed_reporting_conn(
        &mut conn,
        &claim,
        TenancyDecl::public(group),
        Some(agent),
    )
    .await
    .expect("create_signed_reporting_conn");
    drop(conn);
    assert!(inserted, "calibration: this call inserted the row");

    let row = stored(&pool, claim.id.as_uuid()).await;
    assert!(
        row.signature.is_some(),
        "calibration: the gate stored the signature"
    );
    assert_is_the_row("create_signed_reporting_conn (insert)", &created, &row);
}

/// A dedup HIT returns the existing row, and the existing row is retired: the
/// create path must say so, not report it current.
#[sqlx::test(migrations = "../../migrations")]
async fn a_create_dedup_hit_returns_the_existing_rows_state(pool: PgPool) {
    let signer = AgentSigner::from_bytes(&[0x5c; 32]).expect("signer");
    let (agent, group) = seed_signing_agent(&pool, "row-projection-dedup", &signer).await;
    let content = "a claim written twice, retired in between";
    let first = signed_claim(content, agent, &signer);

    let mut conn = pool.acquire().await.expect("acquire");
    ClaimRepository::create_signed_conn(&mut conn, &first, TenancyDecl::public(group), Some(agent))
        .await
        .expect("first create");
    sqlx::query("UPDATE claims SET is_current = false WHERE id = $1")
        .bind(first.id.as_uuid())
        .execute(&pool)
        .await
        .expect("retire the first row");

    let again = Claim::new(
        content.to_string(),
        AgentId::from_uuid(agent),
        [0u8; 32],
        TruthValue::new(0.4).expect("truth"),
    );
    let hit = ClaimRepository::create_conn(&mut conn, &again, TenancyDecl::public(group))
        .await
        .expect("second create");
    drop(conn);

    assert_eq!(hit.id, first.id, "calibration: the second create was a hit");
    let row = stored(&pool, first.id.as_uuid()).await;
    assert!(!row.is_current && row.signature.is_some(), "calibration");
    assert_is_the_row("create_conn (dedup hit)", &hit, &row);
}

/// `batch_create` hands back what its `RETURNING` read from the rows it wrote.
#[sqlx::test(migrations = "../../migrations")]
async fn batch_create_returns_the_stored_rows(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "row-projection-batch").await;
    let claims: Vec<Claim> = ["batch row one", "batch row two"]
        .iter()
        .map(|c| {
            Claim::new(
                (*c).to_string(),
                AgentId::from_uuid(agent),
                [0u8; 32],
                TruthValue::new(0.5).expect("truth"),
            )
        })
        .collect();
    let created = ClaimRepository::batch_create(&pool, &claims, TenancyDecl::public(group))
        .await
        .expect("batch_create");
    assert_eq!(created.len(), 2);
    for c in &created {
        let row = stored(&pool, c.id.as_uuid()).await;
        assert_is_the_row("batch_create", c, &row);
    }
}

/// One public row whose stored crypto and retirement state differ from every
/// placeholder: a digest that is not `blake3(content)`, a 64-byte signature with
/// a signer, a `supersedes` link to a retired predecessor, and a label.
async fn seed_divergent_row(pool: &PgPool) -> (Uuid, Uuid, Vec<u8>) {
    let (agent, _) = fixture::seed_agent_with_group(pool, "row-projection-reader").await;
    let old = fixture::seed_public_claim(pool, agent, "the projection predecessor claim").await;
    let id = fixture::seed_public_claim(pool, agent, "the projection reader target claim").await;
    sqlx::query("UPDATE claims SET is_current = false WHERE id = $1")
        .bind(old)
        .execute(pool)
        .await
        .expect("retire the predecessor");

    let hash: Vec<u8> = (0u8..32).map(|i| i.wrapping_mul(7) ^ 0xa5).collect();
    let sig: Vec<u8> = (0u8..64).map(|i| i ^ 0x3c).collect();
    sqlx::query(
        "UPDATE claims SET content_hash = $2, signature = $3, signer_id = $4, \
                           supersedes = $5, labels = ARRAY['row-projection'] \
         WHERE id = $1",
    )
    .bind(id)
    .bind(&hash)
    .bind(&sig)
    .bind(agent)
    .bind(old)
    .execute(pool)
    .await
    .expect("diverge the row from the placeholders");

    let row = stored(pool, id).await;
    assert_ne!(
        row.content_hash,
        ContentHasher::hash(row.content.as_bytes()).to_vec(),
        "calibration: the stored digest is not the recomputed one"
    );
    assert!(row.signature.is_some() && row.signer_key.is_some());
    assert_eq!(row.supersedes, Some(old));
    (agent, id, hash)
}

fn find(what: &str, claims: &[Claim], id: Uuid) -> Claim {
    claims
        .iter()
        .find(|c| c.id.as_uuid() == id)
        .cloned()
        .unwrap_or_else(|| panic!("calibration: {what} returned the seeded row"))
}

#[sqlx::test(migrations = "../../migrations")]
async fn every_reader_returns_the_stored_columns(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let (agent, id, hash) = seed_divergent_row(&pool).await;
    let row = stored(&pool, id).await;
    let label = vec!["row-projection".to_string()];

    let got = ClaimRepository::get_by_agent(&pool, &viewer, AgentId::from_uuid(agent))
        .await
        .expect("get_by_agent");
    assert_is_the_row("get_by_agent", &find("get_by_agent", &got, id), &row);

    let got = ClaimRepository::list(&pool, &viewer, 1000, 0, None)
        .await
        .expect("list");
    assert_is_the_row("list", &find("list", &got, id), &row);

    let ids = [id];
    let filter = ClaimListFilter {
        ids: Some(&ids),
        ..ClaimListFilter::default()
    };
    let got = ClaimRepository::list_filtered(&pool, &viewer, &filter, 10, 0)
        .await
        .expect("list_filtered");
    assert_is_the_row("list_filtered", &find("list_filtered", &got, id), &row);

    let got = ClaimRepository::list_by_belief_range(
        &pool,
        &viewer,
        0.0,
        1.0,
        None,
        1000,
        0,
        false,
        CreatedWindow::ANY,
    )
    .await
    .expect("list_by_belief_range");
    let got: Vec<Claim> = got.into_iter().map(|(c, _)| c).collect();
    assert_is_the_row(
        "list_by_belief_range",
        &find("list_by_belief_range", &got, id),
        &row,
    );

    let got = ClaimRepository::list_by_labels(
        &pool,
        &viewer,
        LabelQuery {
            labels: &label,
            ..LabelQuery::default()
        },
    )
    .await
    .expect("list_by_labels");
    let got: Vec<Claim> = got.into_iter().map(|(c, _)| c).collect();
    assert_is_the_row("list_by_labels", &find("list_by_labels", &got, id), &row);

    let got = ClaimRepository::list_undecomposed(&pool, &viewer, 1000, 0)
        .await
        .expect("list_undecomposed");
    assert_is_the_row(
        "list_undecomposed",
        &find("list_undecomposed", &got, id),
        &row,
    );

    let got = ClaimRepository::search_by_label_and_text(&pool, &viewer, &label, "reader", 0.0, 10)
        .await
        .expect("search_by_label_and_text");
    assert_is_the_row(
        "search_by_label_and_text",
        &find("search_by_label_and_text", &got, id),
        &row,
    );

    let mut conn = pool.acquire().await.expect("acquire");
    let got = ClaimRepository::find_by_content_hash_and_agent(&mut conn, &viewer, &hash, agent)
        .await
        .expect("find_by_content_hash_and_agent")
        .expect("calibration: the stored digest finds the row");
    drop(conn);
    assert_is_the_row("find_by_content_hash_and_agent", &got, &row);
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_update_returns_carry_the_stored_columns(pool: PgPool) {
    let (_, id, _) = seed_divergent_row(&pool).await;

    let updated = ClaimRepository::update_truth_value(
        &pool,
        ClaimId::from_uuid(id),
        TruthValue::new(0.6).expect("truth"),
    )
    .await
    .expect("update_truth_value");
    assert_is_the_row("update_truth_value", &updated, &stored(&pool, id).await);

    let trace = fixture::seed_reasoning_trace(&pool, id, "deductive").await;
    let updated =
        ClaimRepository::update_trace_id(&pool, ClaimId::from_uuid(id), TraceId::from_uuid(trace))
            .await
            .expect("update_trace_id");
    assert_is_the_row("update_trace_id", &updated, &stored(&pool, id).await);
}
