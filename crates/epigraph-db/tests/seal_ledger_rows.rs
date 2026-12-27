//! A seal covers the provenance ledger's rows about a claim and about its
//! sealed evidence, and an unseal restores them (migration 519,
//! `epigraph_db::repos::seal_ledger`).
//!
//! The ciphertext is opaque to the server, so these tests seal with fixed
//! bytes in its place and unseal with the plaintext the manifest served. The
//! encryption itself runs in `epigraph-cli/tests/privatize_real_routes.rs`.

mod viewer_fixture;

use epigraph_crypto::{AgentSigner, SignedEntity};
use epigraph_db::repos::privatization::{
    PrivatizationRepository, SealCommitEvidence, SealCommitItem, SealCommitVersion,
    SealManifestItem, UnsealCommitEvidence, UnsealCommitItem, UnsealCommitVersion,
};
use epigraph_db::repos::seal_ledger::{
    ledger_digest, split_ledger_rows, NOT_PROVEN, NO_SIGNER, SEALED_LEDGER_KEY,
    SEALED_PROPERTIES_KEY, UNVERIFIABLE,
};
use epigraph_db::repos::EdgeSigningKey;
use epigraph_db::DbError;
use serde_json::{json, Value};
use sqlx::PgPool;
use std::process::Command;
use uuid::Uuid;

const UNDO: &str = include_str!("../../../docs/runbooks/519-undo.sql");
const UP: &str = include_str!("../../../migrations/519_ledger_rows_of_sealed_claims.sql");

struct World {
    author: Uuid,
    group: Uuid,
    client: Uuid,
    /// The server's signing key and the agent it is registered for.
    server: AgentSigner,
    server_id: Uuid,
}

impl World {
    fn key(&self) -> EdgeSigningKey<'_> {
        EdgeSigningKey {
            signer: &self.server,
            signer_id: self.server_id,
        }
    }
}

/// An agent whose registered key is `signer`'s.
async fn agent_for(pool: &PgPool, signer: &AgentSigner) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO agents (public_key, agent_type, created_at) \
         VALUES ($1, 'system', now() - interval '1 day') RETURNING id",
    )
    .bind(signer.public_key().to_vec())
    .fetch_one(pool)
    .await
    .expect("a keyed agent")
}

async fn world(pool: &PgPool) -> World {
    let (author, group) = viewer_fixture::seed_agent_with_group(pool, "ledger-author").await;
    sqlx::query(
        "INSERT INTO group_key_epochs (group_id, epoch, status) VALUES ($1, 0, 'active') \
         ON CONFLICT DO NOTHING",
    )
    .bind(group)
    .execute(pool)
    .await
    .expect("epoch 0");
    let client = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO oauth_clients (id, client_id, client_name, client_type, allowed_scopes, \
                                    granted_scopes, status, created_at, updated_at) \
         VALUES ($1, $1::text, 'seal-ledger-client', 'human', ARRAY['claims:write'], \
                 ARRAY['claims:write'], 'active', now(), now())",
    )
    .bind(client)
    .execute(pool)
    .await
    .expect("an oauth client");
    let server = AgentSigner::generate();
    let server_id = agent_for(pool, &server).await;
    World {
        author,
        group,
        client,
        server,
        server_id,
    }
}

/// A ledger row about `(kind, record)`; `payload` is JSON text.
async fn ledger_row(
    pool: &PgPool,
    w: &World,
    kind: &str,
    record: Uuid,
    payload: Option<&str>,
    digest_of: &str,
) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO provenance_log \
             (record_type, record_id, action, submitted_by, principal_id, authorization_chain, \
              authorization_type, content_hash, provenance_sig, token_jti, scopes_used, \
              patch_payload) \
         VALUES ($1, $2, CASE WHEN $4::text IS NULL THEN 'create' ELSE 'patch' END, $3, $3, \
                 ARRAY[$3], 'auto_policy', $5, '\\x'::bytea, gen_random_uuid(), \
                 ARRAY['claims:write'], $4::jsonb) RETURNING id",
    )
    .bind(kind)
    .bind(record)
    .bind(w.client)
    .bind(payload)
    .bind(blake3::hash(digest_of.as_bytes()).as_bytes().to_vec())
    .fetch_one(pool)
    .await
    .expect("a ledger row")
}

struct Subject {
    claim: Uuid,
    evidence: Uuid,
    rows: Vec<Uuid>,
}

/// A group claim with one evidence row and, in the ledger, a create row for
/// each and two patch rows on the claim.
async fn subject(pool: &PgPool, w: &World, text: &str) -> Subject {
    let claim = viewer_fixture::seed_group_claim(pool, w.author, w.group, text).await;
    sqlx::query("UPDATE claims SET properties = $2, labels = ARRAY['now'] WHERE id = $1")
        .bind(claim)
        .bind(json!({"kept": [1, null]}))
        .execute(pool)
        .await
        .expect("properties");
    let evidence = viewer_fixture::seed_evidence(pool, claim, "document").await;
    let patch = format!(
        r#"[{{"field": "labels", "before": ["old-label {text}"], "after": ["now"]}},
            {{"field": "properties", "before": {{"n": 12345678901234567890.123456789, "old-prop": "{text}"}}, "after": {{}}}}]"#
    );
    let rows = vec![
        ledger_row(pool, w, "claim", claim, None, text).await,
        ledger_row(pool, w, "claim", claim, Some(&patch), &patch).await,
        ledger_row(pool, w, "claim", claim, Some("[]"), "[]").await,
        ledger_row(pool, w, "evidence", evidence, None, &format!("ev {text}")).await,
    ];
    Subject {
        claim,
        evidence,
        rows,
    }
}

/// The whole ledger, every column, by row id.
async fn ledger(pool: &PgPool) -> Vec<(Uuid, String)> {
    sqlx::query_as("SELECT id, to_jsonb(p)::text FROM provenance_log p ORDER BY id")
        .fetch_all(pool)
        .await
        .expect("read the ledger")
}

async fn manifest(pool: &PgPool, w: &World, claims: &[Uuid]) -> Vec<SealManifestItem> {
    let mut tx = pool.begin().await.expect("begin");
    let items = PrivatizationRepository::seal_commit_rows_conn(&mut tx, claims, Some(w.key()))
        .await
        .expect("the rows a seal covers");
    tx.commit().await.expect("commit");
    items
}

fn sealed_form(item: &SealManifestItem) -> SealCommitItem {
    SealCommitItem {
        claim_id: item.claim_id,
        content_ct: vec![1; 64],
        labels_ct: vec![2; 64],
        properties_ct: vec![3; 64],
        content_hash: blake3::hash(item.claim_id.as_bytes()).as_bytes().to_vec(),
        versions: item
            .versions
            .iter()
            .map(|v| SealCommitVersion {
                id: v.id,
                content_ct: vec![4; 64],
            })
            .collect(),
        evidence: item
            .evidence
            .iter()
            .map(|e| SealCommitEvidence {
                id: e.id,
                content_ct: vec![5; 64],
                properties_ct: vec![6; 64],
            })
            .collect(),
    }
}

fn opened(item: &SealManifestItem) -> UnsealCommitItem {
    UnsealCommitItem {
        claim_id: item.claim_id,
        content: item.content.clone(),
        content_hash: blake3::hash(item.content.as_bytes()).as_bytes().to_vec(),
        labels: item.labels.clone(),
        properties: item.properties.clone(),
        versions: item
            .versions
            .iter()
            .map(|v| UnsealCommitVersion {
                id: v.id,
                content: v.content.clone(),
            })
            .collect(),
        evidence: item
            .evidence
            .iter()
            .map(|e| UnsealCommitEvidence {
                id: e.id,
                raw_content: e.raw_content.clone(),
                properties: e.properties.clone(),
            })
            .collect(),
    }
}

/// Seal `items` on the maintenance connection the routes use.
async fn try_seal(
    pool: &PgPool,
    w: &World,
    items: &[SealCommitItem],
) -> Result<Vec<Uuid>, DbError> {
    try_seal_as(pool, w, items, Some(w.key())).await
}

async fn try_seal_as(
    pool: &PgPool,
    w: &World,
    items: &[SealCommitItem],
    key: Option<EdgeSigningKey<'_>>,
) -> Result<Vec<Uuid>, DbError> {
    let (scoped, _viewer) = viewer_fixture::bypass(pool).await;
    let (mut conn, _lease) = scoped
        .unscoped_for_maintenance(epigraph_db::visibility::SystemReason::PrivatizationApply)
        .await
        .expect("maintenance connection");
    let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");
    let sealed = PrivatizationRepository::seal_claims_conn(&mut tx, w.group, 0, items, key).await?;
    tx.commit().await.expect("commit");
    Ok(sealed)
}

async fn try_unseal(
    pool: &PgPool,
    w: &World,
    items: &[UnsealCommitItem],
) -> Result<Vec<Uuid>, DbError> {
    let (scoped, _viewer) = viewer_fixture::bypass(pool).await;
    let (mut conn, _lease) = scoped
        .unscoped_for_maintenance(epigraph_db::visibility::SystemReason::PrivatizationApply)
        .await
        .expect("maintenance connection");
    let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");
    let restored = PrivatizationRepository::unseal_claims_conn(&mut tx, w.group, items).await?;
    tx.commit().await.expect("commit");
    Ok(restored)
}

async fn properties(pool: &PgPool, claim: Uuid) -> Value {
    sqlx::query_scalar("SELECT properties FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("properties")
}

async fn dump(pool: &PgPool) -> String {
    let out = Command::new("pg_dump")
        .args(["--data-only", "--no-owner"])
        .arg(viewer_fixture::database_url_for(pool).await)
        .output()
        .expect("pg_dump must be on PATH: skipping this control would report green untested");
    assert!(
        out.status.success(),
        "pg_dump: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Seal, then unseal: every ledger row comes back exactly, and while the claim
/// is sealed only the two covered columns differ. A row about another claim
/// never changes.
#[sqlx::test(migrations = "../../migrations")]
async fn a_seal_covers_the_ledger_rows_and_an_unseal_restores_them_exactly(pool: PgPool) {
    let w = world(&pool).await;
    let s = subject(&pool, &w, "nonce-sealed").await;
    let other = subject(&pool, &w, "nonce-control").await;
    let before = ledger(&pool).await;
    let own = properties(&pool, s.claim).await;

    let items = manifest(&pool, &w, &[s.claim]).await;
    let served = items[0].properties[SEALED_LEDGER_KEY]["rows"]
        .as_array()
        .expect("the manifest carries the rows");
    assert_eq!(served.len(), s.rows.len());
    assert_eq!(
        try_seal(&pool, &w, &[sealed_form(&items[0])])
            .await
            .expect("seal"),
        [s.claim]
    );

    let sealed = ledger(&pool).await;
    for ((id, old), (_, new)) in before.iter().zip(&sealed) {
        if other.rows.contains(id) {
            assert_eq!(old, new, "a row about another claim changed");
            continue;
        }
        let (old, new): (Value, Value) = (
            serde_json::from_str(old).unwrap(),
            serde_json::from_str(new).unwrap(),
        );
        let changed: Vec<&String> = old
            .as_object()
            .unwrap()
            .iter()
            .filter(|(k, v)| new[k.as_str()] != **v)
            .map(|(k, _)| k)
            .collect();
        if old["patch_payload"].is_null() {
            assert_eq!(changed, ["content_hash"]);
        } else {
            assert_eq!(changed, ["content_hash", "patch_payload"]);
            assert_eq!(new["patch_payload"], json!("[sealed]"));
        }
    }
    let digests: std::collections::HashSet<Vec<u8>> =
        sqlx::query_scalar("SELECT content_hash FROM provenance_log WHERE id = ANY($1)")
            .bind(&s.rows)
            .fetch_all(&pool)
            .await
            .expect("digests")
            .into_iter()
            .collect();
    assert_eq!(digests.len(), s.rows.len(), "one placeholder per row");

    try_unseal(&pool, &w, &[opened(&items[0])])
        .await
        .expect("unseal");
    assert_eq!(ledger(&pool).await, before);
    assert_eq!(properties(&pool, s.claim).await, own, "no carrier key left");
}

/// Neither an old value nor a digest of the text is anywhere in a dump of the
/// database; the unsealed control's are.
#[sqlx::test(migrations = "../../migrations")]
async fn a_dump_after_a_seal_holds_no_ledger_value_or_digest(pool: PgPool) {
    let w = world(&pool).await;
    let s = subject(&pool, &w, "nonce-sealed").await;
    subject(&pool, &w, "nonce-control").await;
    // The digests the ledger holds, and not the claim's own column, which a
    // seal replaces by the digest of the ciphertext.
    let digests = |text: &str| {
        [text.to_string(), format!("ev {text}")]
            .map(|t| blake3::hash(t.as_bytes()).to_hex().to_string())
    };

    let items = manifest(&pool, &w, &[s.claim]).await;
    try_seal(&pool, &w, &[sealed_form(&items[0])])
        .await
        .expect("seal");
    let dump = dump(&pool).await;
    for text in ["old-label nonce-control", "\"old-prop\": \"nonce-control"] {
        assert!(dump.contains(text), "the control is missing: {text}");
    }
    assert!(!dump.contains("nonce-sealed"));
    for (control, sealed) in digests("nonce-control").iter().zip(digests("nonce-sealed")) {
        assert!(dump.contains(control.as_str()), "the control digest");
        assert!(!dump.contains(&sealed));
    }
}

/// A ledger row that stayed with another group is neither served nor changed.
#[sqlx::test(migrations = "../../migrations")]
async fn a_ledger_row_another_group_holds_is_neither_served_nor_changed(pool: PgPool) {
    let w = world(&pool).await;
    let s = subject(&pool, &w, "text").await;
    let (_, elsewhere) = viewer_fixture::seed_agent_with_group(&pool, "ledger-elsewhere").await;
    sqlx::query("UPDATE provenance_log SET owner_group_id = $2 WHERE id = $1")
        .bind(s.rows[1])
        .bind(elsewhere)
        .execute(&pool)
        .await
        .expect("a row that stayed with its former group");
    let before = ledger(&pool).await;

    let items = manifest(&pool, &w, &[s.claim]).await;
    let served = items[0].properties[SEALED_LEDGER_KEY].to_string();
    assert!(!served.contains(&s.rows[1].to_string()), "{served}");
    try_seal(&pool, &w, &[sealed_form(&items[0])])
        .await
        .expect("seal");
    let kept = |rows: &[(Uuid, String)]| rows.iter().find(|(id, _)| *id == s.rows[1]).cloned();
    assert_eq!(kept(&ledger(&pool).await), kept(&before));
    try_unseal(&pool, &w, &[opened(&items[0])])
        .await
        .expect("unseal");
    assert_eq!(ledger(&pool).await, before);
}

/// The claim's own properties survive a seal whatever they are, a writer's use
/// of the reserved names included; such a value is never read as a carrier.
#[sqlx::test(migrations = "../../migrations")]
async fn any_properties_survive_a_seal_beside_the_ledger_rows(pool: PgPool) {
    let w = world(&pool).await;
    let victim = subject(&pool, &w, "victim").await;
    for own in [
        json!([1, 2]),
        json!({ SEALED_PROPERTIES_KEY: {"a": 1} }),
        json!({ SEALED_LEDGER_KEY: {"rows": [
            {"id": victim.rows[1], "payload": "[\"forged\"]", "content_hash": "00"}
        ]}}),
    ] {
        let s = subject(&pool, &w, "text").await;
        sqlx::query("UPDATE claims SET properties = $2 WHERE id = $1")
            .bind(s.claim)
            .bind(&own)
            .execute(&pool)
            .await
            .expect("properties");
        let before = ledger(&pool).await;
        let items = manifest(&pool, &w, &[s.claim]).await;
        try_seal(&pool, &w, &[sealed_form(&items[0])])
            .await
            .expect("seal");
        try_unseal(&pool, &w, &[opened(&items[0])])
            .await
            .expect("unseal");
        assert_eq!(properties(&pool, s.claim).await, own);
        assert_eq!(ledger(&pool).await, before);
    }
}

/// `item` with its ledger rows changed by `edit`, the proof as it was.
fn edited(item: &SealManifestItem, edit: impl FnOnce(&mut Vec<Value>)) -> SealManifestItem {
    let mut item = item.clone();
    edit(
        item.properties[SEALED_LEDGER_KEY]["rows"]
            .as_array_mut()
            .expect("the ledger rows"),
    );
    item
}

/// `item` with its ledger rows signed by `signer`, over `claim`'s id.
fn proven_by(item: &SealManifestItem, claim: Uuid, signer: &AgentSigner) -> SealManifestItem {
    let mut item = item.clone();
    let rows = split_ledger_rows(&item.properties).1.rows;
    let carrier = &mut item.properties[SEALED_LEDGER_KEY];
    carrier["signature"] = json!(hex::encode(
        signer.sign_entity(SignedEntity::SealedLedger, &ledger_digest(claim, &rows))
    ));
    carrier["public_key"] = json!(hex::encode(signer.public_key()));
    item
}

/// The unseal of `item` is refused with `code` and changes no ledger row.
async fn assert_refused(pool: &PgPool, w: &World, item: &SealManifestItem, code: &str, what: &str) {
    let state = ledger(pool).await;
    let refused = try_unseal(pool, w, &[opened(item)]).await;
    match refused {
        Err(DbError::Refused { message, .. }) => {
            assert!(message.starts_with(code), "{what}: {message}");
        }
        other => panic!("{what}: {other:?}"),
    }
    assert_eq!(ledger(pool).await, state, "{what}: something was written");
}

/// An unseal restores the ledger rows the seal took, whole, or nothing: rows
/// that were changed, left out, added or taken from another claim are refused.
#[sqlx::test(migrations = "../../migrations")]
async fn an_unseal_restores_only_the_rows_the_seal_took(pool: PgPool) {
    let w = world(&pool).await;
    let a = subject(&pool, &w, "a").await;
    let b = subject(&pool, &w, "b").await;
    let before = ledger(&pool).await;
    // The manifest is ordered by claim id: put `a` first.
    let mut items = manifest(&pool, &w, &[a.claim, b.claim]).await;
    items.sort_by_key(|item| item.claim_id != a.claim);
    let sealed: Vec<SealCommitItem> = items.iter().map(sealed_form).collect();
    try_seal(&pool, &w, &sealed).await.expect("seal");
    let state = ledger(&pool).await;

    let mut bare = items[0].clone();
    bare.properties = json!({});
    let refused = try_unseal(&pool, &w, &[opened(&bare)]).await;
    assert!(
        matches!(refused, Err(DbError::Conflict { .. })),
        "{refused:?}"
    );
    assert_eq!(ledger(&pool).await, state);

    let item = &items[0];
    let with_payload = |rows: &mut Vec<Value>| {
        rows.iter()
            .position(|r| r["payload"].is_string())
            .expect("a patch row")
    };
    let foreign = items[1].properties[SEALED_LEDGER_KEY]["rows"]
        .as_array()
        .unwrap()
        .clone();
    let mut of_b = item.clone();
    of_b.properties = items[1].properties.clone();
    let mut unsigned = item.clone();
    unsigned.properties[SEALED_LEDGER_KEY]
        .as_object_mut()
        .unwrap()
        .remove("signature");
    let other = AgentSigner::generate();
    let mut other_signature = proven_by(item, item.claim_id, &other);
    other_signature.properties[SEALED_LEDGER_KEY]["public_key"] =
        item.properties[SEALED_LEDGER_KEY]["public_key"].clone();
    for (what, item) in [
        (
            "another payload",
            edited(item, |rows| {
                let i = with_payload(rows);
                rows[i]["payload"] = json!("[\"other\"]");
            }),
        ),
        (
            "another digest",
            edited(item, |rows| {
                rows[0]["content_hash"] = json!("00".repeat(32))
            }),
        ),
        (
            "a payload dropped",
            edited(item, |rows| {
                let i = with_payload(rows);
                rows[i]["payload"] = Value::Null;
            }),
        ),
        ("one row short", edited(item, |rows| drop(rows.pop()))),
        (
            "another claim's rows beside its own",
            edited(item, |rows| rows.extend(foreign)),
        ),
        ("another claim's rows and proof", of_b),
        (
            "its rows, signed for another claim",
            proven_by(item, b.claim, &w.server),
        ),
        ("no signature", unsigned),
        ("another key's signature", other_signature),
    ] {
        assert_refused(&pool, &w, &item, NOT_PROVEN, what).await;
    }

    // Its rows signed by a key of another agent, itself a registered one.
    agent_for(&pool, &other).await;
    let mut forged = edited(item, |rows| {
        let i = with_payload(rows);
        rows[i]["payload"] = json!("[\"other\"]");
    });
    forged = proven_by(&forged, forged.claim_id, &other);
    assert_refused(&pool, &w, &forged, UNVERIFIABLE, "another agent's").await;

    let all: Vec<UnsealCommitItem> = items.iter().map(opened).collect();
    try_unseal(&pool, &w, &all).await.expect("unseal");
    assert_eq!(ledger(&pool).await, before);
}

/// Record that the server's key was replaced: its row says `status`, and the
/// agent has a new key.
async fn replace_server_key(pool: &PgPool, w: &World, status: &str) {
    sqlx::query(
        "INSERT INTO agent_keys (agent_id, public_key, key_type, status, valid_from, valid_until, \
                                 revocation_reason) \
         VALUES ($1, $2, 'signing', $3, now() - interval '1 day', now(), \
                 CASE WHEN $3 = 'revoked' THEN 'test' END)",
    )
    .bind(w.server_id)
    .bind(w.server.public_key().to_vec())
    .bind(status)
    .execute(pool)
    .await
    .expect("the old key's row");
    sqlx::query("UPDATE agents SET public_key = $2 WHERE id = $1")
        .bind(w.server_id)
        .bind(AgentSigner::generate().public_key().to_vec())
        .execute(pool)
        .await
        .expect("the new key");
}

/// The proof is checked against the recorded key of whoever signed the sealed
/// claim, so a rotated key still opens what it sealed, and so does a claim
/// whose signature was revoked meanwhile. A REVOKED KEY opens nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_opens_after_the_servers_key_changed(pool: PgPool) {
    let w = world(&pool).await;
    let kept = subject(&pool, &w, "kept").await;
    let unsigned = subject(&pool, &w, "unsigned").await;
    let before = ledger(&pool).await;
    let items = manifest(&pool, &w, &[kept.claim, unsigned.claim]).await;
    let sealed: Vec<SealCommitItem> = items.iter().map(sealed_form).collect();
    try_seal(&pool, &w, &sealed).await.expect("seal");

    // What `epigraph_revoke_claim_signature` (migration 498) records and does.
    sqlx::query(
        "INSERT INTO claim_signature_revocations \
             (claim_id, previous_signature, previous_signer_id, previous_content_hash, \
              revoked_by, reason) \
         SELECT id, signature, signer_id, content_hash, $2, 'test' FROM claims WHERE id = $1",
    )
    .bind(unsigned.claim)
    .bind(w.author)
    .execute(&pool)
    .await
    .expect("the revocation");
    sqlx::query("UPDATE claims SET signature = NULL, signer_id = NULL WHERE id = $1")
        .bind(unsigned.claim)
        .execute(&pool)
        .await
        .expect("unsign");

    replace_server_key(&pool, &w, "rotated").await;
    let all: Vec<UnsealCommitItem> = items.iter().map(opened).collect();
    let mut restored = try_unseal(&pool, &w, &all).await.expect("unseal");
    restored.sort_unstable();
    let mut want = [kept.claim, unsigned.claim];
    want.sort_unstable();
    assert_eq!(restored, want);
    assert_eq!(ledger(&pool).await, before);
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_proof_by_a_revoked_key_is_refused(pool: PgPool) {
    let w = world(&pool).await;
    let s = subject(&pool, &w, "text").await;
    let items = manifest(&pool, &w, &[s.claim]).await;
    try_seal(&pool, &w, &[sealed_form(&items[0])])
        .await
        .expect("seal");
    replace_server_key(&pool, &w, "revoked").await;
    assert_refused(&pool, &w, &items[0], UNVERIFIABLE, "revoked").await;
}

/// Ledger rows are sealed only with a proof the unseal will accept; a claim
/// with none needs no key.
#[sqlx::test(migrations = "../../migrations")]
async fn ledger_rows_are_not_sealed_without_an_admitted_key(pool: PgPool) {
    let w = world(&pool).await;
    let s = subject(&pool, &w, "text").await;
    let items = manifest(&pool, &w, &[s.claim]).await;
    let unregistered = AgentSigner::generate();
    let foreign = EdgeSigningKey {
        signer: &unregistered,
        signer_id: w.server_id,
    };
    let before = ledger(&pool).await;
    let mut conn = pool.acquire().await.expect("acquire");
    for key in [None, Some(foreign)] {
        let read = PrivatizationRepository::seal_commit_rows_conn(&mut conn, &[s.claim], key).await;
        let seal = try_seal_as(&pool, &w, &[sealed_form(&items[0])], key).await;
        for refused in [read.map(|_| ()), seal.map(|_| ())] {
            match refused {
                Err(DbError::Refused { message, .. }) => {
                    assert!(message.starts_with(NO_SIGNER), "{message}");
                }
                other => panic!("{other:?}"),
            }
        }
    }
    assert_eq!(ledger(&pool).await, before);

    let plain = viewer_fixture::seed_group_claim(&pool, w.author, w.group, "no rows").await;
    let rows = PrivatizationRepository::seal_commit_rows_conn(&mut conn, &[plain], None)
        .await
        .expect("no ledger rows, no key");
    drop(conn);
    try_seal_as(&pool, &w, &[sealed_form(&rows[0])], None)
        .await
        .expect("seal");
}

/// The rows of a sealed claim in their sealed form are never served, so they
/// are never signed as if they were values.
#[sqlx::test(migrations = "../../migrations")]
async fn a_sealed_row_is_not_served_again(pool: PgPool) {
    let w = world(&pool).await;
    let s = subject(&pool, &w, "text").await;
    let items = manifest(&pool, &w, &[s.claim]).await;
    try_seal(&pool, &w, &[sealed_form(&items[0])])
        .await
        .expect("seal");
    let later = ledger_row(&pool, &w, "claim", s.claim, Some("[7]"), "later").await;
    let again = manifest(&pool, &w, &[s.claim]).await;
    let ids: Vec<Uuid> = split_ledger_rows(&again[0].properties)
        .1
        .rows
        .iter()
        .map(|r| r.id)
        .collect();
    assert_eq!(ids, [later]);
}

/// `UPDATE provenance_log SET <set> WHERE id = <row>` on a maintenance
/// connection: whether the ledger's guard let it through (it is rolled back).
async fn admitted(pool: &PgPool, row: Uuid, set: &str) -> bool {
    let mut tx = pool.begin().await.expect("begin");
    match sqlx::query(&format!(
        "UPDATE provenance_log p SET {set} WHERE p.id = $1"
    ))
    .bind(row)
    .execute(&mut *tx)
    .await
    {
        Ok(done) => {
            assert_eq!(done.rows_affected(), 1);
            true
        }
        Err(e) => {
            let code = e
                .as_database_error()
                .and_then(|d| d.code().map(|c| c.into_owned()));
            assert_eq!(code.as_deref(), Some("P0001"), "{set}: {e}");
            false
        }
    }
}

const TO_SEALED: &str = "patch_payload = '\"[sealed]\"'::jsonb, content_hash = \
     sha256(convert_to('[sealed:x' || replace(p.id::text, '-', '') || ']', 'UTF8'))";

/// The guard admits exactly one change of a ledger column: into or out of the
/// sealed form, while the record is sealed.
#[sqlx::test(migrations = "../../migrations")]
async fn the_guard_admits_only_the_sealed_form_of_a_sealed_records_row(pool: PgPool) {
    let w = world(&pool).await;
    let s = subject(&pool, &w, "text").await;
    let (create, patch, evidence) = (s.rows[0], s.rows[1], s.rows[3]);
    let hash_only = TO_SEALED.split_once(", ").unwrap().1;
    let restore = "patch_payload = '[1]'::jsonb, content_hash = '\\x01'::bytea";

    // Not sealed: nothing.
    for (row, set) in [
        (patch, TO_SEALED),
        (create, hash_only),
        (evidence, hash_only),
        (patch, restore),
    ] {
        assert!(!admitted(&pool, row, set).await, "open: {set}");
    }

    // Claim sealed, evidence row not named by the commit: its ledger rows stay.
    let mut items = manifest(&pool, &w, &[s.claim]).await;
    let full = sealed_form(&items[0]);
    items[0].evidence.clear();
    let before = ledger(&pool).await;
    try_seal(&pool, &w, &[sealed_form(&items[0])])
        .await
        .expect("seal");
    let row_of = |rows: &[(Uuid, String)], id: Uuid| rows.iter().find(|(r, _)| *r == id).cloned();
    assert_eq!(
        row_of(&ledger(&pool).await, evidence),
        row_of(&before, evidence)
    );
    assert!(!admitted(&pool, evidence, hash_only).await);
    assert_eq!(full.evidence[0].id, s.evidence);

    // Out of the sealed form, to anything that keeps a payload a payload.
    assert!(admitted(&pool, patch, restore).await);
    assert!(admitted(&pool, create, "content_hash = '\\x01'::bytea").await);
    for set in [
        "patch_payload = NULL, content_hash = '\\x01'::bytea",
        "content_hash = '\\x01'::bytea, action = 'forged'",
        "content_hash = '\\x01'::bytea, created_at = now()",
        "content_hash = '\\x01'::bytea, visibility = 'public', \
         owner_group_id = '00000000-0000-0000-0000-000000000000'",
        "action = 'forged'",
    ] {
        assert!(!admitted(&pool, patch, set).await, "sealed: {set}");
    }

    // A row added to a sealed claim is not in the sealed form: it can be put in
    // it, whole, and changed no other way.
    let later = ledger_row(&pool, &w, "claim", s.claim, Some("[7]"), "later").await;
    assert!(admitted(&pool, later, TO_SEALED).await);
    for set in [
        restore,
        "patch_payload = '\"[sealed]\"'::jsonb",
        hash_only,
        "patch_payload = NULL",
    ] {
        assert!(!admitted(&pool, later, set).await, "later: {set}");
    }
    let deleted = sqlx::query("DELETE FROM provenance_log WHERE id = $1")
        .bind(patch)
        .execute(&pool)
        .await;
    assert!(deleted.is_err(), "a ledger row was deleted");
}

/// The `provenance_log.sealed_form` events, as `(details, created_at)`.
async fn sealed_form_events(pool: &PgPool) -> Vec<(Value, String)> {
    sqlx::query_as(
        "SELECT details, created_at::text FROM security_events \
          WHERE event_type = 'provenance_log.sealed_form' AND success AND agent_id IS NULL \
          ORDER BY details ->> 'provenance_log_id'",
    )
    .fetch_all(pool)
    .await
    .expect("read the events")
}

/// Every row that goes into or out of its sealed form leaves one event, dated
/// with the transaction that did it, whoever wrote the UPDATE. No event holds a
/// payload or a digest.
#[sqlx::test(migrations = "../../migrations")]
async fn each_change_of_a_ledger_row_leaves_a_security_event(pool: PgPool) {
    let w = world(&pool).await;
    let s = subject(&pool, &w, "nonce-sealed").await;
    let mut rows: Vec<String> = s.rows.iter().map(Uuid::to_string).collect();
    rows.sort_unstable();
    let items = manifest(&pool, &w, &[s.claim]).await;
    assert_eq!(sealed_form_events(&pool).await, []);

    let ids = |events: &[(Value, String)], change: &str| -> Vec<String> {
        events
            .iter()
            .filter(|(d, _)| d["change"] == change)
            .map(|(d, _)| d["provenance_log_id"].as_str().unwrap().to_string())
            .collect()
    };
    try_seal(&pool, &w, &[sealed_form(&items[0])])
        .await
        .expect("seal");
    let sealed = sealed_form_events(&pool).await;
    assert_eq!(ids(&sealed, "sealed"), rows);
    assert_eq!(sealed.len(), rows.len());
    let sealed_at: String =
        sqlx::query_scalar("SELECT created_at::text FROM claim_encryption WHERE claim_id = $1")
            .bind(s.claim)
            .fetch_one(&pool)
            .await
            .expect("the seal's time");
    for (details, at) in &sealed {
        assert_eq!(at, &sealed_at, "the event joins the seal it belongs to");
        let mut keys: Vec<&String> = details.as_object().unwrap().keys().collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "change",
                "database_role",
                "migration",
                "provenance_log_id",
                "record_id",
                "record_type"
            ]
        );
    }

    // A refused change leaves none; one written outside an unseal leaves its own.
    assert!(!admitted(&pool, s.rows[1], "action = 'forged'").await);
    assert_eq!(sealed_form_events(&pool).await, sealed);
    sqlx::query("UPDATE provenance_log SET content_hash = '\\x01'::bytea WHERE id = $1")
        .bind(s.rows[0])
        .execute(&pool)
        .await
        .expect("a direct change of a sealed row");
    let direct = sealed_form_events(&pool).await;
    assert_eq!(ids(&direct, "restored"), [s.rows[0].to_string()]);

    // Back into the sealed form, and the unseal restores all of them.
    let mark = TO_SEALED.split_once(", ").unwrap().1;
    sqlx::query(&format!(
        "UPDATE provenance_log p SET {mark} WHERE p.id = $1"
    ))
    .bind(s.rows[0])
    .execute(&pool)
    .await
    .expect("back");
    try_unseal(&pool, &w, &[opened(&items[0])])
        .await
        .expect("unseal");
    let after = sealed_form_events(&pool).await;
    assert_eq!(ids(&after, "restored").len(), rows.len() + 1);
}

/// A row is not inserted in its sealed form, with or without a payload; any
/// other digest is admitted.
#[sqlx::test(migrations = "../../migrations")]
async fn no_ledger_row_is_inserted_in_its_sealed_form(pool: PgPool) {
    let w = world(&pool).await;
    let s = subject(&pool, &w, "text").await;
    let insert = |id: Uuid, digest: &'static str, payload: Option<&'static str>| {
        let pool = pool.clone();
        let client = w.client;
        async move {
            sqlx::query(&format!(
                "INSERT INTO provenance_log \
                     (id, record_type, record_id, action, submitted_by, principal_id, \
                      authorization_chain, authorization_type, content_hash, provenance_sig, \
                      token_jti, scopes_used, patch_payload) \
                 VALUES ($1, 'claim', $2, 'patch', $3, $3, ARRAY[$3], 'auto_policy', {digest}, \
                         '\\x'::bytea, gen_random_uuid(), ARRAY['claims:write'], $4::jsonb)"
            ))
            .bind(id)
            .bind(s.claim)
            .bind(client)
            .bind(payload)
            .execute(&pool)
            .await
        }
    };
    const MARK: &str =
        "sha256(convert_to('[sealed:x' || replace($1::text, '-', '') || ']', 'UTF8'))";
    for payload in [None, Some("\"[sealed]\""), Some("[7]")] {
        let e = insert(Uuid::new_v4(), MARK, payload)
            .await
            .expect_err("a row in its sealed form");
        assert_eq!(code(&e).as_deref(), Some("P0001"), "{payload:?}: {e}");
        insert(Uuid::new_v4(), "'\\x01'::bytea", payload)
            .await
            .expect("an ordinary row");
    }
}

/// `(definition, owner, ACL, comment)` of the guard.
async fn guard(pool: &PgPool) -> (String, String, Option<String>, Option<String>) {
    sqlx::query_as(
        "SELECT pg_get_functiondef(p.oid), p.proowner::regrole::text, p.proacl::text, \
                obj_description(p.oid, 'pg_proc') \
           FROM pg_proc p \
          WHERE p.oid = 'public.epigraph_provenance_log_append_only()'::regprocedure",
    )
    .fetch_one(pool)
    .await
    .expect("the guard")
}

async fn migrate_through(pool: &PgPool, version: i64) {
    let all = sqlx::migrate!("../../migrations");
    let mut conn = pool.acquire().await.expect("acquire");
    sqlx::migrate::Migrator {
        migrations: std::borrow::Cow::Owned(
            all.migrations
                .iter()
                .filter(|m| m.version <= version)
                .cloned()
                .collect(),
        ),
        ignore_missing: false,
        locking: true,
        no_tx: false,
    }
    .run(&mut *conn)
    .await
    .expect("migrate");
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
}

async fn apply_519(pool: &PgPool) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::raw_sql(UP).execute(&mut *tx).await?;
    tx.commit().await
}

fn code(e: &sqlx::Error) -> Option<String> {
    e.as_database_error()
        .and_then(|d| d.code().map(|c| c.into_owned()))
}

/// Upgrade, undo twice, and apply again; each refuses a body it does not know.
#[sqlx::test(migrations = false)]
async fn the_519_undo_restores_the_guard_below_519(pool: PgPool) {
    migrate_through(&pool, 518).await;
    let below = guard(&pool).await;
    migrate_through(&pool, 519).await;
    let at = guard(&pool).await;
    assert_ne!(at.0, below.0, "CALIBRATION: 519 re-states the guard");
    assert_eq!((&at.1, &at.2), (&below.1, &below.2), "owner and ACL");

    for run in ["first", "second"] {
        sqlx::raw_sql(UNDO)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("the {run} run of the undo: {e}"));
        assert_eq!(guard(&pool).await, below, "after the {run} run");
    }
    // The ledger still takes rows: 421's body refuses an INSERT, so no trigger
    // may call it there.
    let w = world(&pool).await;
    subject(&pool, &w, "after the undo").await;
    apply_519(&pool).await.expect("519 again");
    assert_eq!(guard(&pool).await, at);

    // Over its own body, or a later one, 519 refuses.
    let e = apply_519(&pool).await.expect_err("519 over 519");
    assert_eq!(code(&e).as_deref(), Some("55000"), "{e}");
    sqlx::raw_sql(
        "CREATE OR REPLACE FUNCTION public.epigraph_provenance_log_append_only() \
         RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN NEW; END'",
    )
    .execute(&pool)
    .await
    .expect("a later re-statement");
    let later = guard(&pool).await;
    let mut conn = pool.acquire().await.expect("acquire");
    let e = sqlx::raw_sql(UNDO)
        .execute(&mut *conn)
        .await
        .expect_err("the undo over a later body");
    assert_eq!(code(&e).as_deref(), Some("55000"), "{e}");
    sqlx::raw_sql("ROLLBACK")
        .execute(&mut *conn)
        .await
        .expect("rollback");
    assert_eq!(guard(&pool).await, later);
}

/// The undo refuses while a ledger row is in its sealed form, and runs once the
/// claim is unsealed. Below 519 a seal of a claim with ledger rows is refused
/// whole.
#[sqlx::test(migrations = "../../migrations")]
async fn the_519_undo_waits_for_the_sealed_rows(pool: PgPool) {
    let w = world(&pool).await;
    let s = subject(&pool, &w, "text").await;
    let before = ledger(&pool).await;
    let items = manifest(&pool, &w, &[s.claim]).await;
    try_seal(&pool, &w, &[sealed_form(&items[0])])
        .await
        .expect("seal");

    let mut conn = pool.acquire().await.expect("acquire");
    let e = sqlx::raw_sql(UNDO)
        .execute(&mut *conn)
        .await
        .expect_err("the undo with a sealed row");
    assert_eq!(code(&e).as_deref(), Some("55000"), "{e}");
    sqlx::raw_sql("ROLLBACK")
        .execute(&mut *conn)
        .await
        .expect("rollback");
    drop(conn);

    try_unseal(&pool, &w, &[opened(&items[0])])
        .await
        .expect("519 is still in force");
    sqlx::raw_sql(UNDO).execute(&pool).await.expect("519-undo");

    let refused = try_seal(&pool, &w, &[sealed_form(&items[0])]).await;
    assert!(refused.is_err(), "sealed below 519: {refused:?}");
    assert_eq!(ledger(&pool).await, before);
    let sealed: i64 = sqlx::query_scalar("SELECT count(*) FROM claim_encryption")
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(sealed, 0);
}
