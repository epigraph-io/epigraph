//! A seal covers the provenance ledger's rows about a claim and about its
//! sealed evidence, and an unseal restores them (migration 519,
//! `epigraph_db::repos::seal_ledger`).
//!
//! The ciphertext is opaque to the server, so these tests seal with fixed
//! bytes in its place and unseal with the plaintext the manifest served. The
//! encryption itself runs in `epigraph-cli/tests/privatize_real_routes.rs`.

mod viewer_fixture;

use epigraph_db::repos::privatization::{
    PrivatizationRepository, SealCommitEvidence, SealCommitItem, SealCommitVersion,
    SealManifestItem, UnsealCommitEvidence, UnsealCommitItem, UnsealCommitVersion,
};
use epigraph_db::repos::seal_ledger::{SEALED_LEDGER_KEY, SEALED_PROPERTIES_KEY};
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
    World {
        author,
        group,
        client,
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

async fn manifest(pool: &PgPool, claims: &[Uuid]) -> Vec<SealManifestItem> {
    let mut tx = pool.begin().await.expect("begin");
    let items = PrivatizationRepository::seal_commit_rows_conn(&mut tx, claims)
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
    let (scoped, _viewer) = viewer_fixture::bypass(pool).await;
    let (mut conn, _lease) = scoped
        .unscoped_for_maintenance(epigraph_db::visibility::SystemReason::PrivatizationApply)
        .await
        .expect("maintenance connection");
    let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");
    let sealed =
        PrivatizationRepository::seal_claims_conn(&mut tx, w.group, 0, items, None).await?;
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

    let items = manifest(&pool, &[s.claim]).await;
    let served = items[0].properties[SEALED_LEDGER_KEY]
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

    let items = manifest(&pool, &[s.claim]).await;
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

    let items = manifest(&pool, &[s.claim]).await;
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
        json!({ SEALED_LEDGER_KEY: [
            {"id": victim.rows[1], "payload": "[\"forged\"]", "content_hash": "00"}
        ]}),
    ] {
        let s = subject(&pool, &w, "text").await;
        sqlx::query("UPDATE claims SET properties = $2 WHERE id = $1")
            .bind(s.claim)
            .bind(&own)
            .execute(&pool)
            .await
            .expect("properties");
        let before = ledger(&pool).await;
        let items = manifest(&pool, &[s.claim]).await;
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

/// An unseal whose properties do not carry every sealed ledger row of the claim
/// is refused, and one claim's properties cannot restore another's row.
#[sqlx::test(migrations = "../../migrations")]
async fn an_unseal_that_does_not_restore_every_ledger_row_is_refused(pool: PgPool) {
    let w = world(&pool).await;
    let a = subject(&pool, &w, "a").await;
    let b = subject(&pool, &w, "b").await;
    // The manifest is ordered by claim id: put `a` first.
    let mut items = manifest(&pool, &[a.claim, b.claim]).await;
    items.sort_by_key(|item| item.claim_id != a.claim);
    let sealed: Vec<SealCommitItem> = items.iter().map(sealed_form).collect();
    try_seal(&pool, &w, &sealed).await.expect("seal");
    let state = ledger(&pool).await;

    let mut bare = items[0].clone();
    bare.properties = json!({});
    let mut short = items[0].clone();
    short.properties[SEALED_LEDGER_KEY]
        .as_array_mut()
        .unwrap()
        .pop();
    let mut no_payload = items[0].clone();
    for row in no_payload.properties[SEALED_LEDGER_KEY]
        .as_array_mut()
        .unwrap()
    {
        row["payload"] = Value::Null;
    }
    let mut of_b = items[0].clone();
    of_b.properties = items[1].properties.clone();
    for (what, item) in [
        ("none", bare),
        ("one short", short),
        ("a payload dropped", no_payload),
        ("another claim's", of_b),
    ] {
        let refused = try_unseal(&pool, &w, &[opened(&item)]).await;
        assert!(
            matches!(refused, Err(DbError::Conflict { .. })),
            "{what}: {refused:?}"
        );
        assert_eq!(ledger(&pool).await, state, "{what}: something was written");
    }

    // Beside its own rows, a claim that carries another's changes only its own.
    let mut both = items[0].clone();
    let foreign = items[1].properties[SEALED_LEDGER_KEY]
        .as_array()
        .unwrap()
        .clone();
    both.properties[SEALED_LEDGER_KEY]
        .as_array_mut()
        .unwrap()
        .extend(foreign);
    try_unseal(&pool, &w, &[opened(&both)])
        .await
        .expect("unseal");
    let after = ledger(&pool).await;
    assert_eq!(state.len(), after.len());
    for ((id, was), (_, is)) in state.iter().zip(&after) {
        assert_eq!(was == is, b.rows.contains(id), "was {was}\nis {is}");
    }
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
    let mut items = manifest(&pool, &[s.claim]).await;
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
    let items = manifest(&pool, &[s.claim]).await;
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
