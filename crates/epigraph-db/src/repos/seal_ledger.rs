//! The provenance ledger under a seal.
//!
//! `provenance_log` keeps one row per recorded act on a claim or an evidence
//! row. A patch row holds the values it changed (`patch_payload`), and
//! `content_hash` is a digest of the record or of the payload. A seal covers
//! both columns:
//!
//! * the seal manifest serves them inside the claim's `properties`
//!   ([`fold_ledger_rows`]), which the client encrypts as one opaque JSON
//!   value, so neither the wire format nor a table changes;
//! * the seal puts each covered row in its SEALED FORM
//!   ([`seal_ledger_rows_conn`]): a digest derived from the row id, and a
//!   fixed marker where there was a payload;
//! * the unseal splits the values back out ([`split_ledger_rows`]) and
//!   restores them ([`restore_ledger_rows_conn`]), byte for byte.
//!
//! Who acted, when, and the kind of act stay as they are. Migration 519 is
//! what lets the append-only ledger make this one change, and only for a
//! record that is sealed now.
//!
//! # Which rows
//!
//! [`covered_ledger_rows`]: the rows about the claim and about the evidence
//! rows the seal covers, that the claim's OWNER group holds. A ledger row can
//! stay with another group when its record moves (migration 457); that row is
//! that group's, so it is not served to this group's admins and not changed,
//! as for another group's evidence (ruling R-78).
//!
//! The manifest and the seal-commit's re-read both list the rows, and the
//! commit compares them (`seal_manifest_digest`), so a patch recorded in
//! between is a refused commit. After the re-read none can be added: an INSERT
//! into the ledger locks its record `FOR SHARE`, and the seal holds the claim
//! and evidence rows.
//!
//! # The proof
//!
//! The rows travel with a signature by the server that took them, over the
//! claim's id and every row's id, payload and digest ([`ledger_digest`]). It is
//! inside the ciphertext with them, so nothing outside it says anything about
//! the values. The unseal restores the rows only if that signature verifies
//! ([`verify_carried_conn`]), and does not take the signer from what the
//! client sends:
//!
//! * the signer is the one the seal wrote on the claim (`claims.signer_id`,
//!   or, when that signature was revoked since, the signer the revocation
//!   recorded);
//! * the key is one registered for that agent and admitted at the time of the
//!   seal, by the rule every signature is checked with
//!   (`repos::agent_key::admitted_signature_keys`). The server's own key at
//!   the unseal does not matter: a rotated key stays registered with its
//!   window, and what it signed inside it still opens.
//!
//! A key that is REVOKED is admitted for no time, so a claim sealed under it is
//! refused ([`UNVERIFIABLE`]) until the key's record says otherwise. A re-seal
//! signs again, with the server's key at that time.
//!
//! A server with no signing key cannot seal a claim that has ledger rows
//! ([`ledger_proof_refusal_conn`]).

use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Utc};
use epigraph_crypto::{signing_message, SignatureVerifier, SignedEntity};
use sqlx::PgConnection;
use uuid::Uuid;

use super::edge_signature::{signer_keys_conn, EdgeSigningKey};
use super::privatization::SEAL_EVIDENCE_OWNER_PREDICATE;
use crate::errors::{DbError, RefusalKind};

/// The key under which a seal manifest carries a claim's ledger rows inside
/// that claim's `properties`: `{rows, signature, public_key}`. Each row is
/// `{id, payload, content_hash}`, the payload as the JSON text the database
/// printed (or null). The signature is over [`ledger_digest`], by the key named
/// beside it. Digest, signature and key are lowercase hex.
pub const SEALED_LEDGER_KEY: &str = "$sealed_provenance";

/// The key under which the claim's own properties travel when they cannot hold
/// [`SEALED_LEDGER_KEY`] beside their own keys: they are not a JSON object, or
/// they already use one of the two names.
pub const SEALED_PROPERTIES_KEY: &str = "$sealed_properties";

/// Opens the refusal of ledger rows whose signature does not verify: they are
/// not the rows the seal of that claim took.
pub const NOT_PROVEN: &str = "SLP01";

/// Opens the refusal of ledger rows whose signature cannot be checked: the key
/// it names is not one the claim's signer held, unrevoked, at the seal.
pub const UNVERIFIABLE: &str = "SLP02";

/// Opens the refusal to seal ledger rows that the server could not sign.
pub const NO_SIGNER: &str = "SLP03";

/// The `patch_payload` of a sealed row that had a payload. The row keeps ONE,
/// so migration 457's rule (which reads whether a row has a payload) treats it
/// as before.
const SEALED_LEDGER_PAYLOAD: &str = "'\"[sealed]\"'::jsonb";

/// The `content_hash` of a sealed row, over the alias `p`: a function of the
/// row id alone. Migration 519's trigger computes the same expression.
const SEALED_LEDGER_DIGEST: &str =
    "sha256(convert_to('[sealed:x' || replace(p.id::text, '-', '') || ']', 'UTF8'))";

/// One ledger row's two covered columns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerRow {
    /// `provenance_log.id`.
    pub id: Uuid,
    /// `provenance_log.patch_payload` as the database prints it. Text, not a
    /// parsed value: a number wider than an `f64` would not survive parsing.
    pub payload: Option<String>,
    /// `provenance_log.content_hash`.
    pub content_hash: Vec<u8>,
}

/// The server's signature over one claim's ledger rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerProof {
    /// Over [`ledger_digest`], as [`SignedEntity::SealedLedger`].
    pub signature: [u8; 64],
    /// The key that made it. It tells a key that is not admitted from rows that
    /// were changed; it is not what the signer is taken from.
    pub public_key: [u8; 32],
}

/// The ledger rows a claim's properties carried, and their proof.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CarriedLedger {
    /// In the order served, by row id.
    pub rows: Vec<LedgerRow>,
    /// `None` when there is nothing to prove, or when what came is no proof.
    pub proof: Option<LedgerProof>,
}

/// BLAKE3 over a claim's id and its ledger rows. Every variable-length value is
/// preceded by its length and the list by its count, so two different sets of
/// rows cannot feed the hasher the same bytes; NULL and `""` differ.
#[must_use]
pub fn ledger_digest(claim_id: Uuid, rows: &[LedgerRow]) -> [u8; 32] {
    fn put(hasher: &mut blake3::Hasher, bytes: &[u8]) {
        hasher.update(&(bytes.len() as u64).to_le_bytes());
        hasher.update(bytes);
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update(claim_id.as_bytes());
    hasher.update(&(rows.len() as u64).to_le_bytes());
    for row in rows {
        hasher.update(row.id.as_bytes());
        hasher.update(&[u8::from(row.payload.is_some())]);
        put(&mut hasher, row.payload.as_deref().unwrap_or("").as_bytes());
        put(&mut hasher, &row.content_hash);
    }
    *hasher.finalize().as_bytes()
}

/// The ledger rows of `claim_id` with `signer`'s proof. Signing is
/// deterministic, so the manifest and the commit's re-read carry the same one
/// while the server keeps its key.
#[must_use]
pub fn prove_ledger_rows(
    claim_id: Uuid,
    rows: Vec<LedgerRow>,
    signer: Option<EdgeSigningKey<'_>>,
) -> CarriedLedger {
    let proof = signer.filter(|_| !rows.is_empty()).map(|k| LedgerProof {
        signature: k
            .signer
            .sign_entity(SignedEntity::SealedLedger, &ledger_digest(claim_id, &rows)),
        public_key: k.signer.public_key(),
    });
    CarriedLedger { rows, proof }
}

/// `properties` as the seal manifest serves it for a claim with the ledger
/// rows `ledger`: unchanged when there is nothing to carry and no reserved key
/// to keep apart.
#[must_use]
pub fn fold_ledger_rows(
    properties: &serde_json::Value,
    ledger: &CarriedLedger,
) -> serde_json::Value {
    let carrier = || {
        let rows: Vec<serde_json::Value> = ledger
            .rows
            .iter()
            .map(|r| {
                serde_json::json!({
                    "id": r.id,
                    "payload": r.payload,
                    "content_hash": hex::encode(&r.content_hash),
                })
            })
            .collect();
        match &ledger.proof {
            None => serde_json::json!({ "rows": rows }),
            Some(p) => serde_json::json!({
                "rows": rows,
                "signature": hex::encode(p.signature),
                "public_key": hex::encode(p.public_key),
            }),
        }
    };
    match properties.as_object() {
        Some(map)
            if !map.contains_key(SEALED_LEDGER_KEY) && !map.contains_key(SEALED_PROPERTIES_KEY) =>
        {
            let mut out = map.clone();
            if !ledger.rows.is_empty() {
                out.insert(SEALED_LEDGER_KEY.to_string(), carrier());
            }
            serde_json::Value::Object(out)
        }
        None if ledger.rows.is_empty() => properties.clone(),
        _ => serde_json::json!({
            SEALED_PROPERTIES_KEY: properties,
            SEALED_LEDGER_KEY: carrier(),
        }),
    }
}

/// The inverse of [`fold_ledger_rows`]: the claim's own properties, and the
/// ledger rows they carried.
///
/// A value under [`SEALED_LEDGER_KEY`] that is not a carrier is left where it
/// is and carries nothing. [`restore_ledger_rows_conn`] then refuses if the
/// claim has a sealed ledger row.
#[must_use]
pub fn split_ledger_rows(properties: &serde_json::Value) -> (serde_json::Value, CarriedLedger) {
    let carried = properties.get(SEALED_LEDGER_KEY).and_then(|carrier| {
        let rows = carrier
            .get("rows")?
            .as_array()?
            .iter()
            .map(parse_ledger_row)
            .collect::<Option<Vec<_>>>()?;
        Some(CarriedLedger {
            rows,
            proof: parse_proof(carrier),
        })
    });
    let (Some(carried), Some(map)) = (carried, properties.as_object()) else {
        return (properties.clone(), CarriedLedger::default());
    };
    let own = match map.get(SEALED_PROPERTIES_KEY) {
        Some(own) => own.clone(),
        None => {
            let mut own = map.clone();
            own.remove(SEALED_LEDGER_KEY);
            serde_json::Value::Object(own)
        }
    };
    (own, carried)
}

fn parse_proof(carrier: &serde_json::Value) -> Option<LedgerProof> {
    let bytes = |key: &str| hex::decode(carrier.get(key)?.as_str()?).ok();
    Some(LedgerProof {
        signature: bytes("signature")?.try_into().ok()?,
        public_key: bytes("public_key")?.try_into().ok()?,
    })
}

fn parse_ledger_row(value: &serde_json::Value) -> Option<LedgerRow> {
    let payload = match value.get("payload")? {
        serde_json::Value::Null => None,
        serde_json::Value::String(text) => {
            serde_json::from_str::<serde::de::IgnoredAny>(text).ok()?;
            Some(text.clone())
        }
        _ => return None,
    };
    Some(LedgerRow {
        id: value.get("id")?.as_str()?.parse().ok()?,
        payload,
        content_hash: hex::decode(value.get("content_hash")?.as_str()?).ok()?,
    })
}

/// The ledger rows a seal of the claims `$1` covers, as
/// `(claim_id, record_type, record_id, id, patch_payload, content_hash)`. ONE
/// text for the manifest, the commit's re-read and the mutation. A row already
/// in its sealed form is not among them: its values are in the ciphertext of
/// the seal that took it.
fn covered_ledger_rows() -> String {
    format!(
        "SELECT c.id AS claim_id, p.record_type, p.record_id, p.id, p.patch_payload, \
                p.content_hash \
           FROM public.claims c \
           JOIN public.provenance_log p \
             ON p.record_type = 'claim' AND p.record_id = c.id \
            AND p.owner_group_id = c.owner_group_id \
          WHERE c.id = ANY($1) AND p.content_hash <> {SEALED_LEDGER_DIGEST} \
         UNION ALL \
         SELECT c.id, p.record_type, p.record_id, p.id, p.patch_payload, p.content_hash \
           FROM public.claims c \
           JOIN public.evidence e ON e.claim_id = c.id AND {SEAL_EVIDENCE_OWNER_PREDICATE} \
           JOIN public.provenance_log p \
             ON p.record_type = 'evidence' AND p.record_id = e.id \
            AND p.owner_group_id = c.owner_group_id \
          WHERE c.id = ANY($1) AND p.content_hash <> {SEALED_LEDGER_DIGEST}"
    )
}

/// The ledger rows a seal of `claim_ids` covers, with the claim each belongs
/// to, ordered by claim and row id.
///
/// # Errors
///
/// [`DbError`] for a query fault.
pub(crate) async fn ledger_rows_conn(
    conn: &mut PgConnection,
    claim_ids: &[Uuid],
) -> Result<Vec<(Uuid, LedgerRow)>, DbError> {
    let rows: Vec<(Uuid, Uuid, Option<String>, Vec<u8>)> = sqlx::query_as(&format!(
        "SELECT r.claim_id, r.id, r.patch_payload::text, r.content_hash \
           FROM ({}) r ORDER BY r.claim_id, r.id",
        covered_ledger_rows()
    ))
    .bind(claim_ids)
    .fetch_all(&mut *conn)
    .await
    .map_err(|source| DbError::QueryFailed { source })?;
    Ok(rows
        .into_iter()
        .map(|(claim_id, id, payload, content_hash)| {
            (
                claim_id,
                LedgerRow {
                    id,
                    payload,
                    content_hash,
                },
            )
        })
        .collect())
}

/// Why a seal of `claim_ids` could not carry a proof of their ledger rows now,
/// or `None` if it could or they have none. The answer opens with
/// [`NO_SIGNER`]. The seal manifest, the seal, and the first half of a re-seal
/// (which must open nothing the second half cannot seal) all ask it.
///
/// # Errors
///
/// [`DbError`] for a query fault.
pub async fn ledger_proof_refusal_conn(
    conn: &mut PgConnection,
    claim_ids: &[Uuid],
    signer: Option<EdgeSigningKey<'_>>,
) -> Result<Option<String>, DbError> {
    // Every ledger row counts, one in its sealed form included: a re-seal opens
    // it and seals it again.
    let any: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM public.provenance_log p \
                         WHERE p.record_type = 'claim' AND p.record_id = ANY($1)) \
             OR EXISTS (SELECT 1 FROM public.evidence e \
                          JOIN public.provenance_log p \
                            ON p.record_type = 'evidence' AND p.record_id = e.id \
                         WHERE e.claim_id = ANY($1))",
    )
    .bind(claim_ids)
    .fetch_one(&mut *conn)
    .await
    .map_err(|source| DbError::QueryFailed { source })?;
    if !any {
        return Ok(None);
    }
    let Some(k) = signer else {
        return Ok(Some(format!(
            "{NO_SIGNER}: these claims have provenance rows, which a seal signs so that an \
             unseal can prove them, and this server has no signing key \
             (EPIGRAPH_API_SIGNING_KEY_FILE); nothing was changed"
        )));
    };
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT now()")
        .fetch_one(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })?;
    let key = k.signer.public_key();
    let keys = signer_keys_conn(conn, k.signer_id, now).await?;
    if keys.admitted.iter().any(|(admitted, _)| *admitted == key) {
        return Ok(None);
    }
    Ok(Some(format!(
        "{NO_SIGNER}: these claims have provenance rows, which a seal signs so that an unseal \
         can prove them, and this server's signing key is not registered as valid for its agent \
         now, so the unseal would refuse them; nothing was changed"
    )))
}

/// Refuse the ledger rows a client returns for a claim unless the signature
/// they carry is the seal's (see "The proof" in the module doc).
///
/// Call it under the claims' locks and BEFORE the unseal rewrites the claim
/// rows: the signer is read from the sealed row. Only claims sealed for
/// `group_id` that have a ledger row in its sealed form are looked at. One that
/// carries no rows at all is left to [`restore_ledger_rows_conn`].
///
/// # Errors
///
/// [`DbError::Refused`] (state) opening with [`NOT_PROVEN`] or
/// [`UNVERIFIABLE`]; nothing was written. [`DbError`] for a query fault.
pub(crate) async fn verify_carried_conn(
    conn: &mut PgConnection,
    group_id: Uuid,
    carried: &HashMap<Uuid, CarriedLedger>,
) -> Result<(), DbError> {
    let claim_ids: Vec<Uuid> = carried
        .iter()
        .filter(|(_, c)| !c.rows.is_empty())
        .map(|(id, _)| *id)
        .collect();
    let sealed: Vec<(Uuid, Option<Uuid>, DateTime<Utc>)> = sqlx::query_as(&format!(
        "SELECT c.id, \
                COALESCE(c.signer_id, \
                         (SELECT r.previous_signer_id \
                            FROM public.claim_signature_revocations r \
                           WHERE r.claim_id = c.id \
                             AND r.previous_content_hash = c.content_hash \
                           ORDER BY r.revoked_at DESC LIMIT 1)), \
                ce.created_at \
           FROM public.claims c \
           JOIN public.claim_encryption ce ON ce.claim_id = c.id AND ce.group_id = $2 \
          WHERE c.id = ANY($1) \
            AND EXISTS (SELECT 1 FROM ({}) s WHERE s.claim_id = c.id) \
          ORDER BY c.id",
        sealed_ledger_rows()
    ))
    .bind(&claim_ids)
    .bind(group_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(|source| DbError::QueryFailed { source })?;

    let refused = |message: String| DbError::Refused {
        kind: RefusalKind::State,
        message,
    };
    for (claim_id, signer, sealed_at) in sealed {
        let Some(ledger) = carried.get(&claim_id) else {
            continue;
        };
        let not_proven = || {
            refused(format!(
                "{NOT_PROVEN}: the provenance rows returned for claim {claim_id} are not the ones \
                 its seal took: their signature does not verify. An unseal returns the properties \
                 the ciphertext holds, whole; nothing was unsealed"
            ))
        };
        let Some(proof) = &ledger.proof else {
            return Err(not_proven());
        };
        let admitted = match signer {
            None => Vec::new(),
            Some(signer) => {
                signer_keys_conn(&mut *conn, signer, sealed_at)
                    .await?
                    .admitted
            }
        };
        if !admitted.iter().any(|(key, _)| *key == proof.public_key) {
            return Err(refused(format!(
                "{UNVERIFIABLE}: the provenance rows returned for claim {claim_id} are signed with \
                 a key that is not registered as valid, at the time of the seal, for the agent \
                 that signed the sealed claim (a revoked key is valid for no time), so they \
                 cannot be checked; nothing was unsealed"
            )));
        }
        let message = signing_message(
            SignedEntity::SealedLedger,
            &ledger_digest(claim_id, &ledger.rows),
        );
        if !SignatureVerifier::verify(&proof.public_key, &message, &proof.signature)
            .unwrap_or(false)
        {
            return Err(not_proven());
        }
    }
    Ok(())
}

/// The ledger rows of the claims `$1` that are in their sealed form, as
/// `(claim_id, id)`, whichever group holds them now: a claim can change owner
/// while it is sealed, and its ledger rows are restored with it all the same.
fn sealed_ledger_rows() -> String {
    format!(
        "SELECT p.record_id AS claim_id, p.id FROM public.provenance_log p \
          WHERE p.record_type = 'claim' AND p.record_id = ANY($1) \
            AND p.content_hash = {SEALED_LEDGER_DIGEST} \
         UNION ALL \
         SELECT e.claim_id, p.id FROM public.evidence e \
           JOIN public.provenance_log p \
             ON p.record_type = 'evidence' AND p.record_id = e.id \
          WHERE e.claim_id = ANY($1) \
            AND p.content_hash = {SEALED_LEDGER_DIGEST}"
    )
}

/// Put the covered ledger rows of `claim_ids` in their sealed form. Call it
/// after the seal wrote its `claim_encryption` and `evidence_encryption` rows:
/// migration 519 admits the change only for a sealed record. An evidence row
/// the commit did not name has no ciphertext, and its ledger rows are left
/// with it.
///
/// # Errors
///
/// [`DbError`] for a query fault. A `P0001` is the ledger's guard on a
/// database below migration 519.
pub(crate) async fn seal_ledger_rows_conn(
    conn: &mut PgConnection,
    claim_ids: &[Uuid],
) -> Result<(), DbError> {
    sqlx::query(&format!(
        "UPDATE public.provenance_log p \
            SET patch_payload = CASE WHEN p.patch_payload IS NULL THEN NULL \
                                     ELSE {SEALED_LEDGER_PAYLOAD} END, \
                content_hash = {SEALED_LEDGER_DIGEST} \
           FROM ({}) r \
          WHERE p.id = r.id \
            AND (r.record_type = 'claim' \
                 OR EXISTS (SELECT 1 FROM public.evidence_encryption ee \
                             WHERE ee.evidence_id = r.record_id))",
        covered_ledger_rows()
    ))
    .bind(claim_ids)
    .execute(&mut *conn)
    .await
    .map(|_| ())
    .map_err(|source| DbError::QueryFailed { source })
}

/// Restore the ledger rows each claim carried. Call it after
/// [`verify_carried_conn`] accepted them and before the unseal deletes any
/// ciphertext row (migration 519 asks for one).
///
/// A row is restored only through the claim it belongs to, and only out of its
/// sealed form, so what a commit carries can change no other ledger row. Every
/// sealed row of the claims must be restored: once the ciphertext is gone its
/// values are too.
///
/// # Errors
///
/// [`DbError::Conflict`] when a sealed ledger row of one of the claims is not
/// among `carried`; the caller must roll back. [`DbError`] for a query fault.
pub(crate) async fn restore_ledger_rows_conn(
    conn: &mut PgConnection,
    claim_ids: &[Uuid],
    carried: &[(Uuid, LedgerRow)],
) -> Result<(), DbError> {
    let sealed: Vec<Uuid> =
        sqlx::query_scalar(&format!("SELECT s.id FROM ({}) s", sealed_ledger_rows()))
            .bind(claim_ids)
            .fetch_all(&mut *conn)
            .await
            .map_err(|source| DbError::QueryFailed { source })?;
    if sealed.is_empty() {
        return Ok(());
    }

    let ids: Vec<Uuid> = carried.iter().map(|(_, r)| r.id).collect();
    let parents: Vec<Uuid> = carried.iter().map(|(claim, _)| *claim).collect();
    let payloads: Vec<Option<String>> = carried.iter().map(|(_, r)| r.payload.clone()).collect();
    let digests: Vec<Vec<u8>> = carried
        .iter()
        .map(|(_, r)| r.content_hash.clone())
        .collect();
    let restored: HashSet<Uuid> = sqlx::query_scalar::<_, Uuid>(
        r"
        UPDATE public.provenance_log p
           SET patch_payload = t.payload::jsonb,
               content_hash = t.content_hash
          FROM unnest($1::uuid[], $2::uuid[], $3::text[], $4::bytea[])
            AS t(id, claim_id, payload, content_hash)
         WHERE p.id = t.id
           AND p.id = ANY($5)
           AND (p.patch_payload IS NULL) = (t.payload IS NULL)
           AND ((p.record_type = 'claim' AND p.record_id = t.claim_id)
                OR (p.record_type = 'evidence'
                    AND EXISTS (SELECT 1 FROM public.evidence e
                                 WHERE e.id = p.record_id AND e.claim_id = t.claim_id)))
        RETURNING p.id
        ",
    )
    .bind(&ids)
    .bind(&parents)
    .bind(&payloads)
    .bind(&digests)
    .bind(&sealed)
    .fetch_all(&mut *conn)
    .await
    .map_err(|source| DbError::QueryFailed { source })?
    .into_iter()
    .collect();

    let missing = sealed.iter().filter(|id| !restored.contains(id)).count();
    if missing > 0 {
        return Err(DbError::Conflict {
            reason: format!(
                "{missing} sealed provenance rows of these claims are not in the restored \
                 properties; the properties an unseal returns are the ones the seal manifest \
                 served, whole, so nothing was unsealed"
            ),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn row(payload: Option<&str>) -> LedgerRow {
        LedgerRow {
            id: Uuid::from_u128(7),
            payload: payload.map(str::to_string),
            content_hash: vec![9; 32],
        }
    }

    fn carried(rows: &[LedgerRow]) -> CarriedLedger {
        CarriedLedger {
            rows: rows.to_vec(),
            proof: (!rows.is_empty()).then_some(LedgerProof {
                signature: [3; 64],
                public_key: [4; 32],
            }),
        }
    }

    #[test]
    fn a_fold_is_undone_whatever_the_properties_are() {
        let rows = carried(&[
            row(Some(r#"[{"after": 12345678901234567890.123456789}]"#)),
            row(None),
        ]);
        for own in [
            json!({}),
            json!({"k": [1, {"n": null}]}),
            json!([1, 2]),
            json!("text"),
            json!(null),
            // A writer may use the reserved names; they stay the writer's.
            json!({ SEALED_LEDGER_KEY: {"rows": []} }),
            json!({ SEALED_LEDGER_KEY: {"rows": [
                {"id": Uuid::nil(), "payload": null, "content_hash": ""}
            ]}}),
            json!({ SEALED_PROPERTIES_KEY: {"a": 1}, "b": 2 }),
        ] {
            for ledger in [&rows, &CarriedLedger::default()] {
                let served = fold_ledger_rows(&own, ledger);
                assert_eq!(
                    split_ledger_rows(&served),
                    (own.clone(), ledger.clone()),
                    "{own}"
                );
            }
        }
    }

    #[test]
    fn plain_properties_without_ledger_rows_are_served_as_they_are() {
        for own in [json!({"k": 1}), json!([1]), json!(null)] {
            assert_eq!(fold_ledger_rows(&own, &CarriedLedger::default()), own);
        }
    }

    #[test]
    fn a_value_that_is_not_a_carrier_carries_nothing() {
        for value in [
            json!("x"),
            json!([1]),
            json!([{"id": Uuid::nil(), "payload": null, "content_hash": ""}]),
            json!({"rows": 1}),
            json!({"rows": [{"id": "x", "payload": null, "content_hash": ""}]}),
            json!({"rows": [{"id": Uuid::nil(), "payload": "{not json", "content_hash": ""}]}),
            json!({"rows": [{"id": Uuid::nil(), "payload": {}, "content_hash": ""}]}),
            json!({"rows": [{"id": Uuid::nil(), "payload": null, "content_hash": "zz"}]}),
        ] {
            let own = json!({ SEALED_LEDGER_KEY: value });
            assert_eq!(
                split_ledger_rows(&own),
                (own.clone(), CarriedLedger::default())
            );
        }
    }

    /// Each covered value, the row order, the count and the claim are signed.
    #[test]
    fn the_digest_binds_every_value() {
        let claim = Uuid::from_u128(1);
        let base = [row(Some("[1]")), row(None)];
        let mut seen = HashSet::from([ledger_digest(claim, &base)]);
        let mut other_id = base.clone();
        other_id[0].id = Uuid::from_u128(8);
        let mut other_payload = base.clone();
        other_payload[0].payload = Some("[2]".into());
        let mut empty_payload = base.clone();
        empty_payload[1].payload = Some(String::new());
        let mut other_hash = base.clone();
        other_hash[1].content_hash[0] ^= 1;
        let mut swapped = base.clone();
        swapped.reverse();
        for changed in [
            &other_id[..],
            &other_payload,
            &empty_payload,
            &other_hash,
            &swapped,
            &base[..1],
            &[],
        ] {
            assert!(seen.insert(ledger_digest(claim, changed)), "{changed:?}");
        }
        assert!(seen.insert(ledger_digest(Uuid::from_u128(2), &base)));
    }
}
