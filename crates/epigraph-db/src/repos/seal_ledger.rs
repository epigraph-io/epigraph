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

use sqlx::PgConnection;
use uuid::Uuid;

use super::privatization::SEAL_EVIDENCE_OWNER_PREDICATE;
use crate::errors::DbError;

/// The key under which a seal manifest carries a claim's ledger rows inside
/// that claim's `properties`: an array of `{id, payload, content_hash}`, the
/// payload as the JSON text the database printed (or null) and the digest in
/// lowercase hex.
pub const SEALED_LEDGER_KEY: &str = "$sealed_provenance";

/// The key under which the claim's own properties travel when they cannot hold
/// [`SEALED_LEDGER_KEY`] beside their own keys: they are not a JSON object, or
/// they already use one of the two names.
pub const SEALED_PROPERTIES_KEY: &str = "$sealed_properties";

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

/// `properties` as the seal manifest serves it for a claim with the ledger
/// rows `rows`: unchanged when there is nothing to carry and no reserved key
/// to keep apart.
#[must_use]
pub fn fold_ledger_rows(properties: &serde_json::Value, rows: &[LedgerRow]) -> serde_json::Value {
    let carrier = || {
        serde_json::Value::from(
            rows.iter()
                .map(|r| {
                    serde_json::json!({
                        "id": r.id,
                        "payload": r.payload,
                        "content_hash": hex::encode(&r.content_hash),
                    })
                })
                .collect::<Vec<_>>(),
        )
    };
    match properties.as_object() {
        Some(map)
            if !map.contains_key(SEALED_LEDGER_KEY) && !map.contains_key(SEALED_PROPERTIES_KEY) =>
        {
            let mut out = map.clone();
            if !rows.is_empty() {
                out.insert(SEALED_LEDGER_KEY.to_string(), carrier());
            }
            serde_json::Value::Object(out)
        }
        None if rows.is_empty() => properties.clone(),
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
pub fn split_ledger_rows(properties: &serde_json::Value) -> (serde_json::Value, Vec<LedgerRow>) {
    let rows = properties.get(SEALED_LEDGER_KEY).and_then(|carrier| {
        carrier
            .as_array()?
            .iter()
            .map(parse_ledger_row)
            .collect::<Option<Vec<_>>>()
    });
    let (Some(rows), Some(map)) = (rows, properties.as_object()) else {
        return (properties.clone(), Vec::new());
    };
    let own = match map.get(SEALED_PROPERTIES_KEY) {
        Some(own) => own.clone(),
        None => {
            let mut own = map.clone();
            own.remove(SEALED_LEDGER_KEY);
            serde_json::Value::Object(own)
        }
    };
    (own, rows)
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
/// text for the manifest, the commit's re-read and the mutation.
fn covered_ledger_rows() -> String {
    format!(
        "SELECT c.id AS claim_id, p.record_type, p.record_id, p.id, p.patch_payload, \
                p.content_hash \
           FROM public.claims c \
           JOIN public.provenance_log p \
             ON p.record_type = 'claim' AND p.record_id = c.id \
            AND p.owner_group_id = c.owner_group_id \
          WHERE c.id = ANY($1) \
         UNION ALL \
         SELECT c.id, p.record_type, p.record_id, p.id, p.patch_payload, p.content_hash \
           FROM public.claims c \
           JOIN public.evidence e ON e.claim_id = c.id AND {SEAL_EVIDENCE_OWNER_PREDICATE} \
           JOIN public.provenance_log p \
             ON p.record_type = 'evidence' AND p.record_id = e.id \
            AND p.owner_group_id = c.owner_group_id \
          WHERE c.id = ANY($1)"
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

/// Restore the ledger rows each claim carried. Call it before the unseal
/// deletes any ciphertext row (migration 519 asks for one).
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
    // Whichever group holds the row now: a claim can change owner while it is
    // sealed, and its ledger rows are restored with it all the same.
    let sealed: Vec<Uuid> = sqlx::query_scalar(&format!(
        "SELECT p.id FROM public.provenance_log p \
          WHERE p.record_type = 'claim' AND p.record_id = ANY($1) \
            AND p.content_hash = {SEALED_LEDGER_DIGEST} \
         UNION ALL \
         SELECT p.id FROM public.evidence e \
           JOIN public.provenance_log p \
             ON p.record_type = 'evidence' AND p.record_id = e.id \
          WHERE e.claim_id = ANY($1) \
            AND p.content_hash = {SEALED_LEDGER_DIGEST}"
    ))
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
    let restored: std::collections::HashSet<Uuid> = sqlx::query_scalar::<_, Uuid>(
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

    #[test]
    fn a_fold_is_undone_whatever_the_properties_are() {
        let rows = [
            row(Some(r#"[{"after": 12345678901234567890.123456789}]"#)),
            row(None),
        ];
        for own in [
            json!({}),
            json!({"k": [1, {"n": null}]}),
            json!([1, 2]),
            json!("text"),
            json!(null),
            // A writer may use the reserved names; they stay the writer's.
            json!({ SEALED_LEDGER_KEY: [] }),
            json!({ SEALED_LEDGER_KEY: [{"id": Uuid::nil(), "payload": null, "content_hash": ""}] }),
            json!({ SEALED_PROPERTIES_KEY: {"a": 1}, "b": 2 }),
        ] {
            for carried in [&rows[..], &[]] {
                let served = fold_ledger_rows(&own, carried);
                assert_eq!(
                    split_ledger_rows(&served),
                    (own.clone(), carried.to_vec()),
                    "{own}"
                );
            }
        }
    }

    #[test]
    fn plain_properties_without_ledger_rows_are_served_as_they_are() {
        for own in [json!({"k": 1}), json!([1]), json!(null)] {
            assert_eq!(fold_ledger_rows(&own, &[]), own);
        }
    }

    #[test]
    fn a_value_that_is_not_a_carrier_carries_nothing() {
        for value in [
            json!("x"),
            json!([1]),
            json!([{"id": "x", "payload": null, "content_hash": ""}]),
            json!([{"id": Uuid::nil(), "payload": "{not json", "content_hash": ""}]),
            json!([{"id": Uuid::nil(), "payload": {}, "content_hash": ""}]),
            json!([{"id": Uuid::nil(), "payload": null, "content_hash": "zz"}]),
        ] {
            let own = json!({ SEALED_LEDGER_KEY: value });
            assert_eq!(split_ledger_rows(&own), (own.clone(), Vec::new()));
        }
    }
}
