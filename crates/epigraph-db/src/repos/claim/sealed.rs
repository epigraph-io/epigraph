//! A sealed claim is not edited in place.
//!
//! A seal moves a claim's content, labels and properties into its ciphertext
//! and leaves the row a fixed body, no labels and no properties. While it is
//! sealed those three columns change only through the seal's own acts (seal,
//! rotate, unseal): an unseal puts back what the ciphertext holds, so an edit
//! made in between would be lost, and the edit's own words would stand beside
//! a sealed claim. Every writer of the three columns therefore refuses a
//! sealed claim with [`CLAIM_SEALED`] and writes nothing.
//!
//! # A seal that races the edit
//!
//! A seal locks the claim's row and rewrites its body in the transaction that
//! stores the ciphertext (`PrivatizationRepository::seal_claims_conn`). The
//! writers here either carry [`not_sealed_sql`] in the `WHERE` of the `UPDATE`
//! itself, which PostgreSQL re-evaluates against the row's newest version once
//! it holds the row's lock, or ask [`refuse_sealed_edit_conn`] while they hold
//! that lock. An edit that waited for a seal is refused by it; a seal that
//! waited for an edit covers what the edit wrote.

use super::*;

/// The code a refused in-place edit of a sealed claim opens its message with:
/// HTTP `409` with `details.code`, MCP `INVALID_REQUEST` with `data.code`.
pub const CLAIM_SEALED: &str = "claim_sealed";

/// [`CLAIM_SEALED`] when `message` is that refusal's, for the transports to put
/// in the body's `code`.
#[must_use]
pub fn claim_sealed_code(message: &str) -> Option<&'static str> {
    message
        .strip_prefix(CLAIM_SEALED)
        .is_some_and(|rest| rest.starts_with(':'))
        .then_some(CLAIM_SEALED)
}

/// SQL: the row `alias` of `claims` is not sealed.
///
/// Both marks are read, as `refuse_sealed_predecessor` reads them. The body is
/// the one that decides a race: `alias.content` is the locked row's newest
/// version, while the subquery keeps the statement's snapshot. It is also the
/// one a writer outside the sealing group sees, from whom row security hides
/// the ciphertext row.
#[must_use]
pub fn not_sealed_sql(alias: &str) -> String {
    format!(
        "({alias}.content <> '[sealed:x' || replace({alias}.id::text, '-', '') || ']' \
          AND NOT EXISTS (SELECT 1 FROM claim_encryption sealed_ce \
                           WHERE sealed_ce.claim_id = {alias}.id))"
    )
}

/// Refuse to edit `claim` in place when it is sealed. `Ok` for a claim that is
/// not, and for one this session cannot read, which the caller answers as
/// missing.
///
/// Its own statement, so it sees a seal that committed while the caller waited
/// for the row: call it holding the claim's row lock, or after an `UPDATE`
/// carrying [`not_sealed_sql`] matched nothing. A caller that wrote before
/// asking must drop its transaction on the refusal.
///
/// # Errors
/// `DbError::Refused` of kind `State`, its message opening with
/// [`CLAIM_SEALED`]; `DbError::QueryFailed` when the read fails.
pub async fn refuse_sealed_edit_conn(
    conn: &mut sqlx::PgConnection,
    claim: Uuid,
) -> Result<(), DbError> {
    let sealed: Option<(bool, bool)> = sqlx::query_as(
        r#"-- VISIBILITY-EXEMPT: WRITE path. Guards (or explains) the mutation of this row on the caller's own transaction; not a disclosure to a caller.
        SELECT c.content = $2,
               EXISTS (SELECT 1 FROM claim_encryption e WHERE e.claim_id = c.id)
          FROM claims c WHERE c.id = $1"#,
    )
    .bind(claim)
    .bind(crate::repos::privatization::seal_content_sentinel(claim))
    .fetch_optional(&mut *conn)
    .await?;
    // "Unseal it first" only where the ciphertext is seen, as
    // `refuse_sealed_predecessor` says it.
    let advice = match sealed {
        Some((_, true)) => "; unseal it first",
        Some((true, false)) => "",
        Some((false, false)) | None => return Ok(()),
    };
    Err(DbError::Refused {
        kind: crate::RefusalKind::State,
        message: format!(
            "{CLAIM_SEALED}: claim {claim} is sealed, and a sealed claim is not edited in \
             place{advice}"
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_code_is_read_only_from_the_start_of_the_refusal() {
        assert_eq!(
            claim_sealed_code("claim_sealed: claim x is sealed"),
            Some(CLAIM_SEALED)
        );
        for other in [
            "claim_sealed",
            "SEAL01: claim_sealed: x",
            "claim_sealed_x: y",
            "",
        ] {
            assert_eq!(claim_sealed_code(other), None, "{other}");
        }
    }

    /// The SQL fragment and the Rust sentinel name one body.
    #[test]
    fn the_fragment_spells_the_seals_body() {
        let id = Uuid::nil();
        let body = crate::repos::privatization::seal_content_sentinel(id);
        assert_eq!(body, format!("[sealed:x{}]", id.simple()));
        assert!(not_sealed_sql("c")
            .contains("c.content <> '[sealed:x' || replace(c.id::text, '-', '') || ']'"));
    }
}
