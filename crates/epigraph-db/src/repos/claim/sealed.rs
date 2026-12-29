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
//!
//! # An act that links a sealed claim
//!
//! A duplicate mark and a retraction change neither of the three columns, so
//! they are admitted. Each records its caller's reason, free text about the
//! claim, beside it in plaintext: when either claim is sealed the act stands,
//! the record says that a reason was given and withheld
//! ([`REASON_WITHHELD_KEY`]), and the answer says so
//! ([`REASON_WITHHELD_NOTICE`]). [`either_sealed_conn`] decides it.
//!
//! A link a caller draws to a sealed claim, or patches, stands too, without the
//! words of its properties ([`withhold_link_words_conn`]).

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
    let Some(advice) = sealed_advice(conn, claim).await? else {
        return Ok(());
    };
    Err(DbError::Refused {
        kind: crate::RefusalKind::State,
        message: format!(
            "{CLAIM_SEALED}: claim {claim} is sealed, and a sealed claim is not edited in \
             place{advice}"
        ),
    })
}

/// Refuse to write a claim that restates the sealed claim `claim` beside it: a
/// `revises` branch or an abstraction retires nothing, but its text is made
/// from the claim's and is stored in plaintext. `Ok` for a claim that is not
/// sealed.
///
/// Call it holding the claim's row lock, as [`refuse_sealed_edit_conn`].
///
/// # Errors
/// `DbError::Refused` of kind `State`, its message opening with
/// [`CLAIM_SEALED`]; `DbError::QueryFailed` when the read fails.
pub(super) async fn refuse_restating_sealed_conn(
    conn: &mut sqlx::PgConnection,
    claim: Uuid,
) -> Result<(), DbError> {
    let Some(advice) = sealed_advice(conn, claim).await? else {
        return Ok(());
    };
    Err(DbError::Refused {
        kind: crate::RefusalKind::State,
        message: format!(
            "{CLAIM_SEALED}: claim {claim} is sealed, and a claim made from it would be stored in \
             plaintext{advice}"
        ),
    })
}

/// `None` when `claim` is not sealed or this session cannot read it, else what
/// a refusal adds: how to go on, where the ciphertext is seen.
async fn sealed_advice(
    conn: &mut sqlx::PgConnection,
    claim: Uuid,
) -> Result<Option<&'static str>, DbError> {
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
    Ok(match sealed {
        Some((_, true)) => Some("; unseal it first"),
        Some((true, false)) => Some(""),
        Some((false, false)) | None => None,
    })
}

/// The key an act's record carries in place of `reason` when a reason was given
/// and not kept; its value is [`CLAIM_SEALED`].
pub const REASON_WITHHELD_KEY: &str = "reason_withheld";

/// What the act's answer says when the reason was not kept.
pub const REASON_WITHHELD_NOTICE: &str =
    "the reason was not kept, because the claim or the one it is linked to is sealed";

/// Whether either of the two claims an act links is sealed, by either mark
/// ([`not_sealed_sql`]).
///
/// Call it inside the act's transaction, after the act has locked the claim it
/// retires. It takes the key-share lock first, on the rows this session may
/// lock and in its own statement: that waits for a seal in flight, which holds
/// them `FOR UPDATE`, and the read that follows sees what it committed.
///
/// # Errors
/// `DbError::QueryFailed` when a statement fails.
pub async fn either_sealed_conn(
    conn: &mut sqlx::PgConnection,
    claims: [Uuid; 2],
) -> Result<bool, DbError> {
    sqlx::query(
        r#"-- VISIBILITY-EXEMPT: WRITE path. Locks the two claims the caller's own act links; no row is returned to a caller.
        SELECT 1 FROM claims WHERE id = ANY($1) ORDER BY id FOR KEY SHARE"#,
    )
    .bind(claims.as_slice())
    .execute(&mut *conn)
    .await?;
    let open = not_sealed_sql("c");
    Ok(sqlx::query_scalar(&format!(
        r#"-- VISIBILITY-EXEMPT: WRITE path. Decides what the caller's own act records; not a disclosure to a caller.
        SELECT EXISTS (SELECT 1 FROM claims c WHERE c.id = ANY($1) AND NOT {open})"#
    ))
    .bind(claims.as_slice())
    .fetch_one(&mut *conn)
    .await?)
}

/// Whether `claim` is sealed, by either mark, asked as [`either_sealed_conn`]
/// asks it: a seal in flight is waited for.
///
/// # Errors
/// `DbError::QueryFailed` when a statement fails.
pub async fn claim_is_sealed_conn(
    conn: &mut sqlx::PgConnection,
    claim: Uuid,
) -> Result<bool, DbError> {
    either_sealed_conn(conn, [claim, claim]).await
}

/// Refuse `principal` a challenge on `claim` when the claim is sealed and the
/// principal cannot open it. A challenge's explanation is about the claim's
/// text, so only someone who can read that text files one.
///
/// Who can open it, as far as this server can tell (it holds no key): a live
/// member, by a membership row of its own, of the group the ciphertext belongs
/// to, whose row carries a key share, or who created the group (the creator
/// made the key and is given no share, `GroupRepository::create_with_admin`).
/// Write authority through an operator or a role binding brings no key. The
/// epoch of the share is not compared. A claim whose body was blanked with no
/// ciphertext beside it is opened by no one.
///
/// Call it before the challenge's INSERT, on its transaction, and drop the
/// transaction on a refusal. A seal in flight is waited for, and the row lock
/// [`claim_is_sealed_conn`] took keeps a new one out until the transaction
/// ends: the policy on `claims` lets a session that may write lock every claim
/// it reads.
///
/// # Errors
/// `DbError::Refused` of kind `State`: its message opens with [`CLAIM_SEALED`]
/// for a sealed claim, and says that the claim changed when this session can no
/// longer read it; `DbError::QueryFailed` when a statement fails.
pub async fn refuse_challenge_of_unopened_conn(
    conn: &mut sqlx::PgConnection,
    claim: Uuid,
    principal: Uuid,
) -> Result<(), DbError> {
    let sealed = claim_is_sealed_conn(conn, claim).await?;
    let (readable, opens): (bool, bool) = sqlx::query_as(
        r#"-- VISIBILITY-EXEMPT: WRITE path. Guards the caller's own challenge of this claim; no row is returned to a caller.
        SELECT EXISTS (SELECT 1 FROM claims c WHERE c.id = $1),
               EXISTS (SELECT 1
                         FROM claim_encryption e
                         JOIN group_memberships m ON m.group_id = e.group_id
                         JOIN groups g ON g.id = e.group_id
                        WHERE e.claim_id = $1
                          AND m.agent_id = $2
                          AND m.revoked_at IS NULL
                          AND (octet_length(m.wrapped_key_share) > 0
                               OR g.created_by_agent_id = m.agent_id))"#,
    )
    .bind(claim)
    .bind(principal)
    .fetch_one(&mut *conn)
    .await?;
    let message = if !readable {
        format!("claim {claim} changed while it was being challenged; nothing was written")
    } else if sealed && !opens {
        format!(
            "{CLAIM_SEALED}: claim {claim} is sealed, and only a member who holds its group's key \
             may challenge it; nothing was written"
        )
    } else {
        return Ok(());
    };
    Err(DbError::Refused {
        kind: crate::RefusalKind::State,
        message,
    })
}

/// The key a link's properties carry when some of them were not kept; its value
/// is [`CLAIM_SEALED`].
pub const PROPERTIES_WITHHELD_KEY: &str = "properties_withheld";

/// What the answer of a tool that does not return the stored link says when
/// some of its properties were not kept.
pub const PROPERTIES_WITHHELD_NOTICE: &str =
    "only listed keys with a number, a boolean or an id were kept, because a claim at an end of \
     this link is sealed";

/// The property keys a caller may set on a link of a sealed claim, each kept
/// only with a value that holds no words ([`holds_no_words`]). A key is itself
/// text of the caller's, so an unlisted one is not kept whatever its value.
pub const SEALED_LINK_PROPERTIES: &[&str] = &[
    "at_step",
    "candidate_id",
    "confidence",
    "level",
    "order",
    "plan_index",
    "position",
    "score",
    "sibling_order",
    "similarity",
    "strength",
    "target_claim_id",
    "weight",
];

fn holds_no_words(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Number(_) | serde_json::Value::Bool(_) => true,
        serde_json::Value::String(s) => Uuid::parse_str(s).is_ok(),
        _ => false,
    }
}

/// Keep of `properties` what a link of a sealed claim may carry, and mark it
/// ([`PROPERTIES_WITHHELD_KEY`]) when anything was dropped. Whether it was.
fn withhold_words(properties: &mut serde_json::Value) -> bool {
    let kept: serde_json::Map<String, serde_json::Value> = properties
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(key, value)| {
            SEALED_LINK_PROPERTIES.contains(&key.as_str()) && holds_no_words(value)
        })
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    if properties
        .as_object()
        .is_some_and(|all| all.len() == kept.len())
    {
        return false;
    }
    let mut kept = serde_json::Value::Object(kept);
    kept[PROPERTIES_WITHHELD_KEY] = CLAIM_SEALED.into();
    *properties = kept;
    true
}

/// Take the caller's words out of the `properties` of a link about to be
/// written between `ends` (each an id and its entity type), when an end is a
/// sealed claim. Whether any were taken. A link itself says nothing of the
/// claim's text, so it is admitted.
///
/// Call it before the write, so that the row, its signature, its event and its
/// ledger entry all carry what is kept. It takes no lock: a seal leaves the
/// properties of the links that are there, so a link that races one stands as
/// a link written just before it does.
///
/// # Errors
/// `DbError::QueryFailed` when the read fails.
pub async fn withhold_link_words_conn(
    conn: &mut sqlx::PgConnection,
    ends: [(Uuid, &str); 2],
    properties: Option<&mut serde_json::Value>,
) -> Result<bool, DbError> {
    let Some(properties) = properties else {
        return Ok(false);
    };
    let claims: Vec<Uuid> = ends
        .into_iter()
        .filter(|(_, entity)| *entity == "claim")
        .map(|(id, _)| id)
        .collect();
    let open = not_sealed_sql("c");
    let sealed: bool = sqlx::query_scalar(&format!(
        r#"-- VISIBILITY-EXEMPT: WRITE path. Decides what the caller's own link records; not a disclosure to a caller.
        SELECT EXISTS (SELECT 1 FROM claims c WHERE c.id = ANY($1) AND NOT {open})"#
    ))
    .bind(&claims)
    .fetch_one(&mut *conn)
    .await?;
    Ok(sealed && withhold_words(properties))
}

/// Take out of a patch's `properties` each `null` for a key of `held`, the keys
/// the link has already: it only takes away what is there. A `null` for any other
/// key stays with the rest, because the key would be new text, and so does one for
/// the mark itself ([`PROPERTIES_WITHHELD_KEY`]), which a patch does not blank.
fn take_blanks(
    properties: &mut serde_json::Value,
    held: &[String],
) -> serde_json::Map<String, serde_json::Value> {
    let Some(all) = properties.as_object_mut() else {
        return serde_json::Map::new();
    };
    let (blanks, rest) = std::mem::take(all).into_iter().partition(|(key, value)| {
        value.is_null() && held.contains(key) && key != PROPERTIES_WITHHELD_KEY
    });
    *all = rest;
    blanks
}

/// [`withhold_link_words_conn`] for the properties a patch merges into the link
/// `edge`, except that a `null` for a key the link has already is kept: with it a
/// patch blanks words that were there before the seal. `Ok(false)` for a link this
/// session cannot read, which the patch answers as missing.
///
/// # Errors
/// `DbError::QueryFailed` when a read fails.
pub async fn withhold_patched_link_words_conn(
    conn: &mut sqlx::PgConnection,
    edge: Uuid,
    properties: Option<&mut serde_json::Value>,
) -> Result<bool, DbError> {
    let Some(properties) = properties else {
        return Ok(false);
    };
    let link: Option<(Uuid, String, Uuid, String, Vec<String>)> = sqlx::query_as(
        r#"-- VISIBILITY-EXEMPT: WRITE path. Reads the ends and the property keys of the link the caller's own patch changes; no row is returned to a caller.
        SELECT source_id, source_type, target_id, target_type,
               ARRAY(SELECT jsonb_object_keys(
                         CASE WHEN jsonb_typeof(properties) = 'object' THEN properties END))
          FROM edges WHERE id = $1"#,
    )
    .bind(edge)
    .fetch_optional(&mut *conn)
    .await?;
    let Some((source, source_type, target, target_type, held)) = link else {
        return Ok(false);
    };
    let blanks = take_blanks(properties, &held);
    let withheld = withhold_link_words_conn(
        conn,
        [(source, &source_type), (target, &target_type)],
        Some(&mut *properties),
    )
    .await?;
    if let Some(kept) = properties.as_object_mut() {
        kept.extend(blanks);
    }
    Ok(withheld)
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

    /// A listed key keeps a number, a boolean and an id; its words, an unlisted
    /// key, a nested value and properties that are no object are not kept.
    #[test]
    fn a_sealed_claims_link_keeps_only_listed_wordless_properties() {
        let id = Uuid::nil().to_string();
        let mut wordless = serde_json::json!({"strength": 0.5, "target_claim_id": id});
        let before = wordless.clone();
        assert!(!withhold_words(&mut wordless));
        assert_eq!(wordless, before);
        let mut empty = serde_json::json!({});
        assert!(!withhold_words(&mut empty));

        let mut mixed = serde_json::json!({
            "strength": 0.5, "weight": "heavy", "note": 1, "score": {"a": 1}, "order": [1],
        });
        assert!(withhold_words(&mut mixed));
        assert_eq!(
            mixed,
            serde_json::json!({"strength": 0.5, "properties_withheld": "claim_sealed"})
        );
        for mut other in [serde_json::json!("words"), serde_json::json!(["words"])] {
            assert!(withhold_words(&mut other));
            assert_eq!(
                other,
                serde_json::json!({"properties_withheld": "claim_sealed"})
            );
        }
    }

    /// A `null` blanks a key the link has; a key it does not have would be new.
    #[test]
    fn a_null_is_kept_only_for_a_key_the_link_has() {
        let held = ["note".to_string(), "words".to_string()];
        let mut patch = serde_json::json!({
            "note": null, "words": "words", "new": null, "strength": 0.5,
        });
        let blanks = take_blanks(&mut patch, &held);
        assert_eq!(
            serde_json::Value::Object(blanks),
            serde_json::json!({ "note": null })
        );
        assert!(withhold_words(&mut patch), "the rest is judged as before");
        assert_eq!(
            patch,
            serde_json::json!({"strength": 0.5, "properties_withheld": "claim_sealed"})
        );
        let held = [PROPERTIES_WITHHELD_KEY.to_string()];
        let mut mark = serde_json::json!({ "properties_withheld": null });
        assert!(take_blanks(&mut mark, &held).is_empty(), "the mark stands");
        let mut no_object = serde_json::json!(["note"]);
        assert!(take_blanks(&mut no_object, &held).is_empty());
        assert_eq!(no_object, serde_json::json!(["note"]));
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
