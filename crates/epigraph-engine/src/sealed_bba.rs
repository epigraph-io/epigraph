//! A BBA filed on a sealed claim carries no words of the caller's own.
//!
//! A sealed claim takes belief inputs, and a BBA's masses are numbers. Two of
//! its columns are strings a caller chooses, and both are readable beside the
//! claim: `evidence_type`, which keeps a key the calibration does not know, and
//! `locality_tag`, whose vocabulary is otherwise only warned about. On a sealed
//! claim both must come from their fixed lists. A length limit would not do: a
//! short note fits any column.

use epigraph_db::errors::RefusalKind;
use epigraph_db::DbError;
use uuid::Uuid;

use crate::calibration::CalibrationConfig;
use crate::edge_factor::{
    is_known_evidence_type_key, is_known_locality_tag, KNOWN_LOCALITY_TAGS,
    RELATIONSHIP_VOCAB_ALLOWLIST,
};

/// The fields whose value, as it would be STORED, is not on its fixed list. A
/// key only a frame's own weights name is not on it: whoever makes a frame
/// chooses its keys.
fn unlisted(evidence_type: Option<&str>, locality_tag: &str) -> Vec<&'static str> {
    let mut fields = Vec::new();
    if evidence_type
        .is_some_and(|key| !is_known_evidence_type_key(key, CalibrationConfig::cached()))
    {
        fields.push("evidence_type");
    }
    if !is_known_locality_tag(locality_tag) {
        fields.push("locality_tag");
    }
    fields
}

/// Refuse a BBA for `claim` whose stored `evidence_type` or `locality_tag` is
/// not a listed value when the claim is sealed. Any other claim takes it as
/// before, and a listed value costs no query.
///
/// Call it inside the write's transaction, after
/// `MassFunctionRepository::lock_claim_for_refold`, so that a seal in flight is
/// waited for and seen.
///
/// # Errors
/// [`DbError::Refused`] with [`epigraph_db::CLAIM_SEALED`], naming the fields
/// and never their values; `DbError::QueryFailed` when a statement fails.
pub async fn refuse_unlisted_words_on_sealed_claim(
    conn: &mut sqlx::PgConnection,
    claim: Uuid,
    evidence_type: Option<&str>,
    locality_tag: &str,
) -> Result<(), DbError> {
    let fields = unlisted(evidence_type, locality_tag);
    if fields.is_empty() || !epigraph_db::claim_is_sealed_conn(conn, claim).await? {
        return Ok(());
    }
    Err(DbError::Refused {
        kind: RefusalKind::State,
        message: format!(
            "{}: claim {claim} is sealed, and a belief input on a sealed claim carries no \
             readable text: {} must be a listed value, or left out (evidence_type: a key of the \
             calibration's evidence type weights or its aliases, or one of {}; locality_tag: {}); \
             nothing was written",
            epigraph_db::CLAIM_SEALED,
            fields.join(" and "),
            RELATIONSHIP_VOCAB_ALLOWLIST.join(", "),
            KNOWN_LOCALITY_TAGS.join(", "),
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The two documents that tell a caller the list name every fixed word.
    #[test]
    fn the_documents_name_the_fixed_words() {
        let docs = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs");
        for (file, from) in [
            (
                "architecture/mcp-tool-reference.md",
                "on a sealed claim each must be a listed value",
            ),
            (
                "tenancy.md",
                "**A belief input on a sealed claim carries no words of the caller's own.**",
            ),
        ] {
            let text = std::fs::read_to_string(format!("{docs}/{file}")).expect(file);
            let at = text.find(from).unwrap_or_else(|| panic!("{file}: {from}"));
            let rest = &text[at..];
            let end = rest.find("nothing written").or(rest.find("writes nothing"));
            let part = &rest[..end.expect("the end of the rule")];
            for word in RELATIONSHIP_VOCAB_ALLOWLIST
                .iter()
                .chain(KNOWN_LOCALITY_TAGS)
            {
                assert!(part.contains(&format!("`{word}`")), "{file}: {word}");
            }
        }
    }

    #[test]
    fn only_listed_values_pass() {
        assert!(unlisted(None, "unknown").is_empty());
        for tag in KNOWN_LOCALITY_TAGS {
            assert!(unlisted(Some("empirical"), tag).is_empty(), "{tag}");
        }
        for word in RELATIONSHIP_VOCAB_ALLOWLIST {
            assert!(unlisted(Some(word), "cross").is_empty(), "{word}");
        }
        assert_eq!(unlisted(Some("a note"), "cross"), ["evidence_type"]);
        assert_eq!(unlisted(Some("empirical"), "a note"), ["locality_tag"]);
        // `intra...` is discounted by its prefix, and is still no listed value.
        assert_eq!(unlisted(None, "intra a note"), ["locality_tag"]);
        assert_eq!(
            unlisted(Some("a note"), "a note"),
            ["evidence_type", "locality_tag"]
        );
    }
}
