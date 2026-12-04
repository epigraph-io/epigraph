//! Path-string helpers shared by the document and workflow walkers.
//!
//! `normalize_claim_path` previously lived in `document/builder.rs` and was
//! imported cross-module by `workflow/builder.rs`. It is logic-agnostic to
//! either artifact type, so it belongs here.

/// Convert slash-delimited paths from extraction ("sections/0/paragraphs/1/atoms/2")
/// to the bracket-dot notation used by path_index ("sections[0].paragraphs[1].atoms[2]").
/// Passes through paths that are already in bracket-dot format unchanged.
#[must_use]
pub fn normalize_claim_path(path: &str) -> String {
    if path.contains('[') {
        return path.to_string();
    }
    let parts: Vec<&str> = path.split('/').collect();
    let mut result = String::new();
    let mut i = 0;
    while i < parts.len() {
        if i > 0 {
            result.push('.');
        }
        result.push_str(parts[i]);
        if i + 1 < parts.len() && parts[i + 1].parse::<usize>().is_ok() {
            result.push('[');
            result.push_str(parts[i + 1]);
            result.push(']');
            i += 2;
            continue;
        }
        i += 1;
    }
    result
}

/// One side of an extraction relationship whose path names no node of the
/// plan built from that extraction: [`unresolved_paths`] reports it, and every
/// ingest entry point refuses the extraction on it
/// ([`refuse_unresolved_relationship_paths`]) instead of letting the plan
/// builder skip the relationship.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnresolvedRelationshipPath {
    /// Index of the relationship in the extraction's `relationships`.
    pub index: usize,
    /// `"source_path"` or `"target_path"`.
    pub side: &'static str,
    /// The path as the caller wrote it.
    pub path: String,
    /// The same path in the plan's bracket-dot form ([`normalize_claim_path`]),
    /// the key it was looked up under.
    pub normalized: String,
}

/// Every relationship path in `relationships` that names no key of
/// `path_index` after [`normalize_claim_path`], in relationship order, source
/// before target. `path_index` is the plan builder's own index for the same
/// extraction, so a path is reported exactly when the builder would skip its
/// relationship.
#[must_use]
pub fn unresolved_paths(
    relationships: &[crate::common::schema::ClaimRelationship],
    path_index: &std::collections::HashMap<String, uuid::Uuid>,
) -> Vec<UnresolvedRelationshipPath> {
    let mut out = Vec::new();
    for (index, rel) in relationships.iter().enumerate() {
        for (side, path) in [
            ("source_path", &rel.source_path),
            ("target_path", &rel.target_path),
        ] {
            let normalized = normalize_claim_path(path);
            if !path_index.contains_key(&normalized) {
                out.push(UnresolvedRelationshipPath {
                    index,
                    side,
                    path: path.clone(),
                    normalized,
                });
            }
        }
    }
    out
}

/// How many unresolved paths [`refuse_unresolved_relationship_paths`] names
/// before it summarises the rest as a count.
pub const UNRESOLVED_PATHS_LISTED: usize = 20;

/// The caller-facing refusal for `unresolved` ([`unresolved_paths`]):
/// `Ok(())` when it is empty, else a message naming each entry as
/// `relationships[<i>].<side> "<path as written>"` (the first
/// [`UNRESOLVED_PATHS_LISTED`], then a count of the rest).
///
/// # Errors
/// The message above, whenever `unresolved` is not empty.
pub fn refuse_unresolved_relationship_paths(
    unresolved: &[UnresolvedRelationshipPath],
) -> Result<(), String> {
    if unresolved.is_empty() {
        return Ok(());
    }
    let listed: Vec<String> = unresolved
        .iter()
        .take(UNRESOLVED_PATHS_LISTED)
        .map(|u| format!("relationships[{}].{} {:?}", u.index, u.side, u.path))
        .collect();
    let rest = unresolved.len().saturating_sub(UNRESOLVED_PATHS_LISTED);
    let more = if rest > 0 {
        format!(" (and {rest} more)")
    } else {
        String::new()
    };
    Err(format!(
        "{} relationship path(s) name no node of this extraction, so their edges cannot be \
         written: {}{more}. Indices are zero-based and must point at an existing node \
         (e.g. sections[i].paragraphs[j].atoms[k]); fix the path or remove the relationship. \
         Nothing was written.",
        unresolved.len(),
        listed.join(", ")
    ))
}

#[cfg(test)]
mod unresolved_path_tests {
    use super::*;
    use crate::common::schema::ClaimRelationship;

    fn rel(source: &str, target: &str) -> ClaimRelationship {
        ClaimRelationship {
            source_path: source.to_string(),
            target_path: target.to_string(),
            relationship: "supports".to_string(),
            rationale: None,
            strength: None,
        }
    }

    fn index(keys: &[&str]) -> std::collections::HashMap<String, uuid::Uuid> {
        keys.iter()
            .map(|k| ((*k).to_string(), uuid::Uuid::new_v4()))
            .collect()
    }

    #[test]
    fn every_unresolved_side_is_reported_in_order_and_resolved_ones_are_not() {
        let idx = index(&["sections[0]", "sections[0].paragraphs[0]"]);
        let got = unresolved_paths(
            &[
                rel("sections/0", "sections/0/paragraphs/0"),
                rel("sections/12", "sections[0]"),
                rel("sections[0].paragraphs[0].atoms[6]", "thesis"),
            ],
            &idx,
        );
        let named: Vec<(usize, &str, &str)> = got
            .iter()
            .map(|u| (u.index, u.side, u.normalized.as_str()))
            .collect();
        assert_eq!(
            named,
            vec![
                (1, "source_path", "sections[12]"),
                (2, "source_path", "sections[0].paragraphs[0].atoms[6]"),
                (2, "target_path", "thesis"),
            ]
        );
        assert_eq!(got[0].path, "sections/12", "the caller's spelling is kept");
    }

    #[test]
    fn the_refusal_names_each_path_and_counts_past_the_cap() {
        refuse_unresolved_relationship_paths(&[]).expect("nothing unresolved");

        let many: Vec<UnresolvedRelationshipPath> = (0..UNRESOLVED_PATHS_LISTED + 3)
            .map(|i| UnresolvedRelationshipPath {
                index: i,
                side: "target_path",
                path: format!("sections/{i}"),
                normalized: format!("sections[{i}]"),
            })
            .collect();
        let err = refuse_unresolved_relationship_paths(&many).expect_err("refused");
        assert!(
            err.starts_with(&format!("{} relationship path(s)", many.len())),
            "{err}"
        );
        assert!(
            err.contains("relationships[0].target_path \"sections/0\""),
            "{err}"
        );
        let last_listed = UNRESOLVED_PATHS_LISTED - 1;
        assert!(
            err.contains(&format!("relationships[{last_listed}].target_path")),
            "{err}"
        );
        assert!(
            !err.contains(&format!("relationships[{UNRESOLVED_PATHS_LISTED}].")),
            "{err}"
        );
        assert!(err.contains("(and 3 more)"), "{err}");
    }
}
