//! Schema types shared across `document::` and `workflow::` artifact kinds.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// An author with affiliations and roles. Workflows can be authored by humans,
/// LLMs, or external systems — same shape as document authors.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct AuthorEntry {
    pub name: String,
    #[serde(default)]
    pub affiliations: Vec<String>,
    #[serde(default)]
    pub roles: Vec<String>,
    /// The EXISTING agent this author is, by id (a UUID string, e.g. from
    /// MCP `find_agent`). Optional; document ingest only.
    ///
    /// * Given: the author's `authored` edge attaches to exactly that agent.
    ///   Its `asserts` edges onto the document's claims are written only when
    ///   the ingester is that agent or the human operating it; for anyone
    ///   else the authorship is recorded as the ingester's word, pending the
    ///   person's countersignature, with no `asserts` edge. It must exist and
    ///   must not be a registered system identity, a role node, or a system
    ///   agent's legacy key; otherwise the whole ingest is refused before any
    ///   write. `name` is still recorded in the report but does not choose
    ///   the node. A re-ingest with it replaces the name-derived node an
    ///   earlier ingest attached for the same spelling.
    /// * Absent (the default): the author is matched on `orcid` when that is
    ///   given, else it is the author node the document ingest itself created
    ///   for `name` (created when there is none). The ingest NEVER attaches an absent-id author to
    ///   another existing agent that merely shares the name; it reports such
    ///   agents as `candidates` (`status: "ambiguous"`) so the caller can
    ///   re-ingest with an explicit `agent_id`.
    ///
    /// Workflow ingest (MCP `ingest_workflow`, `POST /api/v1/workflows/ingest`)
    /// shares this schema but REFUSES an `agent_id` (invalid params / HTTP
    /// 400): workflow authors are always name-derived.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    /// The author's ORCID iD, as the source states it. Optional; document
    /// ingest only. `0000-0002-1825-0097`, the same without dashes, or the
    /// `https://orcid.org/...` URL; the check digit is verified and an invalid
    /// value refuses the whole ingest.
    ///
    /// Authors are matched on ORCID: entries with one ORCID are one author
    /// node whatever the spelling of `name`, and two ORCIDs are two nodes
    /// whatever the names. Give it only when the source (or the ORCID
    /// registry) states it for this person; never guess it from a name. Not
    /// together with `agent_id`, and not twice in one document. Workflow
    /// ingest refuses it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub orcid: Option<String>,
}

/// Normalised author names that an extractor emits when it could NOT identify
/// an author ("Authors Not Specified", "Unknown", ...). Each one, taken as a
/// name, derives the same deterministic author agent on every paper, so that
/// one fake agent `authored` and `asserts` everything it touches (backlog
/// a55aac45: arXiv:2606.16707 gained an "Authors Not Specified" agent asserting
/// all 269 of its claims). Matched EXACTLY after [`normalize_author_name`],
/// never as a substring, so real names such as "Noneman" survive.
const PLACEHOLDER_AUTHOR_NAMES: &[&str] = &[
    "authors not specified",
    "author not specified",
    "not specified",
    "unspecified",
    "unknown",
    "unknown author",
    "unknown authors",
    "author unknown",
    "authors unknown",
    "anonymous",
    "anonymous author",
    "anonymous authors",
    "anon",
    "no author",
    "no authors",
    "not available",
    "not provided",
    "not listed",
    "not stated",
    // "na" is deliberately absent: it is a real surname (e.g. Korean "Na"), and
    // the placeholder spellings "N/A" and "N.A." are listed.
    "n/a",
    "n.a",
    "none",
    "null",
    "nil",
    "-",
    "tbd",
    "various",
    "various authors",
    "author",
    "authors",
    "et al",
];

/// ASCII-lowercase, spell a plural marker `(s)` as `s` ("Author(s) Not
/// Specified" -> "authors not specified"), strip surrounding brackets, quotes
/// and dots in any order ("[Authors Not Specified]." included), and collapse
/// internal whitespace.
fn normalize_author_name(name: &str) -> String {
    let lowered = name.to_ascii_lowercase().replace("(s)", "s");
    lowered
        .trim_matches(|c: char| "[]()<>\"'.".contains(c) || c.is_whitespace())
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// True when `name` is empty or a known placeholder for "no author identified".
#[must_use]
pub fn is_placeholder_author_name(name: &str) -> bool {
    let normalized = normalize_author_name(name);
    normalized.is_empty() || PLACEHOLDER_AUTHOR_NAMES.contains(&normalized.as_str())
}

impl AuthorEntry {
    /// True when this entry names no real author (empty or a placeholder such
    /// as "Authors Not Specified"). Ingest skips such entries instead of
    /// minting a shared fake author agent.
    #[must_use]
    pub fn is_placeholder(&self) -> bool {
        is_placeholder_author_name(&self.name)
    }
}

/// Parse every `source.authors[].agent_id` of a DOCUMENT, before any write.
///
/// Returns one entry per author, in order: `Some(id)` where the author names
/// an existing agent, `None` where it does not (the name-derived default).
/// Refuses, naming the offending `source.authors[i].agent_id`:
/// * a value that is not a UUID;
/// * an `agent_id` on a placeholder name ("Unknown", ...): the ingest skips
///   placeholder entries, so the id would be dropped without a word;
/// * the same agent on two entries: its edges dedupe on the triple, so one of
///   the two positions would be lost.
///
/// Existence and kind (not a system identity, not a role node) need the
/// database and are checked by the ingest walk.
///
/// # Errors
/// The first offending entry.
pub fn parse_author_agent_ids(authors: &[AuthorEntry]) -> Result<Vec<Option<uuid::Uuid>>, String> {
    let mut out: Vec<Option<uuid::Uuid>> = Vec::with_capacity(authors.len());
    for (i, author) in authors.iter().enumerate() {
        let Some(raw) = author.agent_id.as_deref() else {
            out.push(None);
            continue;
        };
        let id = uuid::Uuid::parse_str(raw.trim()).map_err(|_| {
            format!("source.authors[{i}].agent_id {raw:?}: not a UUID (pass an agent id, e.g. from find_agent)")
        })?;
        if author.is_placeholder() {
            return Err(format!(
                "source.authors[{i}].agent_id {id}: the name {:?} is empty or a placeholder, and \
                 placeholder authors are skipped; give the author's real name with the agent_id",
                author.name
            ));
        }
        if let Some(j) = out.iter().position(|o| *o == Some(id)) {
            return Err(format!(
                "source.authors[{i}].agent_id {id}: the same agent as source.authors[{j}]; \
                 list each author once"
            ));
        }
        out.push(Some(id));
    }
    Ok(out)
}

/// The canonical form (`0000-0002-1825-0097`) of an ORCID iD written as the
/// bare identifier, with or without dashes, with an `orcid:` prefix, or as an
/// `orcid.org` URL; the final `x` may be lower case.
///
/// # Errors
/// Why `raw` is not an ORCID iD: its shape, or its ISO 7064 MOD 11-2 check
/// digit.
pub fn normalize_orcid(raw: &str) -> Result<String, String> {
    const SHAPE: &str = "not an ORCID iD (expected 0000-0002-1825-0097 or \
                         https://orcid.org/0000-0002-1825-0097)";
    let mut rest = raw.trim();
    let strip = |s: &mut &str, prefix: &str| -> bool {
        match s.get(..prefix.len()) {
            Some(head) if head.eq_ignore_ascii_case(prefix) => {
                *s = &s[prefix.len()..];
                true
            }
            _ => false,
        }
    };
    if strip(&mut rest, "orcid:") {
        rest = rest.trim_start();
    }
    let scheme = strip(&mut rest, "https://") || strip(&mut rest, "http://");
    let host = strip(&mut rest, "www.orcid.org/") || strip(&mut rest, "orcid.org/");
    if scheme && !host {
        return Err(SHAPE.to_string());
    }
    if host {
        rest = rest.strip_suffix('/').unwrap_or(rest);
    }
    let compact: String = match rest.len() {
        16 => rest.to_ascii_uppercase(),
        19 if [4, 9, 14].iter().all(|&i| rest.as_bytes()[i] == b'-') => {
            rest.to_ascii_uppercase().replace('-', "")
        }
        _ => return Err(SHAPE.to_string()),
    };
    let bytes = compact.as_bytes();
    if bytes.len() != 16
        || !bytes[..15].iter().all(u8::is_ascii_digit)
        || !(bytes[15].is_ascii_digit() || bytes[15] == b'X')
    {
        return Err(SHAPE.to_string());
    }
    let total = bytes[..15]
        .iter()
        .fold(0_u32, |t, b| (t + u32::from(b - b'0')) * 2 % 11);
    let check = match (12 - total) % 11 {
        10 => b'X',
        d => b'0' + u8::try_from(d).unwrap_or(0),
    };
    if bytes[15] != check {
        return Err("its check digit does not match, so it is mistyped".to_string());
    }
    Ok(format!(
        "{}-{}-{}-{}",
        &compact[..4],
        &compact[4..8],
        &compact[8..12],
        &compact[12..]
    ))
}

/// Parse every `source.authors[].orcid` of a DOCUMENT, before any write: one
/// entry per author, in order, in canonical form.
///
/// Refuses, naming the offending `source.authors[i].orcid`: an invalid ORCID
/// ([`normalize_orcid`]); one on a placeholder name (the ingest skips those
/// entries, so it would be dropped without a word); one beside an `agent_id`
/// (each names the author, and only one can); and one ORCID on two entries (it
/// is one person).
///
/// # Errors
/// The first offending entry.
pub fn parse_author_orcids(authors: &[AuthorEntry]) -> Result<Vec<Option<String>>, String> {
    let mut out: Vec<Option<String>> = Vec::with_capacity(authors.len());
    for (i, author) in authors.iter().enumerate() {
        let Some(raw) = author.orcid.as_deref() else {
            out.push(None);
            continue;
        };
        let orcid = normalize_orcid(raw)
            .map_err(|why| format!("source.authors[{i}].orcid {raw:?}: {why}"))?;
        if author.is_placeholder() {
            return Err(format!(
                "source.authors[{i}].orcid {orcid}: the name {:?} is empty or a placeholder, and \
                 placeholder authors are skipped; give the author's real name with the orcid",
                author.name
            ));
        }
        if author.agent_id.is_some() {
            return Err(format!(
                "source.authors[{i}].orcid {orcid}: the entry also has an agent_id, and each of \
                 the two names the author; give one of them"
            ));
        }
        if let Some(j) = out.iter().position(|o| o.as_deref() == Some(&orcid)) {
            return Err(format!(
                "source.authors[{i}].orcid {orcid}: the same ORCID as source.authors[{j}], so the \
                 same person; list each author once"
            ));
        }
        out.push(Some(orcid));
    }
    Ok(out)
}

/// Refuse a WORKFLOW whose authors carry an `agent_id` or an `orcid`:
/// workflow ingest resolves its authors by name only, and ignoring either
/// would attribute the workflow to a node the caller did not choose.
///
/// # Errors
/// The first author with an `agent_id` or an `orcid`.
pub fn refuse_author_agent_ids(authors: &[AuthorEntry]) -> Result<(), String> {
    for (i, a) in authors.iter().enumerate() {
        for (field, given) in [
            ("agent_id", a.agent_id.is_some()),
            ("orcid", a.orcid.is_some()),
        ] {
            if given {
                return Err(format!(
                    "source.authors[{i}].{field}: workflow ingest resolves authors by name only \
                     and does not accept an {field}; remove it ({field} is for document ingest)"
                ));
            }
        }
    }
    Ok(())
}

/// A relationship between two claims identified by path. Workflow steps can
/// support / contradict / refute each other across phases just like document
/// atoms can across paragraphs.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ClaimRelationship {
    pub source_path: String,
    pub target_path: String,
    pub relationship: String,
    #[serde(default)]
    pub rationale: Option<String>,
    #[serde(default)]
    pub strength: Option<f64>,
}

/// Refuse an extraction whose `relationships` name the lineage relationship
/// `supersedes`, in any spelling (supersede SPEC K12a, ruling R-132).
///
/// Both plan builders copy a relationship verbatim into the plan the walks
/// insert, so without this an ingest would write a `supersedes` edge that
/// retires nothing: that edge is the supersession act's alone. Every ingest
/// entry point calls this BEFORE any write and refuses the whole ingest (it
/// never drops the edge silently). The error names the offending entry and
/// carries the shared refusal
/// (`epigraph_core::edge::relationships::SUPERSEDES_ACT_ONLY`).
///
/// # Errors
/// The first entry whose relationship is `supersedes` in any ASCII case.
pub fn refuse_lineage_relationships(relationships: &[ClaimRelationship]) -> Result<(), String> {
    use epigraph_core::edge::relationships::{is_lineage_relationship, SUPERSEDES_ACT_ONLY};
    match relationships
        .iter()
        .enumerate()
        .find(|(_, r)| is_lineage_relationship(&r.relationship))
    {
        Some((i, r)) => Err(format!(
            "relationships[{i}].relationship {:?}: {SUPERSEDES_ACT_ONLY}",
            r.relationship
        )),
        None => Ok(()),
    }
}

/// Refuse an extraction whose `relationships` name `CORROBORATED`, in any
/// spelling (ownership spec P4).
///
/// `agent -CORROBORATED-> claim` is the record of an agent re-asserting a
/// claim, written only by the re-assertion acts; the plan builders copy a
/// relationship verbatim, so without this an ingest would write one between
/// two claims. Every ingest entry point calls this, beside
/// [`refuse_lineage_relationships`], BEFORE any write and refuses the whole
/// ingest. The error names the offending entry and carries the shared refusal
/// (`epigraph_core::edge::relationships::CORROBORATED_ACT_ONLY`). The evidence
/// relationship `corroborates` is not refused.
///
/// # Errors
/// The first entry whose relationship is `CORROBORATED` in any ASCII case.
pub fn refuse_corroborated_relationships(
    relationships: &[ClaimRelationship],
) -> Result<(), String> {
    use epigraph_core::edge::relationships::{is_act_only_corroborated, CORROBORATED_ACT_ONLY};
    match relationships
        .iter()
        .enumerate()
        .find(|(_, r)| is_act_only_corroborated(&r.relationship))
    {
        Some((i, r)) => Err(format!(
            "relationships[{i}].relationship {:?}: {CORROBORATED_ACT_ONLY}",
            r.relationship
        )),
        None => Ok(()),
    }
}

/// Refuse an extraction whose `relationships` name a relation the registry
/// enforces between other types than claim and claim (backlog 0bd0d926).
///
/// Every relationship here becomes a claim -> claim edge, copied verbatim by
/// the plan builders, and the edge writer refuses such a relation. Every ingest
/// entry point calls this, beside [`refuse_corroborated_relationships`], BEFORE
/// any write, so the caller gets the reason and no detached walk is started.
/// The rule is `epigraph_core::relation_registry::write_refusal`, the edge
/// writer's own: the exact spelling, enforced relations only.
///
/// # Errors
/// The first entry whose relationship may not join two claims.
pub fn refuse_wrong_typed_relationships(relationships: &[ClaimRelationship]) -> Result<(), String> {
    use epigraph_core::relation_registry::write_refusal;
    match relationships.iter().enumerate().find_map(|(i, r)| {
        write_refusal(&r.relationship, "claim", "claim").map(|reason| (i, r, reason))
    }) {
        Some((i, r, reason)) => Err(format!(
            "relationships[{i}].relationship {:?}: {reason}",
            r.relationship
        )),
        None => Ok(()),
    }
}

/// Whether the thesis was derived top-down or bottom-up.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq, JsonSchema)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub enum ThesisDerivation {
    #[default]
    TopDown,
    BottomUp,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rel(relationship: &str) -> ClaimRelationship {
        ClaimRelationship {
            source_path: "sections/0/paragraphs/1".to_string(),
            target_path: "sections/0/paragraphs/0".to_string(),
            relationship: relationship.to_string(),
            rationale: None,
            strength: None,
        }
    }

    #[test]
    fn a_lineage_relationship_is_refused_in_any_spelling_and_named_by_index() {
        for spelling in ["supersedes", "SUPERSEDES", "Supersedes", "sUpErSeDeS"] {
            let err = refuse_lineage_relationships(&[rel("supports"), rel(spelling)])
                .expect_err(spelling);
            assert!(
                err.starts_with(&format!("relationships[1].relationship {spelling:?}:"))
                    && err.contains("written only by the supersession act"),
                "{spelling}: names the entry and the act: {err}"
            );
        }
        // Not the lineage relationship: a different word, a padded spelling
        // (no reader treats it as lineage), and the ordinary relationships.
        refuse_lineage_relationships(&[
            rel("supports"),
            rel("contradicts"),
            rel("refines"),
            rel("superseded"),
            rel("supersedes_by"),
        ])
        .expect("no lineage relationship");
        refuse_lineage_relationships(&[]).expect("no relationships");
    }

    #[test]
    fn a_corroborated_relationship_is_refused_in_any_spelling_and_named_by_index() {
        for spelling in ["CORROBORATED", "Corroborated", "corroborated"] {
            let err = refuse_corroborated_relationships(&[rel("supports"), rel(spelling)])
                .expect_err(spelling);
            assert!(
                err.starts_with(&format!(
                    "relationships[1].relationship {spelling:?}: COR01: "
                )),
                "{spelling}: names the entry and the code: {err}"
            );
        }
        refuse_corroborated_relationships(&[
            rel("corroborates"),
            rel("CORROBORATES"),
            rel("supports"),
            rel("corroborated_by"),
        ])
        .expect("no CORROBORATED relationship");
        refuse_corroborated_relationships(&[]).expect("no relationships");
    }

    #[test]
    fn a_relationship_the_registry_types_otherwise_is_refused_and_named_by_index() {
        for name in [
            "used",
            "based_on",
            "tests_hypothesis",
            "associated_with",
            "OPERATED_BY",
            "MANUFACTURED_BY",
        ] {
            let err = refuse_wrong_typed_relationships(&[rel("supports"), rel(name), rel("used")])
                .expect_err(name);
            assert!(
                err.starts_with(&format!("relationships[1].relationship {name:?}: ")),
                "{name}: names the first such entry: {err}"
            );
        }
        // Belief relations, unregistered names, a report-only relation and
        // another spelling: the edge writer writes them.
        refuse_wrong_typed_relationships(&[
            rel("supports"),
            rel("contradicts"),
            rel("refines"),
            rel("generated"),
            rel("Used"),
            rel("free text"),
        ])
        .expect("no relation enforced between other types");
        refuse_wrong_typed_relationships(&[]).expect("no relationships");
    }

    #[test]
    fn placeholder_author_names_are_rejected_in_any_case_or_padding() {
        // Every PLACEHOLDER_AUTHOR_NAMES entry as a LITERAL (not by iterating the
        // list, which would not notice a deleted entry), each followed by a
        // cased / padded / bracketed variant that must normalise onto it.
        for name in [
            "authors not specified",
            "AUTHORS NOT SPECIFIED",
            "  authors   not\tspecified  ",
            "[Authors Not Specified]",
            "[Authors Not Specified].",
            "Author(s) Not Specified",
            "author not specified",
            "Author Not Specified.",
            "not specified",
            "(Not Specified)",
            "unspecified",
            "UNSPECIFIED",
            "unknown",
            "\"Unknown\"",
            "(unknown)",
            "unknown author",
            "<Unknown Author>",
            "unknown authors",
            "Unknown Author(s)",
            "author unknown",
            "Author Unknown",
            "authors unknown",
            "Author(s) Unknown",
            "anonymous",
            "Anonymous.",
            "anonymous author",
            "'Anonymous Author'",
            "anonymous authors",
            "Anonymous Author(s)",
            "anon",
            " Anon. ",
            "no author",
            "No Author",
            "no authors",
            "No author(s)",
            "not available",
            "Not Available",
            "not provided",
            "Not Provided.",
            "not listed",
            "[Not Listed]",
            "not stated",
            "Not Stated",
            "n/a",
            "N/A",
            "n.a",
            "N.A.",
            " n.a. ",
            "none",
            "None",
            "null",
            "NULL",
            "nil",
            "Nil",
            "-",
            " - ",
            "tbd",
            "TBD",
            "various",
            "Various",
            "various authors",
            "Various Authors",
            "author",
            "Author",
            "authors",
            "Authors",
            "et al",
            "et al.",
            "",
            "   ",
        ] {
            assert!(
                is_placeholder_author_name(name),
                "{name:?} must be treated as a placeholder"
            );
        }
    }

    #[test]
    fn real_author_names_survive_exact_match_only() {
        for name in [
            "Alice Smith",
            "Smith, J.",
            "test",
            "Noneman",
            "Unknownson",
            "Anon Kumar",
            "Nadia Al-Na",
            "Na",
            "NA",
            "Ji-hoon Na",
            "Ann Author",
        ] {
            assert!(
                !is_placeholder_author_name(name),
                "{name:?} is a real name and must not be dropped"
            );
        }
        let entry = AuthorEntry {
            name: "Unknown".to_string(),
            affiliations: vec![],
            roles: vec![],
            agent_id: None,
            orcid: None,
        };
        assert!(entry.is_placeholder());
        let real = AuthorEntry {
            name: "Alice Smith".to_string(),
            ..entry
        };
        assert!(!real.is_placeholder());
    }

    fn author(name: &str, agent_id: Option<&str>) -> AuthorEntry {
        AuthorEntry {
            name: name.to_string(),
            affiliations: vec![],
            roles: vec![],
            agent_id: agent_id.map(str::to_string),
            orcid: None,
        }
    }

    #[test]
    fn author_agent_ids_parse_or_refuse_naming_the_entry() {
        let a = "6f1c1f9e-3a52-4c1b-9d55-0d4b1f7f2a10";
        let b = "0b7d2c6e-9a41-4f7e-8c3a-5e2d1a9b8c70";
        let ids =
            parse_author_agent_ids(&[author("Ada Q", Some(a)), author("Bo R", None)]).expect("ok");
        assert_eq!(ids, vec![Some(uuid::Uuid::parse_str(a).unwrap()), None]);

        let err = parse_author_agent_ids(&[author("Ada Q", None), author("Bo R", Some("nope"))])
            .unwrap_err();
        assert!(err.starts_with("source.authors[1].agent_id"), "{err}");
        assert!(err.contains("not a UUID"), "{err}");

        let err = parse_author_agent_ids(&[author("Unknown", Some(a))]).unwrap_err();
        assert!(err.starts_with("source.authors[0].agent_id"), "{err}");
        assert!(err.contains("placeholder"), "{err}");

        let err = parse_author_agent_ids(&[
            author("Ada Q", Some(a)),
            author("Bo R", Some(b)),
            author("Ada Quinn", Some(&a.to_uppercase())),
        ])
        .unwrap_err();
        assert!(err.starts_with("source.authors[2].agent_id"), "{err}");
        assert!(err.contains("source.authors[0]"), "{err}");
    }

    #[test]
    fn an_absent_agent_id_is_not_serialised_and_old_json_parses() {
        let parsed: AuthorEntry =
            serde_json::from_str(r#"{"name": "Ada Q", "affiliations": [], "roles": []}"#)
                .expect("pre-agent_id JSON parses");
        assert!(parsed.agent_id.is_none());
        let json = serde_json::to_value(&parsed).expect("serialise");
        assert!(json.get("agent_id").is_none(), "{json}");
    }

    #[test]
    fn workflow_authors_refuse_an_agent_id() {
        refuse_author_agent_ids(&[author("Ada Q", None)]).expect("name only is fine");
        let err = refuse_author_agent_ids(&[
            author("Ada Q", None),
            author("Bo R", Some("6f1c1f9e-3a52-4c1b-9d55-0d4b1f7f2a10")),
        ])
        .unwrap_err();
        assert!(err.starts_with("source.authors[1].agent_id"), "{err}");
    }

    fn with_orcid(name: &str, orcid: &str) -> AuthorEntry {
        AuthorEntry {
            orcid: Some(orcid.to_string()),
            ..author(name, None)
        }
    }

    #[test]
    fn an_orcid_normalises_from_every_accepted_form() {
        for raw in [
            "0000-0002-1825-0097",
            " 0000000218250097 ",
            "https://orcid.org/0000-0002-1825-0097",
            "http://www.orcid.org/0000-0002-1825-0097/",
            "ORCID.org/0000-0002-1825-0097",
            "orcid:0000-0002-1825-0097",
            "ORCID: https://orcid.org/0000-0002-1825-0097",
        ] {
            assert_eq!(
                normalize_orcid(raw).as_deref(),
                Ok("0000-0002-1825-0097"),
                "{raw:?}"
            );
        }
        assert_eq!(
            normalize_orcid("0000-0002-1694-233x").as_deref(),
            Ok("0000-0002-1694-233X")
        );
    }

    #[test]
    fn an_invalid_orcid_is_refused_with_its_reason() {
        for raw in [
            "0000-0002-1825-0098",
            "0000-0002-1694-2330",
            "0000-0002-1852-0097",
        ] {
            assert!(
                normalize_orcid(raw).unwrap_err().contains("check digit"),
                "{raw:?}"
            );
        }
        for raw in [
            "",
            "   ",
            "Ada Q",
            "0000-0002-1825-009",
            "0000-0002-1825-00977",
            "00000002-1825-0097-",
            "X000-0002-1825-0097",
            "https://example.org/0000-0002-1825-0097",
            "https://orcid.org.example.org/0000-0002-1825-0097",
            "\u{660}000-0002-1825-009",
            "\u{0660}\u{0660}\u{0660}\u{0660}\u{0660}\u{0660}\u{0660}\u{0660}",
        ] {
            assert!(
                normalize_orcid(raw).unwrap_err().contains("not an ORCID"),
                "{raw:?}"
            );
        }
    }

    #[test]
    fn author_orcids_parse_or_refuse_naming_the_entry() {
        let x = "0000-0002-1825-0097";
        let y = "0000-0002-1694-233X";
        assert_eq!(
            parse_author_orcids(&[
                with_orcid("Ada Q", x),
                author("Bo R", None),
                with_orcid("Ada Q", y)
            ]),
            Ok(vec![Some(x.to_string()), None, Some(y.to_string())])
        );
        let refused = |authors: &[AuthorEntry], at: &str, why: &str| {
            let err = parse_author_orcids(authors).unwrap_err();
            assert!(err.starts_with(at) && err.contains(why), "{err}");
        };
        refused(
            &[author("Ada Q", None), with_orcid("Bo R", "nope")],
            "source.authors[1].orcid",
            "not an ORCID",
        );
        refused(
            &[with_orcid("Bo R", "")],
            "source.authors[0].orcid",
            "not an ORCID",
        );
        refused(
            &[with_orcid("Unknown", x)],
            "source.authors[0].orcid",
            "placeholder",
        );
        refused(
            &[
                with_orcid("Ada Q", x),
                with_orcid("A. Quinn", "https://orcid.org/0000000218250097"),
            ],
            "source.authors[1].orcid",
            "source.authors[0]",
        );
        let both = AuthorEntry {
            agent_id: Some("6f1c1f9e-3a52-4c1b-9d55-0d4b1f7f2a10".to_string()),
            ..with_orcid("Ada Q", x)
        };
        refused(&[both], "source.authors[0].orcid", "agent_id");
    }

    #[test]
    fn workflow_authors_refuse_an_orcid() {
        let err = refuse_author_agent_ids(&[
            author("Ada Q", None),
            with_orcid("Bo R", "0000-0002-1825-0097"),
        ])
        .unwrap_err();
        assert!(err.starts_with("source.authors[1].orcid"), "{err}");
    }

    #[test]
    fn an_absent_orcid_is_not_serialised_and_old_json_parses() {
        let parsed: AuthorEntry =
            serde_json::from_str(r#"{"name": "Ada Q"}"#).expect("pre-orcid JSON parses");
        assert!(parsed.orcid.is_none());
        let json = serde_json::to_value(&parsed).expect("serialise");
        assert!(json.get("orcid").is_none(), "{json}");
    }
}
