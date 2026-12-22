//! The portability marker of a hierarchical workflow generation (backlog
//! 893cb6d6).
//!
//! An agent harness outside the host product needs to find only the workflows
//! it can run: one whose steps name no agent-container path, chat tool or
//! host-only tool. The `workflows` table has no labels, so the marker lives in
//! the row's `metadata` under [`PORTABILITY_KEY`]:
//!
//! * `"portable"`: the owning team says the generation runs in any harness;
//! * `"host:<name>"`: it needs host `<name>`;
//! * absent (or any other value): UNMARKED, treated as host-bound. Nothing is
//!   portable until its owning team says so.
//!
//! The marker is bound to the PLAN it was set on, not only to the row. A
//! generation's plan can change in place after it is marked: `add_step` and
//! `delete_step` edit the head generation's `executes` edges, and a
//! supersede, dedup or merge cascade can re-point one onto another claim. The
//! editor need not be able to clear the marker (237's UPDATE policy is
//! owner-scoped), so clearing on edit cannot keep it true. Instead
//! `set_workflow_portability` stores, beside the marker, the `wfd1` digest of
//! the frozen plan it marked ([`PORTABILITY_DIGEST_KEY`]), and refuses to mark
//! a plan that has no digest. `start_workflow_run`, which locks a plan, counts
//! the marker only while that digest equals the digest of the plan it locks
//! ([`StoredPortability::effective`]); otherwise the generation is unmarked
//! (host-bound) until its owning team marks it again. A marker stored without
//! a digest is therefore unmarked for a run.
//!
//! Only `set_workflow_portability` writes the two keys. An ingest drops both
//! from the metadata its caller supplies
//! (`epigraph-ingest-executor/src/workflow.rs::workflow_row_metadata`): the
//! digest is computable from an extraction, so a supplied pair would count for
//! a run with no authority check and no audit row. Nothing copies a parent's
//! marker either, so a lineage's next generation is host-bound until it is
//! marked itself.
//!
//! The finders (`find_workflow`, `find_workflow_hierarchical`,
//! `list_workflows`) test the stored marker text alone, with the same rule in
//! SQL through [`portability_predicate`] and in Rust through
//! [`PortabilityFilter::admits`], so a filtered page and a filtered row agree.
//! SQL cannot compute `wfd1`, so a finder can list a generation whose plan
//! changed after it was marked; `start_workflow_run` is the check that
//! decides what a harness runs.

/// The `workflows.metadata` key the marker is stored under.
pub const PORTABILITY_KEY: &str = "portability";

/// The `workflows.metadata` key the `wfd1` digest of the marked plan is
/// stored under, beside [`PORTABILITY_KEY`].
pub const PORTABILITY_DIGEST_KEY: &str = "portability_wfd1";

/// The stored value of a portable generation.
pub const PORTABLE: &str = "portable";

/// The filter value that asks for every generation NOT marked portable
/// (unmarked rows included). Never stored.
pub const HOST_BOUND: &str = "host-bound";

const HOST_PREFIX: &str = "host:";
const MAX_HOST_NAME: usize = 64;

/// A host name in `host:<name>`: 1 to 64 lowercase ASCII letters, digits,
/// `.`, `_` or `-`, starting with a letter or digit.
fn valid_host_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_HOST_NAME
        && name
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && name.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'_' || b == b'-'
        })
}

/// A marker the owning team may STORE on a generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortabilityMarker {
    /// `"portable"`.
    Portable,
    /// `"host:<name>"`.
    Host(String),
}

impl PortabilityMarker {
    /// Parse a marker to store.
    ///
    /// # Errors
    /// A message naming the accepted forms for anything else (`host-bound`
    /// included: that is a filter, and clearing the marker is how a
    /// generation becomes host-bound again).
    pub fn parse(value: &str) -> Result<Self, String> {
        let v = value.trim();
        if v == PORTABLE {
            return Ok(Self::Portable);
        }
        if let Some(name) = v.strip_prefix(HOST_PREFIX) {
            if valid_host_name(name) {
                return Ok(Self::Host(name.to_string()));
            }
        }
        Err(format!(
            "portability {value:?} is not a marker: use \"{PORTABLE}\" or \"{HOST_PREFIX}<name>\" \
             (<name>: 1-{MAX_HOST_NAME} lowercase letters, digits, '.', '_' or '-'), or null to \
             clear it"
        ))
    }

    /// The stored text.
    #[must_use]
    pub fn as_stored(&self) -> String {
        match self {
            Self::Portable => PORTABLE.to_string(),
            Self::Host(name) => format!("{HOST_PREFIX}{name}"),
        }
    }

    /// The marker `metadata` carries, if it carries a well-formed one. An
    /// absent key, a non-object `metadata` or a malformed value is `None`:
    /// unmarked, host-bound.
    #[must_use]
    pub fn of_metadata(metadata: &serde_json::Value) -> Option<Self> {
        Self::of_stored(metadata.get(PORTABILITY_KEY)?.as_str())
    }

    /// The marker a stored text is, if it is a well-formed one.
    #[must_use]
    pub fn of_stored(stored: Option<&str>) -> Option<Self> {
        let stored = stored?;
        // `parse` trims; a stored value counts only when it is exact, as
        // `portability_predicate` compares it.
        Self::parse(stored).ok().filter(|m| m.as_stored() == stored)
    }

    /// The marker as a response field: its stored text, or JSON null when
    /// unmarked (host-bound).
    #[must_use]
    pub fn response_value(marker: Option<&Self>) -> serde_json::Value {
        marker.map_or(serde_json::Value::Null, |m| {
            serde_json::Value::String(m.as_stored())
        })
    }
}

/// A row's stored marker text and the `wfd1` digest of the plan it was set
/// on, as `workflows.metadata` carries them (either may be absent).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StoredPortability {
    /// `metadata->>'portability'`.
    pub marker: Option<String>,
    /// `metadata->>'portability_wfd1'`.
    pub digest: Option<String>,
}

impl StoredPortability {
    /// The marker text that counts for a run of the plan whose `wfd1` is
    /// `plan_digest`: the stored marker only while a digest was stored with
    /// it and equals `plan_digest`. A plan changed since it was marked, a plan
    /// with no digest, and a marker stored without one are all unmarked
    /// (`None`, host-bound).
    #[must_use]
    pub fn effective(&self, plan_digest: Option<&str>) -> Option<&str> {
        match (self.digest.as_deref(), plan_digest) {
            (Some(stored), Some(plan)) if stored == plan => self.marker.as_deref(),
            _ => None,
        }
    }

    /// A well-formed stored marker whose plan digest does not match
    /// `plan_digest`: marked, but not for this plan.
    #[must_use]
    pub fn is_stale(&self, plan_digest: Option<&str>) -> bool {
        PortabilityMarker::of_stored(self.marker.as_deref()).is_some()
            && self.effective(plan_digest).is_none()
    }
}

/// What a reader may ASK for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortabilityFilter {
    /// Only generations stored as `"portable"`.
    Portable,
    /// Every generation NOT stored as `"portable"`, unmarked ones included.
    HostBound,
    /// Only generations stored as exactly `"host:<name>"`.
    Host(String),
}

impl PortabilityFilter {
    /// Parse a filter value: `"portable"`, `"host-bound"` or `"host:<name>"`.
    ///
    /// # Errors
    /// A message naming the accepted forms.
    pub fn parse(value: &str) -> Result<Self, String> {
        let v = value.trim();
        if v == HOST_BOUND {
            return Ok(Self::HostBound);
        }
        match PortabilityMarker::parse(v) {
            Ok(PortabilityMarker::Portable) => Ok(Self::Portable),
            Ok(PortabilityMarker::Host(name)) => Ok(Self::Host(name)),
            Err(_) => Err(format!(
                "portability filter {value:?} is not one of \"{PORTABLE}\", \"{HOST_BOUND}\" \
                 (every workflow not marked portable, unmarked ones included) or \
                 \"{HOST_PREFIX}<name>\""
            )),
        }
    }

    /// Parse an optional filter; a missing or blank value is no filter.
    ///
    /// # Errors
    /// As [`Self::parse`].
    pub fn parse_opt(value: Option<&str>) -> Result<Option<Self>, String> {
        match value.map(str::trim) {
            None | Some("") => Ok(None),
            Some(v) => Self::parse(v).map(Some),
        }
    }

    /// The text [`portability_predicate`]'s parameter takes.
    #[must_use]
    pub fn as_sql_arg(&self) -> String {
        match self {
            Self::Portable => PORTABLE.to_string(),
            Self::HostBound => HOST_BOUND.to_string(),
            Self::Host(name) => format!("{HOST_PREFIX}{name}"),
        }
    }

    /// Whether a generation with this `metadata` passes the filter: the Rust
    /// twin of [`portability_predicate`] (exact match on the stored text).
    #[must_use]
    pub fn admits(&self, metadata: &serde_json::Value) -> bool {
        self.admits_stored(
            metadata
                .get(PORTABILITY_KEY)
                .and_then(serde_json::Value::as_str),
        )
    }

    /// [`Self::admits`] over the stored marker text (`None`: unmarked).
    #[must_use]
    pub fn admits_stored(&self, stored: Option<&str>) -> bool {
        match self {
            Self::HostBound => stored != Some(PORTABLE),
            other => stored == Some(other.as_sql_arg().as_str()),
        }
    }

    /// Whether a FLAT workflow claim passes: it has no `workflows` row and so
    /// no marker, which is host-bound.
    #[must_use]
    pub fn admits_flat(&self) -> bool {
        matches!(self, Self::HostBound)
    }
}

/// The optional filter as the bind value of [`portability_predicate`].
#[must_use]
pub fn sql_arg(filter: Option<&PortabilityFilter>) -> Option<String> {
    filter.map(PortabilityFilter::as_sql_arg)
}

/// The SQL twin of [`PortabilityFilter::admits`] over `<alias>.metadata`, for
/// a `text` parameter `$<param>` bound to [`sql_arg`]: NULL admits every row,
/// `'host-bound'` every row not stored as `'portable'`, anything else the rows
/// stored as exactly that text. `->>` on a `metadata` that is not an object is
/// NULL, so such a row is unmarked.
#[must_use]
pub fn portability_predicate(alias: &str, param: usize) -> String {
    format!(
        "(${param}::text IS NULL OR CASE WHEN ${param}::text = '{HOST_BOUND}' \
             THEN ({alias}.metadata->>'{PORTABILITY_KEY}') IS DISTINCT FROM '{PORTABLE}' \
             ELSE ({alias}.metadata->>'{PORTABILITY_KEY}') IS NOT DISTINCT FROM ${param}::text END)"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn markers_parse_and_round_trip() {
        assert_eq!(
            PortabilityMarker::parse("portable"),
            Ok(PortabilityMarker::Portable)
        );
        assert_eq!(
            PortabilityMarker::parse("host:my-host.v2").map(|m| m.as_stored()),
            Ok("host:my-host.v2".to_string())
        );
        for bad in [
            "",
            "Portable",
            "host-bound",
            "host:",
            "host:Upper",
            "host:-x",
            "host:a b",
            "anything",
        ] {
            assert!(PortabilityMarker::parse(bad).is_err(), "{bad:?}");
        }
        let long = format!("host:{}", "a".repeat(65));
        assert!(PortabilityMarker::parse(&long).is_err());
    }

    #[test]
    fn filters_parse() {
        assert_eq!(
            PortabilityFilter::parse("host-bound"),
            Ok(PortabilityFilter::HostBound)
        );
        assert_eq!(
            PortabilityFilter::parse("portable"),
            Ok(PortabilityFilter::Portable)
        );
        assert_eq!(
            PortabilityFilter::parse("host:x"),
            Ok(PortabilityFilter::Host("x".into()))
        );
        assert!(PortabilityFilter::parse("host").is_err());
        assert_eq!(PortabilityFilter::parse_opt(Some("  ")), Ok(None));
        assert_eq!(PortabilityFilter::parse_opt(None), Ok(None));
    }

    #[test]
    fn a_marker_counts_only_for_the_plan_it_was_set_on() {
        let marked = StoredPortability {
            marker: Some("portable".into()),
            digest: Some("wfd1:aa".into()),
        };
        assert_eq!(marked.effective(Some("wfd1:aa")), Some("portable"));
        assert!(!marked.is_stale(Some("wfd1:aa")));
        for other in [Some("wfd1:bb"), None] {
            assert_eq!(marked.effective(other), None, "{other:?}");
            assert!(marked.is_stale(other), "{other:?}");
        }
        let undigested = StoredPortability {
            marker: Some("portable".into()),
            digest: None,
        };
        assert_eq!(undigested.effective(Some("wfd1:aa")), None);
        assert!(undigested.is_stale(Some("wfd1:aa")));
        let unmarked = StoredPortability::default();
        assert_eq!(unmarked.effective(Some("wfd1:aa")), None);
        assert!(!unmarked.is_stale(Some("wfd1:aa")));
    }

    #[test]
    fn unmarked_and_malformed_rows_are_host_bound() {
        let portable = json!({ "portability": "portable" });
        let host = json!({ "portability": "host:x" });
        let unmarked = json!({ "use_count": 3 });
        let malformed = json!({ "portability": "PORTABLE" });
        let padded = json!({ "portability": " portable" });
        let not_object = json!(null);
        let p = PortabilityFilter::Portable;
        let hb = PortabilityFilter::HostBound;
        let hx = PortabilityFilter::Host("x".into());
        assert!(p.admits(&portable));
        for m in [&host, &unmarked, &malformed, &padded, &not_object] {
            assert!(!p.admits(m), "{m}");
            assert!(hb.admits(m), "{m}");
        }
        assert!(!hb.admits(&portable));
        assert!(hx.admits(&host));
        assert!(!hx.admits(&portable) && !hx.admits(&unmarked));
        assert!(hb.admits_flat() && !p.admits_flat() && !hx.admits_flat());
        assert_eq!(
            PortabilityMarker::of_metadata(&portable),
            Some(PortabilityMarker::Portable)
        );
        for m in [&unmarked, &malformed, &padded, &not_object] {
            assert_eq!(PortabilityMarker::of_metadata(m), None, "{m}");
        }
    }
}
