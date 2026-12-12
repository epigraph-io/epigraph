//! The theme selector shared by `get_theme` and theme-scoped `recall`.
//!
//! Here rather than in a front end because the recall core
//! ([`crate::recall`]) resolves it; `epigraph-mcp`'s `tools::themes` wraps it
//! for `get_theme`.

use uuid::Uuid;

use epigraph_db::ClaimThemeRepository;

use crate::errors::{Fault, ServiceError};

fn invalid_params(msg: impl Into<String>) -> ServiceError {
    ServiceError::InvalidParams(msg.into())
}

#[allow(clippy::needless_pass_by_value)] // the `map_err` shape
fn internal_error(e: epigraph_db::DbError) -> ServiceError {
    ServiceError::Fault(Fault::Db(e))
}

/// A theme selector resolved to a concrete row, shared by `get_theme` and
/// theme-scoped `recall`.
#[derive(Debug, Clone)]
pub struct ResolvedTheme {
    pub id: Uuid,
    pub label: String,
    pub member_count: i64,
}

/// Resolve a `theme_id` / `theme_label` selector to exactly one theme.
///
/// `Ok(None)` means "no selector supplied" — the caller decides whether that
/// is legal (it is for `recall`, where the theme filter is optional; it is not
/// for `get_theme`).
///
/// Every other ambiguity is an ERROR, never a silently-dropped filter. That
/// choice mirrors `recall::parse_agent_filter`: a scope filter that fails
/// open widens the result set while the caller believes it is scoped, which is
/// worse than a rejected call. Concretely:
///
/// - a malformed `theme_id` is rejected, not ignored;
/// - a `theme_label` matching nothing is rejected, not treated as "no filter"
///   (that is the difference between an empty answer and the whole corpus);
/// - a `theme_label` matching MORE THAN ONE theme is rejected with all the
///   candidate ids. `claim_themes` has no `UNIQUE(label)` constraint, and the
///   retired k-means tool's additive runs left duplicate `auto-00` rows, so
///   picking the first match would silently scope to one of several distinct
///   themes.
///
/// Only themes the caller can see resolve (backlog 06f5c5b2): a theme is
/// visible when the caller can read at least one of its current members, the
/// rule `list_themes` lists by. An unknown id and a hidden one get the same
/// error, and a label lookup never names a hidden theme's id, neither in the
/// duplicate-label candidates nor in a miss.
///
/// `conn` is the caller's viewer-stamped read (`Ctx::read_as`),
/// and both lookups run on it: each is a claim-derived read, which row
/// security filters.
pub async fn resolve_theme_selector(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    theme_id: Option<&str>,
    theme_label: Option<&str>,
) -> Result<Option<ResolvedTheme>, ServiceError> {
    let id_raw = theme_id.map(str::trim).filter(|s| !s.is_empty());
    let label_raw = theme_label.map(str::trim).filter(|s| !s.is_empty());

    let unmatched_label = |label: &str| {
        invalid_params(format!(
            "no theme has label {label:?}. Call list_themes to see the current themes; \
             an unmatched label is rejected rather than treated as \"no filter\", \
             which would widen the query to the whole corpus."
        ))
    };

    let resolved_id =
        match (id_raw, label_raw) {
            (None, None) => return Ok(None),
            (Some(_), Some(_)) => return Err(invalid_params(
                "pass either theme_id or theme_label, not both: they can name different themes \
                 and there is no defensible precedence between them",
            )),
            (Some(raw), None) => Uuid::parse_str(raw)
                .map_err(|e| invalid_params(format!("invalid theme_id {raw:?}: {e}")))?,
            (None, Some(label)) => {
                let matches = ClaimThemeRepository::find_by_label(&mut *conn, viewer, label)
                    .await
                    .map_err(internal_error)?;
                match matches.len() {
                    0 => return Err(unmatched_label(label)),
                    1 => matches[0],
                    n => {
                        let ids: Vec<String> = matches.iter().map(ToString::to_string).collect();
                        return Err(invalid_params(format!(
                        "label {label:?} matches {n} distinct themes ({}). claim_themes has no \
                         UNIQUE(label) constraint, so pass one of these as theme_id instead.",
                        ids.join(", ")
                    )));
                    }
                }
            }
        };

    // `None` here means unknown or hidden, indistinguishably. On the label
    // path it can only be a member retired between the two statements; the
    // answer is still the label miss, so no id reaches the caller.
    let summary = ClaimThemeRepository::get_summary(&mut *conn, viewer, resolved_id)
        .await
        .map_err(internal_error)?
        .ok_or_else(|| match label_raw {
            Some(label) => unmatched_label(label),
            None => invalid_params(format!("no theme with id {resolved_id}")),
        })?;

    Ok(Some(ResolvedTheme {
        id: summary.id,
        label: summary.label,
        member_count: summary.member_count,
    }))
}
