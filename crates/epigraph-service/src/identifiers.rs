//! Identifier resolution, one core for the MCP tools and their REST twins
//! (backlog `16f30831`, K9; backlog `30d8b667` for the claim prefix):
//!
//! | MCP tool | REST twin |
//! |---|---|
//! | `resolve_external_id` | `GET /api/v1/resolve/external?scheme=&id=&limit=` |
//! | `resolve_claim_id_prefix` | `GET /api/v1/resolve/prefix?prefix=&kind=&limit=` |
//!
//! Both read on the caller's viewer-stamped connection. A record the caller
//! cannot read is not a match, so an id or prefix naming only hidden records
//! answers exactly like one naming nothing: the same empty `matches`, never a
//! "forbidden".

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use epigraph_db::{
    id_prefix_bounds, CandidateStateRepository, ClaimIdPrefixMatch, ExternalIdMatch,
    ExternalIdentityRepository, ExternalRef, IdPrefixKind, IdPrefixRepository,
};

use crate::errors::{db_fault, invalid_params, ServiceError};

const DEFAULT_MATCH_LIMIT: i64 = 10;
const MAX_MATCH_LIMIT: i64 = 50;

fn clamp_limit(limit: Option<i64>) -> i64 {
    limit
        .unwrap_or(DEFAULT_MATCH_LIMIT)
        .clamp(1, MAX_MATCH_LIMIT)
}

/// Parameters of `resolve_external_id` and `GET /api/v1/resolve/external`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ResolveExternalIdParams {
    #[schemars(
        description = "The identifier scheme, e.g. doi, orcid, at-uri, accession, remote-epigraph \
                       (case ignored)."
    )]
    pub scheme: String,
    #[schemars(
        description = "The external id within the scheme, matched as written (a doi in any letter case)."
    )]
    pub id: String,
    #[schemars(description = "Most matches to return (default 10, at most 50).")]
    #[serde(default)]
    pub limit: Option<i64>,
}

/// The records an external id names.
#[derive(Debug, Serialize)]
pub struct ExternalIdResolution {
    pub scheme: String,
    pub id: String,
    /// Current holders first (one per owner group), then retired records of
    /// the identity's lineage.
    pub matches: Vec<ExternalIdMatch>,
    /// More than one readable record CURRENTLY holds the identity (in
    /// different owner groups). Retired records of its lineage do not count.
    pub ambiguous: bool,
    /// More matches exist than `limit` returned.
    pub truncated: bool,
}

/// `resolve_external_id`'s core.
///
/// # Errors
/// [`ServiceError::InvalidParams`] for a malformed scheme or id; a database
/// fault otherwise.
pub async fn resolve_external_id_on(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    params: ResolveExternalIdParams,
) -> Result<ExternalIdResolution, ServiceError> {
    let external = ExternalRef::new(&params.scheme, &params.id, None).ok_or_else(|| {
        invalid_params(
            "scheme must be a letter then up to 63 of [a-z0-9+.-], and id 1 to 2048 characters",
        )
    })?;
    let limit = clamp_limit(params.limit);
    let mut rows = ExternalIdentityRepository::resolve(&mut *conn, viewer, &external, limit + 1)
        .await
        .map_err(db_fault)?;
    let truncated = i64::try_from(rows.len()).unwrap_or(i64::MAX) > limit;
    // Current holders sort first, so the limit + 1 rows read hold a second
    // current holder whenever one exists.
    let ambiguous = rows.iter().filter(|m| m.is_current).count() > 1;
    rows.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
    Ok(ExternalIdResolution {
        scheme: external.scheme,
        id: external.id,
        ambiguous,
        truncated,
        matches: rows,
    })
}

/// Parameters of `resolve_claim_id_prefix` and `GET /api/v1/resolve/prefix`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ResolveIdPrefixParams {
    #[schemars(
        description = "The abbreviated id: 8 to 32 hex digits from the start of the uuid \
                       (e.g. 30d8b667, or 30d8b667-0ca4; hyphens and case are ignored). A full \
                       uuid resolves to itself."
    )]
    pub prefix: String,

    #[schemars(
        description = "What the id names: claim (default), edge, paper, evidence, run or analysis."
    )]
    #[serde(default)]
    pub kind: Option<String>,

    #[schemars(description = "Most matches to return (default 10, at most 50).")]
    #[serde(default)]
    pub limit: Option<i64>,
}

#[derive(Debug, Serialize)]
pub struct PrefixMatch {
    pub id: Uuid,
    pub content: String,
    pub content_truncated: bool,
    pub is_current: bool,
    /// `candidate` (waiting for review) or `rejected` (migration 417) on a
    /// claim or an edge; absent on a committed row.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub candidate_state: Option<String>,
}

impl From<ClaimIdPrefixMatch> for PrefixMatch {
    fn from(m: ClaimIdPrefixMatch) -> Self {
        Self {
            id: m.id,
            content: m.content,
            content_truncated: m.content_truncated,
            is_current: m.is_current,
            candidate_state: None,
        }
    }
}

/// The records an id prefix names.
#[derive(Debug, Serialize)]
pub struct PrefixResolution {
    pub prefix: String,
    /// Present for every kind but the claim; a claim lookup keeps the shape
    /// `resolve_claim_id_prefix` has always answered.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<&'static str>,
    pub matches: Vec<PrefixMatch>,
    /// More than one readable record carries the prefix.
    pub ambiguous: bool,
    /// More matches exist than `limit` returned.
    pub truncated: bool,
}

/// `resolve_claim_id_prefix`'s core, for every kind [`IdPrefixKind`] names.
///
/// # Errors
/// [`ServiceError::InvalidParams`] for a malformed prefix or an unknown kind;
/// a database fault otherwise.
pub async fn resolve_id_prefix_on(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    params: ResolveIdPrefixParams,
) -> Result<PrefixResolution, ServiceError> {
    let kind = match params.kind.as_deref() {
        None => IdPrefixKind::Claim,
        Some(k) => IdPrefixKind::parse(k).ok_or_else(|| {
            invalid_params("kind must be claim, edge, paper, evidence, run or analysis")
        })?,
    };
    let (lo, hi) = id_prefix_bounds(&params.prefix).ok_or_else(|| {
        invalid_params(
            "prefix must be 8 to 32 hex digits of an id (hyphens ignored), e.g. 30d8b667",
        )
    })?;
    let limit = clamp_limit(params.limit);
    let mut rows = IdPrefixRepository::matches(&mut *conn, viewer, kind, lo, hi, limit + 1)
        .await
        .map_err(db_fault)?;
    let truncated = i64::try_from(rows.len()).unwrap_or(i64::MAX) > limit;
    rows.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
    let ids: Vec<Uuid> = rows.iter().map(|r| r.id).collect();
    let (claims, edges): (&[Uuid], &[Uuid]) = match kind {
        IdPrefixKind::Claim => (&ids, &[]),
        IdPrefixKind::Edge => (&[], &ids),
        _ => (&[], &[]),
    };
    let uncommitted =
        CandidateStateRepository::uncommitted_among(&mut *conn, viewer, claims, edges)
            .await
            .map_err(db_fault)?;
    Ok(PrefixResolution {
        prefix: params.prefix.trim().to_ascii_lowercase(),
        kind: (kind != IdPrefixKind::Claim).then_some(kind.as_str()),
        ambiguous: rows.len() > 1,
        truncated,
        matches: rows
            .into_iter()
            .map(|row| PrefixMatch {
                candidate_state: uncommitted.state_of(row.id),
                ..PrefixMatch::from(row)
            })
            .collect(),
    })
}
