//! The stored BBAs (mass functions) of one claim on one frame, one row each:
//! the core of MCP `list_claim_bbas` and its HTTP twin
//! `GET /api/v1/claims/:id/bbas`, with their parameter and answer types
//! (backlog 5d0f3d49).
//!
//! A BBA is stored on the key (claim, frame, source agent, perspective, slot),
//! and a write to a key that already holds one overwrites it in place. This
//! listing gives the keys and masses the caller may read, so an agent can pick
//! a free `perspective_id` before it submits; [`replaced_bba`] gives the BBA a
//! submission overwrote, for its answer.
//!
//! # What is listed
//!
//! The rows the served fold reads for the same viewer: the claim's stored BBAs
//! on the frame (never a cached combination, never a retracted BBA), kept only
//! when the viewer can read every source each was derived from
//! ([`epigraph_engine::derivation_scope::retain_for_viewer`]). Nothing says how
//! many rows were left out. The order is ascending `(created_at, id)`, which is
//! `compare_methods`' `fold_order`.
//!
//! # Paging
//!
//! `after` and `limit`, answered as `{items, next_cursor}`
//! (`docs/conventions/api-pagination.md`), with two differences: the order is
//! ascending, and `limit` defaults to its maximum ([`MAX_LIMIT`]), because a
//! caller looking for a free key needs every row. The page is cut AFTER the
//! viewer filter, so a cursor only ever names a row that was served.

use chrono::{DateTime, Utc};
use epigraph_auth::AuthContext;
use epigraph_core::ClaimId;
use epigraph_db::repos::claim::KeysetPosition;
use epigraph_db::visibility::Viewer;
use epigraph_db::{
    BbaSlot, ClaimRepository, FrameRepository, MassFunctionRepository, MassFunctionRow,
};
use epigraph_engine::derivation_scope::retain_for_viewer;
use epigraph_engine::source_dependence::EDGE_FACTOR_METHOD;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::errors::{db_fault, parse_uuid, ServiceError};

/// The largest page, and the page served when the request names no `limit`.
pub const MAX_LIMIT: i64 = 100;

#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct ListClaimBbasParams {
    #[schemars(description = "UUID of the claim")]
    pub claim_id: String,

    #[schemars(
        description = "UUID of the frame of discernment whose BBAs to list (list_frames gives them)"
    )]
    pub frame_id: String,

    #[schemars(
        description = "The previous page's next_cursor, passed back unchanged; omit for the \
                       first page"
    )]
    #[serde(default)]
    pub after: Option<String>,

    #[schemars(description = "Page size, clamped to 1..=100 (default 100)")]
    #[serde(default)]
    pub limit: Option<i64>,
}

/// One stored BBA, as stored. `None` serializes as `null`, never as a missing
/// field: a BBA with no perspective occupies the key with no perspective.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct StoredBba {
    pub mass_function_id: Uuid,
    pub claim_id: Uuid,
    pub frame_id: Uuid,
    /// The agent whose key the BBA sits on.
    pub source_agent_id: Option<Uuid>,
    pub perspective_id: Option<Uuid>,
    /// What keys an edge, evidence, assessment or analysis BBA instead of a
    /// perspective. A submission writes no slot, so a row shown with a slot
    /// never holds a submission's key. A `dedup_moved` row is a submission a
    /// dedup repair moved here, and it is shown on the key it was submitted
    /// on, with no slot, as every fold reads it
    /// ([`MassFunctionRow::slot`]).
    pub slot_kind: Option<String>,
    /// The edge or evidence row the slot names, when that row is a source the
    /// viewer filter checked for this BBA; `null` for every other slot.
    pub slot_id: Option<Uuid>,
    /// The masses as stored, after any discount the writer applied.
    pub masses: serde_json::Value,
    pub combination_method: Option<String>,
    pub source_strength: Option<f64>,
    pub evidence_type: Option<String>,
    pub locality_tag: String,
    pub evidence_id: Option<Uuid>,
    pub created_at: DateTime<Utc>,
}

/// The stored `slot_kind` of a BBA a dedup repair moved onto its canonical
/// claim (migration 372).
const DEDUP_MOVED: &str = "dedup_moved";

/// `row`'s slot id, when `retain_for_viewer` has checked the row it names: the
/// edge of an edge-factor BBA, or the evidence the BBA cites. Any other kind,
/// one added later included, has none here.
fn checked_slot_id(row: &MassFunctionRow) -> Option<Uuid> {
    match row.slot()? {
        BbaSlot::Edge(id) if row.combination_method.as_deref() == Some(EDGE_FACTOR_METHOD) => {
            Some(id)
        }
        BbaSlot::Evidence(id) if row.evidence_id == Some(id) => Some(id),
        _ => None,
    }
}

impl From<&MassFunctionRow> for StoredBba {
    fn from(row: &MassFunctionRow) -> Self {
        Self {
            mass_function_id: row.id,
            claim_id: row.claim_id,
            frame_id: row.frame_id,
            source_agent_id: row.source_agent_id,
            perspective_id: row.perspective_id,
            slot_kind: row.slot_kind.clone().filter(|kind| kind != DEDUP_MOVED),
            slot_id: checked_slot_id(row),
            masses: row.masses.clone(),
            combination_method: row.combination_method.clone(),
            source_strength: row.source_strength,
            evidence_type: row.evidence_type.clone(),
            locality_tag: row.locality_tag.clone(),
            evidence_id: row.evidence_id,
            created_at: row.created_at,
        }
    }
}

/// One page of a claim's BBAs.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ClaimBbaPage {
    /// Ascending `(created_at, id)`.
    pub items: Vec<StoredBba>,
    /// `after` for the next page; `null` on the last one.
    pub next_cursor: Option<String>,
}

/// The page of BBAs `params` asks for, as `viewer` may read them. Every read
/// runs on `conn`, which the caller has stamped with `viewer`. `None` when the
/// viewer cannot read the claim or it does not exist (one answer for both,
/// given before anything else is looked up). A claim with no BBA on the frame
/// is an empty page.
///
/// # Errors
/// [`ServiceError::InvalidParams`] for a malformed id or cursor, or a frame
/// the viewer cannot read; [`ServiceError::Fault`] when a read fails.
pub async fn list_claim_bbas_on(
    conn: &mut sqlx::PgConnection,
    viewer: &Viewer,
    params: &ListClaimBbasParams,
) -> Result<Option<ClaimBbaPage>, ServiceError> {
    let claim_id = parse_uuid(&params.claim_id)?;
    let frame_id = parse_uuid(&params.frame_id)?;
    let after = params
        .after
        .as_deref()
        .map(|token| {
            KeysetPosition::decode(token).ok_or_else(|| {
                ServiceError::InvalidParams(
                    "after is not a cursor this listing issued: pass back next_cursor unchanged"
                        .to_string(),
                )
            })
        })
        .transpose()?;
    if ClaimRepository::get_by_id(&mut *conn, viewer, ClaimId::from_uuid(claim_id))
        .await
        .map_err(db_fault)?
        .is_none()
    {
        return Ok(None);
    }
    if FrameRepository::get_by_id(&mut *conn, viewer, frame_id)
        .await
        .map_err(db_fault)?
        .is_none()
    {
        return Err(ServiceError::InvalidParams(format!(
            "frame {frame_id} not found"
        )));
    }
    let rows = MassFunctionRepository::get_for_claim_frame(&mut *conn, viewer, claim_id, frame_id)
        .await
        .map_err(db_fault)?;
    let rows = retain_for_viewer(&mut *conn, viewer, rows)
        .await
        .map_err(db_fault)?;
    let limit = params.limit.unwrap_or(MAX_LIMIT).clamp(1, MAX_LIMIT);
    Ok(Some(page_of(
        rows,
        after,
        usize::try_from(limit).unwrap_or(1),
    )))
}

/// The page of `rows` that starts after `after`. The full set is read and
/// filtered on every page, so the cut never depends on a row left out.
fn page_of(
    mut rows: Vec<MassFunctionRow>,
    after: Option<KeysetPosition>,
    limit: usize,
) -> ClaimBbaPage {
    rows.sort_by_key(|r| (r.created_at, r.id));
    if let Some(after) = after {
        rows.retain(|r| (r.created_at, r.id) > (after.created_at, after.id));
    }
    let more = rows.len() > limit;
    rows.truncate(limit);
    let next_cursor = rows.last().filter(|_| more).map(|last| {
        KeysetPosition {
            created_at: last.created_at,
            id: last.id,
        }
        .encode()
    });
    ClaimBbaPage {
        items: rows.iter().map(StoredBba::from).collect(),
        next_cursor,
    }
}

/// `prior`, the BBA a submission is about to overwrite, as its answer may show
/// it: `None` unless the caller may read it. That takes the scope the listing
/// requires (`claims:read`; submitting needs only a write scope) and every
/// source the BBA was derived from. `auth` is `None` only for the MCP server's
/// own stdio session, which carries no token.
///
/// Call it BEFORE the store, on the write's transaction: the upsert overwrites
/// the row under the same id, so afterwards neither the masses nor the sources
/// of the replaced BBA can be read. The result is a record of what was
/// overwritten; its `mass_function_id` now names the new BBA.
///
/// # Errors
/// [`epigraph_db::DbError`] when the source read fails.
pub async fn replaced_bba(
    conn: &mut sqlx::PgConnection,
    viewer: &Viewer,
    auth: Option<&AuthContext>,
    prior: &MassFunctionRow,
) -> Result<Option<StoredBba>, epigraph_db::DbError> {
    if auth.is_some_and(|a| !a.has_scope("claims:read")) {
        return Ok(None);
    }
    let readable = retain_for_viewer(conn, viewer, vec![prior.clone()]).await?;
    Ok(readable.first().map(StoredBba::from))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The slot each stored kind is answered with: an id only where the row it
    /// names is a source of the BBA, and no slot for a moved submission.
    #[test]
    fn a_slot_is_shown_with_an_id_only_for_a_checked_source() {
        let id = Uuid::new_v4();
        let (factor, other) = (Some(EDGE_FACTOR_METHOD), Some("Dempster"));
        let (cited, not_cited) = (Some(id), Some(Uuid::new_v4()));
        for (kind, method, evidence_id, shown_kind, shown_id) in [
            (None, other, None, None, None),
            (Some("edge"), factor, None, Some("edge"), Some(id)),
            (Some("edge"), other, None, Some("edge"), None),
            (Some("evidence"), other, cited, Some("evidence"), Some(id)),
            (Some("evidence"), other, not_cited, Some("evidence"), None),
            (Some("evidence"), other, None, Some("evidence"), None),
            (Some("assessment"), other, None, Some("assessment"), None),
            (Some("analysis"), other, None, Some("analysis"), None),
            (
                Some("a later kind"),
                other,
                cited,
                Some("a later kind"),
                None,
            ),
            (Some("dedup_moved"), other, cited, None, None),
        ] {
            let bba = StoredBba::from(&MassFunctionRow {
                id: Uuid::new_v4(),
                claim_id: Uuid::new_v4(),
                frame_id: Uuid::new_v4(),
                source_agent_id: Some(Uuid::new_v4()),
                perspective_id: None,
                slot_kind: kind.map(str::to_string),
                slot_id: kind.map(|_| id),
                masses: serde_json::json!({"0": 1.0}),
                conflict_k: None,
                combination_method: method.map(str::to_string),
                source_strength: None,
                evidence_type: None,
                locality_tag: "unknown".to_string(),
                evidence_id,
                class_weight_baked: false,
                created_at: DateTime::UNIX_EPOCH,
            });
            assert_eq!(
                (bba.slot_kind.as_deref(), bba.slot_id),
                (shown_kind, shown_id),
                "{kind:?} {method:?} {evidence_id:?}"
            );
        }
    }
}
