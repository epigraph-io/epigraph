//! The Rulings Docket WRITE path (backlog f717ae8c, wave W03): an operator's
//! ruling on a docket item, and the item's dossier, each written as a claim
//! owned by the operators' TEAM group.
//!
//! * `POST /api/v1/rulings/docket/:item_id/ruling`: an `operator-ruling`
//!   claim, `properties.ruling = {item_id, choice, note, ruled_at}`, content
//!   `Ruling on <item_id>: <choice>. <note>`, and the edge
//!   `item -RESOLVED_BY-> ruling` (the direction `ingest_git` uses:
//!   `target -RESOLVED_BY-> PR`).
//! * `PUT /api/v1/rulings/docket/:item_id/dossier`: a `ruling-dossier` claim,
//!   `properties.dossier = {item_id, question, background, options,
//!   recommendation, cluster}`, content
//!   `Dossier for <item_id> (<first 16 hex of BLAKE3 of the canonical
//!   properties.dossier JSON>): <question>`, and the edge
//!   `item -relates_to-> dossier`. A changed dossier is a NEW claim (its
//!   content carries the digest); the newest one is the item's dossier and the
//!   older ones are its history.
//!
//! # Ownership goes to the team, credit to the caller
//!
//! Both claims are owned by the TEAM group the request names (`group_id`,
//! visibility team), never by the caller's personal group: ownership goes to
//! the team, not to the author. The caller is the author (`agent_id`, and an `AUTHORED` edge). The team is
//! always passed by the client; the server holds no team configuration.
//!
//! # Nothing is ever written on the item
//!
//! A docket item is authored by many agents and owned by many groups, and
//! `PATCH /api/v1/claims/:id` needs owner-or-admin. So neither route writes a
//! label or a property on the item: the ruling and the dossier are separate
//! claims linked to it by an edge, and the item only has to be READABLE by the
//! caller.
//!
//! # The gate, in order
//!
//! `claims:write` (401/403, the `RequireScopeWrite` extractor, before the
//! body is read), the body (400), the item readable through the
//! caller's viewer (404), the item a current docket item, i.e. labelled
//! `decision`, `decision-needed` or `graph_conflict` (400), `group_id` not a
//! personal group (400), and the caller a writer of that team, directly or
//! through its live human (403). The personal-group test reads the `groups`
//! row through the caller's own stamp, so it can only recognise a personal
//! group the caller can see; another agent's personal group stays invisible
//! and is answered 403 like any group the caller does not write, which does not
//! disclose whether it exists.
//!
//! # One transaction
//!
//! The claim, its labels and properties, the item edge and the `AUTHORED` edge
//! are written on ONE transaction stamped from the caller (`AppState::write_as`,
//! with the D-V3 team-write grant when the caller writes the team through its
//! human), and commit together or not at all. The item is read again on that
//! transaction before anything is written.
//!
//! The edge's owner is decided by the edges tenancy trigger from its endpoints
//! (070/072/120/284): a public item's edge is the team's; an item in the same
//! team gives a team edge; an item private to ANOTHER group A gives an edge
//! owned by A and co-owned by the team, which `edges_tenancy`'s WITH CHECK
//! admits only when the caller writes A. A caller who merely reads such an
//! item is therefore refused 403 with nothing written (the claim rolls back
//! with the refused edge).
//!
//! # Idempotent on (content_hash, author)
//!
//! An identical re-submit by the same caller returns the existing claim with
//! `was_created: false` (200) and rewrites nothing on it, as `POST
//! /api/v1/claims` with `if_not_exists` does. A matched row that is not this
//! item's ruling (or dossier), that has been retired, or that another group
//! owns than the `group_id` asked for is a 409, never silently adopted.
//!
//! `ruled_at` is not part of a ruling's content, so repeating an OLDER ruling
//! (`moot`, then `reopen`, then `moot` with the same note) matches the first
//! claim, which a later ruling supersedes. That is a 409 (add to the note),
//! not a 200 that leaves the item on the later choice, unless the request
//! carries the matched ruling's own `ruled_at` (an import re-run), which is
//! the idempotent 200.

use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use chrono::{DateTime, SecondsFormat, Utc};
use epigraph_core::{AgentId, Claim, ClaimId, TruthValue};
use epigraph_db::{ClaimRepository, EdgeRepository, GroupRepository};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::errors::ApiError;
use crate::middleware::bearer::{AuthContext, RequireScopeWrite, ViewerExtractor};
use crate::state::AppState;

/// The labels that make a current claim a docket item (contract (a): ANY of
/// them, not all).
pub const DOCKET_LABELS: [&str; 3] = ["decision", "decision-needed", "graph_conflict"];
/// The label every ruling claim carries.
pub const OPERATOR_RULING_LABEL: &str = "operator-ruling";
/// The label every dossier claim carries.
pub const RULING_DOSSIER_LABEL: &str = "ruling-dossier";
/// `item -RESOLVED_BY-> ruling`.
pub const RESOLVED_BY: &str = "RESOLVED_BY";
/// `item -relates_to-> dossier`.
pub const RELATES_TO: &str = "relates_to";

/// The longest `choice`, in characters.
pub const MAX_CHOICE_CHARS: usize = 200;
/// The longest `note`, in bytes.
pub const MAX_NOTE_BYTES: usize = 20_000;

/// How far ahead of the server clock a `ruled_at` may lie (clock skew). A
/// later one is refused: currency orders by `ruled_at`, so a far-future time
/// would pin a ruling as the item's current one against every later ruling.
pub const MAX_RULED_AT_SKEW_SECS: i64 = 300;

/// A personal group's `did_key` prefix (`did:epigraph:personal:<agent>`).
const PERSONAL_DID_PREFIX: &str = "did:epigraph:personal:";

/// The truth value a ruling or dossier claim is stored with: they are records
/// of an operator act, not assertions competing for belief.
const RECORD_TRUTH: f64 = 0.5;

// =============================================================================
// WIRE TYPES
// =============================================================================

/// `POST /api/v1/rulings/docket/:item_id/ruling`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordRulingRequest {
    /// The TEAM group that owns the ruling.
    pub group_id: Uuid,
    /// The option chosen (1..=200 characters). The literal `moot` makes the
    /// item moot.
    pub choice: String,
    /// The operator's note (0..=20000 bytes).
    #[serde(default)]
    pub note: String,
    /// When the ruling was made (RFC 3339). Defaults to now; an import passes
    /// the historical time.
    #[serde(default)]
    pub ruled_at: Option<String>,
}

/// A ruling, as the docket API returns it (contract (f)).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Ruling {
    pub claim_id: Uuid,
    pub item_id: Uuid,
    pub choice: String,
    pub note: String,
    pub ruled_at: String,
    pub author_agent_id: Uuid,
    pub owner_group_id: Uuid,
    pub created_at: DateTime<Utc>,
    /// Whether this is the item's CURRENT ruling: the newest current
    /// `operator-ruling` claim linked to the item, by `ruled_at` (else
    /// `created_at`), ties by the larger id.
    pub is_current: bool,
}

/// The ruling route's answer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecordRulingResponse {
    pub ruling: Ruling,
    pub was_created: bool,
}

/// One option of a dossier.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DossierOption {
    pub key: String,
    pub label: String,
    pub consequence: String,
    pub effort: String,
    pub follow_up: String,
}

/// A dossier's recommendation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DossierRecommendation {
    pub option_key: String,
    pub rationale: String,
}

/// The dossier a client sends: the stored `properties.dossier` without
/// `item_id`, which the path supplies. An `item_id` in the body is accepted
/// only when it names the path's item.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DossierInput {
    #[serde(default)]
    pub item_id: Option<Uuid>,
    pub question: String,
    #[serde(default)]
    pub background: String,
    #[serde(default)]
    pub options: Vec<DossierOption>,
    #[serde(default)]
    pub recommendation: Option<DossierRecommendation>,
    #[serde(default)]
    pub cluster: Option<String>,
}

/// `properties.dossier` exactly as stored (contract (b)). `recommendation`
/// and `cluster` serialize as an explicit `null` when absent, so the
/// canonical JSON (and so the content digest) is one string per dossier.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Dossier {
    pub item_id: Uuid,
    pub question: String,
    pub background: String,
    pub options: Vec<DossierOption>,
    pub recommendation: Option<DossierRecommendation>,
    pub cluster: Option<String>,
}

/// `PUT /api/v1/rulings/docket/:item_id/dossier`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PutDossierRequest {
    /// The TEAM group that owns the dossier.
    pub group_id: Uuid,
    pub dossier: DossierInput,
}

/// The dossier route's answer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PutDossierResponse {
    pub dossier_claim_id: Uuid,
    pub was_created: bool,
}

// =============================================================================
// PURE HELPERS (the shapes an importer must reproduce byte for byte)
// =============================================================================

/// A ruling claim's content (contract (c)).
#[must_use]
pub fn ruling_content(item_id: Uuid, choice: &str, note: &str) -> String {
    format!("Ruling on {item_id}: {choice}. {note}")
}

/// The first 16 hex characters of BLAKE3 over the canonical JSON of
/// `properties.dossier` (keys sorted recursively, compact).
///
/// # Errors
/// `ApiError::InternalError` if the dossier does not serialize.
pub fn dossier_digest16(dossier: &Dossier) -> Result<String, ApiError> {
    let canonical =
        epigraph_crypto::to_canonical_json(dossier).map_err(|e| ApiError::InternalError {
            message: format!("could not canonicalize the dossier: {e}"),
        })?;
    let digest = epigraph_crypto::ContentHasher::hash(canonical.as_bytes());
    let mut hex = hex::encode(digest);
    hex.truncate(16);
    Ok(hex)
}

/// A dossier claim's content (contract (b)).
///
/// # Errors
/// As [`dossier_digest16`].
pub fn dossier_content(dossier: &Dossier) -> Result<String, ApiError> {
    Ok(format!(
        "Dossier for {} ({}): {}",
        dossier.item_id,
        dossier_digest16(dossier)?,
        dossier.question
    ))
}

/// `ruled_at` normalized to UTC with a fixed microsecond precision, so two
/// stored values order the same as strings and as timestamps. A time more
/// than [`MAX_RULED_AT_SKEW_SECS`] ahead of `now` is refused.
fn normalize_ruled_at(raw: Option<&str>, now: DateTime<Utc>) -> Result<String, ApiError> {
    let at = match raw {
        None => now,
        Some(s) => DateTime::parse_from_rfc3339(s)
            .map_err(|e| ApiError::ValidationError {
                field: "ruled_at".to_string(),
                reason: format!("ruled_at must be an RFC 3339 timestamp: {e}"),
            })?
            .with_timezone(&Utc),
    };
    if at > now + chrono::Duration::seconds(MAX_RULED_AT_SKEW_SECS) {
        return Err(ApiError::ValidationError {
            field: "ruled_at".to_string(),
            reason: "ruled_at lies in the future; a ruling records when it was made".to_string(),
        });
    }
    Ok(at.to_rfc3339_opts(SecondsFormat::Micros, true))
}

fn validate_ruling(req: &RecordRulingRequest) -> Result<(), ApiError> {
    let n = req.choice.chars().count();
    if req.choice.trim().is_empty() || n > MAX_CHOICE_CHARS {
        return Err(ApiError::ValidationError {
            field: "choice".to_string(),
            reason: format!("choice must be 1..={MAX_CHOICE_CHARS} characters and not blank"),
        });
    }
    if req.note.len() > MAX_NOTE_BYTES {
        return Err(ApiError::ValidationError {
            field: "note".to_string(),
            reason: format!("note must be at most {MAX_NOTE_BYTES} bytes"),
        });
    }
    Ok(())
}

fn dossier_from_input(item_id: Uuid, input: DossierInput) -> Result<Dossier, ApiError> {
    if input.item_id.is_some_and(|id| id != item_id) {
        return Err(ApiError::ValidationError {
            field: "dossier.item_id".to_string(),
            reason: "dossier.item_id names a different item than the path".to_string(),
        });
    }
    if input.question.trim().is_empty() {
        return Err(ApiError::ValidationError {
            field: "dossier.question".to_string(),
            reason: "dossier.question must not be blank".to_string(),
        });
    }
    Ok(Dossier {
        item_id,
        question: input.question,
        background: input.background,
        options: input.options,
        recommendation: input.recommendation,
        cluster: input.cluster,
    })
}

/// Whether `labels` make a claim a docket item.
#[must_use]
pub fn is_docket_item(labels: &[String]) -> bool {
    labels.iter().any(|l| DOCKET_LABELS.contains(&l.as_str()))
}

// =============================================================================
// THE GATE AND THE WRITE
// =============================================================================

/// The authenticated caller's agent (`claims:write` is already checked by the
/// `RequireScopeWrite` extractor, ahead of the body).
fn caller_of(auth: &AuthContext) -> Result<Uuid, ApiError> {
    auth.agent_id.ok_or_else(|| ApiError::Unauthorized {
        reason: "token carries no agent_id; re-authenticate to obtain a token bound to a \
                 principal"
            .to_string(),
    })
}

/// Read the item through `viewer`: 404 when it cannot be read, 400 when it is
/// not a current docket item.
async fn require_docket_item(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::Viewer,
    item_id: Uuid,
) -> Result<(), ApiError> {
    let Some((item, labels)) =
        ClaimRepository::get_by_id_with_labels(&mut *conn, viewer, ClaimId::from_uuid(item_id))
            .await?
    else {
        return Err(ApiError::NotFound {
            entity: "claim".to_string(),
            id: item_id.to_string(),
        });
    };
    if !item.is_current || !is_docket_item(&labels) {
        return Err(ApiError::ValidationError {
            field: "item_id".to_string(),
            reason: format!(
                "claim {item_id} is not a docket item (a current claim labelled one of {})",
                DOCKET_LABELS.join(", ")
            ),
        });
    }
    Ok(())
}

/// The read-only gate: the item, then the team. Returns the D-V3 grant when
/// the caller writes the team through its live human.
async fn gate(
    state: &AppState,
    viewer: &epigraph_db::Viewer,
    caller: Uuid,
    item_id: Uuid,
    group_id: Uuid,
) -> Result<Option<epigraph_db::TeamWriteGrant>, ApiError> {
    let mut read = state.read_as(viewer).await?;
    require_docket_item(&mut read, viewer, item_id).await?;

    if GroupRepository::get_by_id_conn(&mut read, group_id)
        .await?
        .is_some_and(|g| g.did_key.starts_with(PERSONAL_DID_PREFIX))
    {
        return Err(ApiError::ValidationError {
            field: "group_id".to_string(),
            reason: "group_id names a personal group; a ruling or dossier is owned by the \
                     TEAM group, never a personal one"
                .to_string(),
        });
    }

    match ClaimRepository::resolve_visibility_choice(
        &mut read,
        caller,
        epigraph_core::VisibilityChoice::Team(Some(group_id)),
    )
    .await
    {
        Ok(resolution) => Ok(resolution.grant().cloned()),
        Err(epigraph_db::DbError::Refused {
            kind: epigraph_db::RefusalKind::Authority,
            ..
        }) => Err(ApiError::Forbidden {
            reason: format!(
                "you are not a writer of team group {group_id} (a live writer or admin \
                 membership, yours or your human's); nothing was written"
            ),
        }),
        Err(e) => Err(e.into()),
    }
}

/// A 42501 from a write on the stamped transaction is a denial, not a fault.
fn write_error(what: &'static str) -> impl Fn(epigraph_db::DbError) -> ApiError {
    move |e| {
        if crate::errors::db_is_insufficient_privilege(&e) {
            crate::errors::write_refused(what)
        } else {
            ApiError::from(e)
        }
    }
}

/// What one record write produced.
struct Written {
    claim: Claim,
    was_created: bool,
}

/// Write (or find) the caller's record claim about `item_id` on `tx`, with
/// its label and properties when it is new, then the `item -<relationship>->
/// claim` edge and, for a new claim, the caller's `AUTHORED` edge. A found
/// claim must already carry `label` and name `item_id` under
/// `properties.<property_key>.item_id`, else 409.
#[allow(clippy::too_many_arguments)]
async fn write_record(
    tx: &mut sqlx::PgConnection,
    state: &AppState,
    viewer: &epigraph_db::Viewer,
    caller: Uuid,
    team: Uuid,
    item_id: Uuid,
    content: String,
    label: &str,
    property_key: &str,
    property: serde_json::Value,
    relationship: &str,
) -> Result<Written, ApiError> {
    let attest = state.edge_signing_key();
    // The row's key: the API signer's when it attests (as `POST
    // /api/v1/claims` does, backlog 953d5707), else the author's own.
    let row_key = match attest {
        Some(k) => k.signer.public_key(),
        None => {
            epigraph_db::AgentRepository::get_by_id(&mut *tx, AgentId::from_uuid(caller))
                .await?
                .ok_or_else(|| ApiError::Unauthorized {
                    reason: format!("token names agent {caller}, which does not exist"),
                })?
                .public_key
        }
    };
    let truth = TruthValue::new(RECORD_TRUTH).map_err(|e| ApiError::InternalError {
        message: format!("record truth value: {e}"),
    })?;
    let mut claim = Claim::new(content, AgentId::from_uuid(caller), row_key, truth);
    let digest = epigraph_crypto::ContentHasher::hash(claim.content.as_bytes());
    let signer_id = attest.map(|k| {
        claim.content_hash = digest;
        claim.signature = Some(
            k.signer
                .sign_entity(epigraph_crypto::SignedEntity::Claim, &digest),
        );
        k.signer_id
    });

    let (row, was_created) = ClaimRepository::create_or_get_signed(
        &mut *tx,
        viewer,
        &claim,
        epigraph_core::TenancyDecl::group(team),
        signer_id,
    )
    .await
    .map_err(write_error("team group"))?;
    let claim_id = row.id.as_uuid();

    if was_created {
        ClaimRepository::update_labels_conn(&mut *tx, claim_id, &[label.to_string()], &[])
            .await
            .map_err(write_error("claim"))?;
        ClaimRepository::set_properties_conn(
            &mut *tx,
            row.id,
            serde_json::json!({ property_key: property }),
        )
        .await
        .map_err(write_error("claim"))?;
    } else {
        // A dedup hit is adopted only when it is still live and owned by the
        // team the caller asked for; else answering it would tell the caller
        // a record exists that the read side does not show (a retired claim)
        // or that another team owns. 409, not a second claim: (content_hash,
        // agent) has no unique index (migration 150) and the lookup is
        // unordered, so a second match would make every later re-submit pick
        // one at random.
        if !row.is_current {
            return Err(ApiError::Conflict {
                reason: format!(
                    "you already authored claim {claim_id} with this content, and it has been \
                     retired; change the text to record it again; nothing was written"
                ),
            });
        }
        if owner_of(&mut *tx, claim_id).await? != team {
            return Err(ApiError::Conflict {
                reason: format!(
                    "you already authored claim {claim_id} with this content, and it is not \
                     owned by group {team}; nothing was written"
                ),
            });
        }
        // A dedup hit is adopted only when it IS this item's record.
        let labels = ClaimRepository::get_by_id_with_labels(&mut *tx, viewer, row.id)
            .await?
            .map(|(_, labels)| labels)
            .unwrap_or_default();
        let props = ClaimRepository::get_properties(&mut *tx, viewer, row.id)
            .await?
            .unwrap_or(serde_json::Value::Null);
        let names_item = props
            .get(property_key)
            .and_then(|p| p.get("item_id"))
            .and_then(serde_json::Value::as_str)
            == Some(item_id.to_string().as_str());
        if !labels.iter().any(|l| l == label) || !names_item {
            return Err(ApiError::Conflict {
                reason: format!(
                    "you already authored claim {claim_id} with this content, and it is not a \
                     `{label}` record of item {item_id}; nothing was written"
                ),
            });
        }
    }

    EdgeRepository::create_if_not_exists_signed_conn(
        &mut *tx,
        attest,
        item_id,
        "claim",
        claim_id,
        "claim",
        relationship,
        None,
        None,
        None,
    )
    .await
    .map_err(write_error("edge"))?;
    if was_created {
        EdgeRepository::create_if_not_exists_signed_conn(
            &mut *tx, attest, caller, "agent", claim_id, "claim", "AUTHORED", None, None, None,
        )
        .await
        .map_err(write_error("edge"))?;
    }

    Ok(Written {
        claim: row,
        was_created,
    })
}

/// The owner group of `claim_id`, read on the write transaction.
async fn owner_of(conn: &mut sqlx::PgConnection, claim_id: Uuid) -> Result<Uuid, ApiError> {
    ClaimRepository::tenancy_on_session_conn(conn, &[claim_id])
        .await?
        .into_iter()
        .next()
        .map(|(_, _, owner)| owner)
        .ok_or_else(|| ApiError::InternalError {
            message: format!("claim {claim_id} was written but its tenancy is not readable"),
        })
}

/// The ordering key of a ruling: `ruled_at` when it parses, else the claim's
/// `created_at`; ties by id.
fn ruling_order_key(ruled_at: &str, created_at: DateTime<Utc>, id: Uuid) -> (DateTime<Utc>, Uuid) {
    let at = DateTime::parse_from_rfc3339(ruled_at)
        .map(|t| t.with_timezone(&Utc))
        .unwrap_or(created_at);
    (at, id)
}

/// Whether two RFC 3339 times name the same instant (false if either does
/// not parse).
fn same_instant(a: &str, b: &str) -> bool {
    match (
        DateTime::parse_from_rfc3339(a),
        DateTime::parse_from_rfc3339(b),
    ) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// A stored ruling claim as a [`Ruling`] (with `is_current` false), or
/// `None` when the claim is not a current `operator-ruling` of `item_id`.
async fn read_ruling(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::Viewer,
    claim_id: Uuid,
    item_id: Uuid,
) -> Result<Option<Ruling>, ApiError> {
    let Some((claim, labels)) =
        ClaimRepository::get_by_id_with_labels(&mut *conn, viewer, ClaimId::from_uuid(claim_id))
            .await?
    else {
        return Ok(None);
    };
    if !claim.is_current || !labels.iter().any(|l| l == OPERATOR_RULING_LABEL) {
        return Ok(None);
    }
    let props = ClaimRepository::get_properties(&mut *conn, viewer, claim.id)
        .await?
        .unwrap_or(serde_json::Value::Null);
    let r = &props["ruling"];
    if r["item_id"].as_str() != Some(item_id.to_string().as_str()) {
        return Ok(None);
    }
    let text = |k: &str| r[k].as_str().unwrap_or_default().to_string();
    Ok(Some(Ruling {
        claim_id,
        item_id,
        choice: text("choice"),
        note: text("note"),
        ruled_at: text("ruled_at"),
        author_agent_id: claim.agent_id.as_uuid(),
        owner_group_id: owner_of(conn, claim_id).await?,
        created_at: claim.created_at,
        is_current: false,
    }))
}

/// `ruling` with `is_current` decided against every current ruling of the
/// item the caller can read through `item -RESOLVED_BY->` edges.
async fn with_currency(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::Viewer,
    mut ruling: Ruling,
) -> Result<Ruling, ApiError> {
    let mine = ruling_order_key(&ruling.ruled_at, ruling.created_at, ruling.claim_id);
    let edges = EdgeRepository::get_by_source(&mut *conn, viewer, ruling.item_id, "claim").await?;
    let mut newest = true;
    for e in edges {
        if e.relationship != RESOLVED_BY
            || e.target_type != "claim"
            || e.valid_to.is_some()
            || e.target_id == ruling.claim_id
        {
            continue;
        }
        if let Some(other) = read_ruling(conn, viewer, e.target_id, ruling.item_id).await? {
            if ruling_order_key(&other.ruled_at, other.created_at, other.claim_id) > mine {
                newest = false;
                break;
            }
        }
    }
    ruling.is_current = newest;
    Ok(ruling)
}

// =============================================================================
// HANDLERS
// =============================================================================

/// `POST /api/v1/rulings/docket/:item_id/ruling`: record an operator ruling on
/// a docket item; see the module doc.
///
/// 201 `{ruling, was_created: true}`, or 200 `{ruling, was_created: false}`
/// for an identical re-submit by the same caller.
pub async fn record_ruling(
    ViewerExtractor(viewer): ViewerExtractor,
    State(state): State<AppState>,
    RequireScopeWrite(auth): RequireScopeWrite,
    Path(item_id): Path<Uuid>,
    Json(request): Json<RecordRulingRequest>,
) -> Result<(StatusCode, Json<RecordRulingResponse>), ApiError> {
    let caller = caller_of(&auth)?;
    validate_ruling(&request)?;
    let ruled_at = normalize_ruled_at(request.ruled_at.as_deref(), Utc::now())?;
    let grant = gate(&state, &viewer, caller, item_id, request.group_id).await?;
    let granted = grant.as_ref().and_then(|g| viewer.with_team_write_grant(g));
    let viewer = granted.as_ref().unwrap_or(&viewer);

    let mut tx = state.write_as(viewer, "record_ruling").await?;
    // Re-decided on the write transaction: the gate's read scope is gone.
    require_docket_item(&mut tx, viewer, item_id).await?;
    let written = write_record(
        &mut tx,
        &state,
        viewer,
        caller,
        request.group_id,
        item_id,
        ruling_content(item_id, &request.choice, &request.note),
        OPERATOR_RULING_LABEL,
        "ruling",
        serde_json::json!({
            "item_id": item_id,
            "choice": request.choice,
            "note": request.note,
            "ruled_at": ruled_at,
        }),
        RESOLVED_BY,
    )
    .await?;
    let claim_id = written.claim.id.as_uuid();
    let ruling = read_ruling(&mut tx, viewer, claim_id, item_id)
        .await?
        .ok_or_else(|| ApiError::InternalError {
            message: format!("ruling {claim_id} was written but does not read back"),
        })?;
    let ruling = with_currency(&mut tx, viewer, ruling).await?;
    // A repeat of an OLDER ruling (moot, then reopen, then moot again) matches
    // the first one on (content_hash, author), which is not current: a 200
    // would report the item ruled while it stays on the later choice. Refused
    // unless it is the same ruling re-sent with its own `ruled_at` (an import
    // re-run), which is idempotent. Returning drops `tx`: nothing commits.
    if !written.was_created && !ruling.is_current && !same_instant(&ruling.ruled_at, &ruled_at) {
        return Err(ApiError::Conflict {
            reason: format!(
                "you already recorded this ruling as claim {claim_id}, and a later ruling \
                 supersedes it; add to the note to record it again; nothing was written"
            ),
        });
    }
    tx.commit().await.map_err(|e| ApiError::DatabaseError {
        message: format!("Failed to commit the ruling: {e}"),
    })?;

    let status = if written.was_created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((
        status,
        Json(RecordRulingResponse {
            ruling,
            was_created: written.was_created,
        }),
    ))
}

/// `PUT /api/v1/rulings/docket/:item_id/dossier`: record a docket item's
/// dossier; see the module doc.
///
/// 201 `{dossier_claim_id, was_created: true}`, or 200 with `was_created:
/// false` when the caller already recorded this exact dossier.
pub async fn put_dossier(
    ViewerExtractor(viewer): ViewerExtractor,
    State(state): State<AppState>,
    RequireScopeWrite(auth): RequireScopeWrite,
    Path(item_id): Path<Uuid>,
    Json(request): Json<PutDossierRequest>,
) -> Result<(StatusCode, Json<PutDossierResponse>), ApiError> {
    let caller = caller_of(&auth)?;
    let dossier = dossier_from_input(item_id, request.dossier)?;
    let content = dossier_content(&dossier)?;
    let grant = gate(&state, &viewer, caller, item_id, request.group_id).await?;
    let granted = grant.as_ref().and_then(|g| viewer.with_team_write_grant(g));
    let viewer = granted.as_ref().unwrap_or(&viewer);

    let mut tx = state.write_as(viewer, "put_dossier").await?;
    require_docket_item(&mut tx, viewer, item_id).await?;
    let property = serde_json::to_value(&dossier).map_err(|e| ApiError::InternalError {
        message: format!("could not serialize the dossier: {e}"),
    })?;
    let written = write_record(
        &mut tx,
        &state,
        viewer,
        caller,
        request.group_id,
        item_id,
        content,
        RULING_DOSSIER_LABEL,
        "dossier",
        property,
        RELATES_TO,
    )
    .await?;
    tx.commit().await.map_err(|e| ApiError::DatabaseError {
        message: format!("Failed to commit the dossier: {e}"),
    })?;

    let status = if written.was_created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((
        status,
        Json(PutDossierResponse {
            dossier_claim_id: written.claim.id.as_uuid(),
            was_created: written.was_created,
        }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Dossier {
        Dossier {
            item_id: Uuid::parse_str("00000000-0000-0000-0000-0000000000a1").unwrap(),
            question: "Pick one?".to_string(),
            background: "Synthetic background.".to_string(),
            options: vec![DossierOption {
                key: "a".to_string(),
                label: "Option A".to_string(),
                consequence: "c".to_string(),
                effort: "s".to_string(),
                follow_up: "f".to_string(),
            }],
            recommendation: None,
            cluster: None,
        }
    }

    /// The canonical form an importer must reproduce: keys sorted
    /// recursively, compact, absent `recommendation` / `cluster` as `null`.
    #[test]
    fn the_dossier_canonical_json_is_fixed() {
        let canonical = epigraph_crypto::to_canonical_json(&sample()).unwrap();
        assert_eq!(
            canonical,
            "{\"background\":\"Synthetic background.\",\"cluster\":null,\
             \"item_id\":\"00000000-0000-0000-0000-0000000000a1\",\"options\":[{\
             \"consequence\":\"c\",\"effort\":\"s\",\"follow_up\":\"f\",\"key\":\"a\",\
             \"label\":\"Option A\"}],\"question\":\"Pick one?\",\"recommendation\":null}"
        );
        let expected = {
            let mut h = hex::encode(epigraph_crypto::ContentHasher::hash(canonical.as_bytes()));
            h.truncate(16);
            h
        };
        assert_eq!(dossier_digest16(&sample()).unwrap(), expected);
        assert_eq!(
            dossier_content(&sample()).unwrap(),
            format!("Dossier for 00000000-0000-0000-0000-0000000000a1 ({expected}): Pick one?")
        );
    }

    #[test]
    fn a_changed_dossier_has_a_different_digest() {
        let mut changed = sample();
        changed.cluster = Some("k".to_string());
        assert_ne!(
            dossier_digest16(&sample()).unwrap(),
            dossier_digest16(&changed).unwrap()
        );
    }

    #[test]
    fn ruling_content_is_the_contract_shape() {
        let id = Uuid::parse_str("00000000-0000-0000-0000-0000000000a1").unwrap();
        assert_eq!(
            ruling_content(id, "a", "because"),
            "Ruling on 00000000-0000-0000-0000-0000000000a1: a. because"
        );
    }

    #[test]
    fn ruled_at_is_normalized_to_utc_micros() {
        let now = Utc::now();
        assert_eq!(
            normalize_ruled_at(Some("2026-01-02T03:04:05+01:00"), now).unwrap(),
            "2026-01-02T02:04:05.000000Z"
        );
        assert!(normalize_ruled_at(Some("yesterday"), now).is_err());
    }

    /// A far-future `ruled_at` would pin a ruling as current; clock skew is
    /// tolerated.
    #[test]
    fn same_instant_compares_times_not_text() {
        assert!(same_instant(
            "2025-03-04T05:06:07.000000Z",
            "2025-03-04T06:06:07+01:00"
        ));
        assert!(!same_instant(
            "2025-03-04T05:06:07.000000Z",
            "2025-03-04T05:06:07.000001Z"
        ));
        assert!(!same_instant("not a time", "not a time"));
    }

    #[test]
    fn a_future_ruled_at_is_refused() {
        let now = DateTime::parse_from_rfc3339("2026-06-01T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        assert!(normalize_ruled_at(Some("2026-06-01T00:04:59Z"), now).is_ok());
        assert!(normalize_ruled_at(Some("2026-06-01T00:05:01Z"), now).is_err());
        assert!(normalize_ruled_at(Some("2999-01-01T00:00:00Z"), now).is_err());
    }

    #[test]
    fn choice_and_note_bounds() {
        let ok = RecordRulingRequest {
            group_id: Uuid::nil(),
            choice: "é".repeat(MAX_CHOICE_CHARS),
            note: "n".repeat(MAX_NOTE_BYTES),
            ruled_at: None,
        };
        assert!(validate_ruling(&ok).is_ok());
        let mut long = ok.clone();
        long.choice.push('x');
        assert!(validate_ruling(&long).is_err());
        let mut blank = ok.clone();
        blank.choice = "  ".to_string();
        assert!(validate_ruling(&blank).is_err());
        let mut big = ok;
        big.note.push('x');
        assert!(validate_ruling(&big).is_err());
    }

    #[test]
    fn a_docket_item_carries_any_docket_label() {
        assert!(is_docket_item(&["x".into(), "graph_conflict".into()]));
        assert!(is_docket_item(&["decision-needed".into()]));
        assert!(!is_docket_item(&["backlog".into()]));
    }
}
