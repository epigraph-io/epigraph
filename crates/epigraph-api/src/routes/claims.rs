//! Claim CRUD and query handlers.
//!
//! # Tenancy: 4 of this file's 25 raw-pool sites are converted
//!
//! Conversion shard 7. `get_claim`, `list_claims`, `list_claim_evidence` and
//! `list_by_labels` each read through a viewer-stamped connection from
//! [`AppState::read_as`]. For `get_claim` and `list_claims` that connection
//! REPLACES an explicit read-only `db_pool.begin()`, and the rollback-on-drop
//! the old site comments documented as load-bearing for GUC hygiene still holds
//! — under `SessionGucMode::Transaction` a `ScopedRead` IS a transaction rolled
//! back on drop, and under `Session` the settings are removed by the pool's
//! `after_release` scrub. The comments are rewritten at the sites rather than
//! deleted, so neither becomes a false claim.
//!
//! **The group-scoped membership gate runs on the same stamped connection.**
//! `get_claim` and `list_claims` open with a
//! `GroupMembershipRepository::is_member_conn` AUTHORIZATION gate (403 before
//! any content read) when the caller names a `group_id`, and the encrypted
//! submit in `create_claim_core` gates the same way. Until backlog f712db53
//! those gates read `group_memberships` on the raw `state.db_pool`, which was
//! correct only while that pool ran as an RLS-exempt role, refused a member
//! derived from a role binding (migration 165, no row) and admitted a lapsed
//! row (migrations 164, 235). They now ask `epigraph_live_memberships(caller)`
//! (the definer `Viewer::resolve` builds the viewer from) on a connection
//! stamped from the caller's own viewer, the only shape in which migration
//! 236's principal-bound definer answers on the application role. The answer
//! is the caller's live membership, not a visibility filter, so the gate is
//! still not a function of visibility.
//!
//! **THE PROPAGATE-DON'T-DEFAULT RULE HAS A DELIBERATE EXEMPTION HERE, RECORDED
//! SO IT IS A DECISION AND NOT AN OVERSIGHT.** `routes/workflows.rs` and
//! `routes/crud.rs` state that rule; one statement in this file does not follow
//! it: `list_claims`' per-item encryption lookup keeps `if let Ok(Some(enc))`.
//! (There were three. Drain unit U008 removed the two label reads:
//! `get_claim`'s now comes from the claim read itself —
//! `ClaimRepository::get_by_id_with_labels`, one statement, one snapshot — and
//! `list_claims`' batched one is `ClaimRepository::labels_by_ids` with the
//! viewer and a propagated error. A failed label read is a failed request, not
//! a 200 whose labels are silently empty.) The rule was applied only where this
//! shard changed the statement anyway; this one ALREADY shared a connection
//! via the `db_pool.begin()` transaction the conversion replaced, so nothing
//! about its sharing changed, it covers a non-tenancy-bearing projection
//! (encryption metadata) rather than the rows the viewer predicate
//! selects, and the direction of failure is safe — a swallowed error drops a
//! field from the response and can never add a row. One consequence is worth
//! writing down: `claim_encryption` DOES carry a narrowing policy at head 92, so
//! at step 11d that `if let Ok(Some(enc))` becomes the branch that absorbs a
//! policy denial and answers 200 with the field simply missing, indistinguishable
//! from an unencrypted claim. Changing it is not this batch's.
//!
//! The other 19 sites sit in WRITE handlers — `create_claim` (9),
//! `update_claim` (6), `patch_claim` (2), `update_labels` (2), which with the
//! two site-level gates above accounts for all 21 the register carries.
//! [`AppState::read_as`] is documented
//! read-only and a write routed through a `ScopedRead` is rolled back on drop
//! under `SessionGucMode::Transaction` while still type-checking; their owner is
//! `ScopedPool::begin_as` plus `Viewer::splice_write`.
//!
//! `viewer_route_table_lint.rs::TEST_ONLY_INLINE_READS` still carries
//! `("claims.rs", 3)` and `ROUTE_LAYER_WRITES` `("claims.rs", 4)`; no inline
//! statement was relocated by this shard. One open entry brushes this file and
//! is neither discharged nor worsened by an executor swap —
//! `F-PR28-claims-list-projection` (`ClaimRepository::list`/`list_conn`).
//! Analysis held outside this repository. A second,
//! `F-get-by-id-conn-duplicates-get-by-id`, is closed: `get_by_id_conn` now
//! delegates to `get_by_id`, so the reads below that use it run one SQL text.
//!
//! [`AppState::read_as`]: crate::AppState::read_as

use axum::{
    extract::{Path, Query, State},
    Json,
};
#[cfg(feature = "db")]
use base64::Engine;
#[cfg(feature = "db")]
use epigraph_core::EvidenceType;
use epigraph_core::{AgentId, Claim, ClaimId, TraceId, TruthValue};
#[cfg(feature = "db")]
use epigraph_db::ClaimRepository;
#[cfg(feature = "db")]
use epigraph_db::EvidenceRepository;
#[cfg(feature = "db")]
use epigraph_db::{ClaimEncryptionRepository, GroupKeyEpochRepository, GroupMembershipRepository};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[cfg(feature = "db")]
use crate::middleware::bearer::ViewerExtractor;
use crate::{errors::ApiError, state::AppState};

// =============================================================================
// PAGINATION CONSTANTS
// =============================================================================

/// Default number of items to return when no limit is specified
pub const DEFAULT_PAGE_LIMIT: i64 = 20;

/// Maximum number of items that can be requested in a single page
pub const MAX_PAGE_LIMIT: i64 = 100;

/// Minimum number of items that can be requested (must be at least 1)
pub const MIN_PAGE_LIMIT: i64 = 1;

/// Default truth value for claims when not explicitly specified
const DEFAULT_INITIAL_TRUTH: f64 = 0.5;

/// Request to create a new claim
#[derive(Deserialize)]
pub struct CreateClaimRequest {
    pub content: String,
    pub agent_id: Uuid,
    /// Reasoning trace ID. Optional — when omitted, the claim is created without a trace link.
    #[serde(default)]
    pub trace_id: Option<Uuid>,
    pub initial_truth: Option<f64>,
    /// Optional hex-encoded BLAKE3 content hash (64 chars). When provided, it is
    /// verified to equal BLAKE3(content) for non-compound claims; a mismatch is
    /// rejected with a 400 ValidationError rather than applied. It can no longer
    /// be used to set an arbitrary/incorrect digest — it is now only useful as a
    /// defensive re-assertion of the hash the server would compute anyway (e.g.
    /// for migration scripts that pre-compute and want to confirm agreement).
    #[serde(default)]
    pub content_hash: Option<String>,
    /// Optional JSONB properties (methodology, section, source_doi, etc.)
    #[serde(default)]
    pub properties: Option<serde_json::Value>,
    /// Optional evidence ID — if provided, creates a DERIVED_FROM edge (claim→evidence)
    pub evidence_id: Option<Uuid>,
    /// Privacy tier: "public" (default) or "fully_private".
    ///
    /// The former `encrypted_content` tier is rejected: it stored the plaintext
    /// in `claims.content` alongside the ciphertext, feeding `content_tsv` and
    /// the BLAKE3 `content_hash`. Migration 060 enforces this with
    /// `claim_encryption_privacy_tier_check`.
    #[serde(default)]
    pub privacy_tier: Option<String>,
    /// Group ID — required when privacy_tier is not "public"
    #[serde(default)]
    pub group_id: Option<Uuid>,
    /// Base64-encoded ciphertext (client-encrypted content)
    #[serde(default)]
    pub encrypted_content: Option<String>,
    /// Encryption epoch — must match the group's current epoch (`active`, or
    /// `rotating` while a removal's re-key obligation is outstanding)
    #[serde(default)]
    pub encryption_epoch: Option<i32>,
    /// Optional labels to assign on creation (e.g., ["ndi-roadmap", "fet-sensing"])
    #[serde(default)]
    pub labels: Vec<String>,
    /// When true, the server checks for an existing claim by
    /// `(content_hash, agent_id)` and returns the existing claim's id if
    /// found; otherwise inserts. Response body's `was_created` reflects
    /// which branch ran. Defaults to false (raw INSERT semantics; post-107
    /// duplicate `(content_hash, agent_id)` insertions return 409 Conflict).
    /// See docs/architecture/noun-claims-and-verb-edges.md.
    #[serde(default)]
    pub if_not_exists: bool,
    /// When set, record a derivation evidence row on the created (or
    /// deduplicated) claim: a `document` row carrying the named parent's text,
    /// with `properties.derived_from_claim` and `properties.method`. It is
    /// provenance only — no mass function, no truth change (backlog 3590a2d8).
    /// Written in the same transaction as the claim. The parent must be a
    /// current, PUBLIC claim the caller can see; otherwise the whole request is
    /// refused with 400 and nothing is written. Public tier only.
    #[serde(default)]
    pub derived_from: Option<DerivedFrom>,
    /// Who may read the claim, on the plain (`privacy_tier = "public"`) tier:
    /// `"team"` (the default), `"private"` or `"public"`
    /// (docs/tenancy/claim-visibility-controls.md). On the plain tier
    /// `group_id` names the team, and naming one implies `"team"`. Omitted: the
    /// caller's default team, else its only team, else private, never public.
    /// One exception: a `derived_from` claim with no visibility named is public,
    /// as its parent must be. Refused on the `fully_private` tier, whose
    /// `group_id` is the sealing group.
    #[serde(default)]
    pub visibility: Option<String>,
}

/// The parent a claim was derived from, for [`CreateClaimRequest::derived_from`].
#[derive(Deserialize, Debug, Clone)]
pub struct DerivedFrom {
    /// The parent claim whose text the new claim was derived from.
    pub claim_id: Uuid,
    /// The derivation that produced the claim (e.g. `decompose_claims`):
    /// 1-64 characters of `[a-z_]`, otherwise the request is refused with 400.
    pub method: String,
}

/// Longest accepted [`DerivedFrom::method`].
#[cfg(feature = "db")]
const DERIVATION_METHOD_MAX_LEN: usize = 64;

/// A [`DerivedFrom::method`] is a short machine name: 1-64 bytes of `[a-z_]`.
#[cfg(feature = "db")]
fn is_derivation_method_name(method: &str) -> bool {
    (1..=DERIVATION_METHOD_MAX_LEN).contains(&method.len())
        && method.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
}

/// Claim response structure
#[derive(Serialize, Debug, utoipa::ToSchema)]
pub struct ClaimResponse {
    pub id: Uuid,
    pub content: String,
    pub truth_value: f64,
    pub agent_id: Uuid,
    pub trace_id: Option<Uuid>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
    /// Privacy tier (None = public, omitted from JSON when null)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub privacy_tier: Option<String>,
    /// Base64-encoded ciphertext for encrypted claims
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encrypted_content: Option<String>,
    /// Encryption epoch
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encryption_epoch: Option<i32>,
    /// Group that owns the encrypted claim
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group_id: Option<Uuid>,
    /// Labels classifying this claim (e.g., "methodology:deductive_logic")
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub labels: Vec<String>,
    /// Whether the server inserted a new row (true) or returned an existing
    /// row matching `(content_hash, agent_id)` (false). Set explicitly by
    /// the create handler; omitted from non-create responses (GET/PATCH/list).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub was_created: bool,
    /// Who wrote the claim, as the caller may see it. Present on
    /// `GET /api/v1/claims/:id` only; omitted from every other claim response,
    /// `POST /api/v1/claims/batch-get` items included.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authored_by: Option<AuthoredByView>,
    /// On a create: where the claim landed, `team`, `private` or `public`
    /// (docs/tenancy/claim-visibility-controls.md). Omitted elsewhere.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub visibility: Option<String>,
    /// On a create: the claim's owner group.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_group_id: Option<Uuid>,
    /// On a create: how a default visibility was resolved (D-V1), or that an
    /// existing claim of another visibility was returned unchanged (D-V4).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub visibility_note: Option<String>,
}

/// A claim's `authored_by` block (`epigraph_db::authored_by`), tagged by
/// `source`. `agent`: no readable creation record names a document, so the
/// filer is the author (a claim stated directly, or one a document later
/// repeated). `literature`: the document ingest recorded, when the claim was
/// created, that a document's ingest created it; that document's authors are
/// the claim's primary authors and the filer (the creating ingest's agent)
/// is shown apart as `ingested_by`. Never decided from a bare `asserts` edge
/// or from content. Both carry `corroborated_by` (every other readable
/// document whose ingest recorded the claim) and `ingesters` (every readable
/// ingest, the creating one included). A part the caller may not see is
/// `null`, exactly as a part that does not exist (no snapshot recorded).
#[derive(Serialize, Debug, Clone, PartialEq, Eq, utoipa::ToSchema)]
#[serde(tag = "source", rename_all = "snake_case")]
pub enum AuthoredByView {
    /// The filer stated the claim.
    Agent {
        /// The agent that filed the claim (`agent_id`), for every reader.
        agent: AuthorRefView,
        /// The human the agent was bound to when it filed the claim, for
        /// every reader: its operator link from creation until retirement,
        /// else the client allowance in force then. Read from that binding
        /// record only: never from an `OPERATED_BY` edge, and never from
        /// client or registration status. `null` when the agent was bound to
        /// no human then (a claim filed after its link was retired), and on a
        /// registered human's own claim.
        human: Option<AuthorRefView>,
        /// The prompt snapshot the agent was running at the claim's
        /// `created_at`, shown only to the agent's linked human and to admins
        /// (the prompt-history gate); otherwise `null`.
        prompt_snapshot: Option<PromptSnapshotView>,
        /// Every readable document whose ingest recorded the claim (at most
        /// 10, in record order); none is an author.
        corroborated_by: Vec<PaperAuthorshipView>,
        /// More than 10 such documents are readable.
        corroborated_by_truncated: bool,
        /// Every readable ingest of the claim, oldest first.
        ingesters: Vec<IngesterView>,
        /// More ingest records exist than are listed.
        ingesters_truncated: bool,
    },
    /// A document's ingest created the claim.
    Literature {
        /// The creating document with its authors: the claim's primary
        /// authors (pending authors are listed apart, never primary).
        paper: PaperAuthorshipView,
        /// The agent that ran the creating ingest (the claim's filer), with
        /// its human and prompt snapshot under the same rules as the `agent`
        /// block. Never an author.
        ingested_by: FilerView,
        /// Every other readable document whose ingest recorded the claim (at
        /// most 10, in record order).
        corroborated_by: Vec<PaperAuthorshipView>,
        /// More than 10 such documents are readable.
        corroborated_by_truncated: bool,
        /// Every readable ingest of the claim, the creating one included,
        /// oldest first.
        ingesters: Vec<IngesterView>,
        /// More ingest records exist than are listed.
        ingesters_truncated: bool,
    },
}

/// The agent that filed a claim row, with its human and prompt snapshot.
#[derive(Serialize, Debug, Clone, PartialEq, Eq, utoipa::ToSchema)]
pub struct FilerView {
    pub agent: AuthorRefView,
    pub human: Option<AuthorRefView>,
    pub prompt_snapshot: Option<PromptSnapshotView>,
}

/// One ingest of the claim.
#[derive(Serialize, Debug, Clone, PartialEq, Eq, utoipa::ToSchema)]
pub struct IngesterView {
    /// The ingesting agent.
    pub agent: AuthorRefView,
    /// The human that agent was bound to when it ingested, for every reader.
    pub human: Option<AuthorRefView>,
    /// The document it ingested.
    pub paper_id: Uuid,
    /// This ingest created the claim.
    pub created_claim: bool,
    /// When the ingest recorded the claim.
    pub recorded_at: chrono::DateTime<chrono::Utc>,
}

/// A document and its authors.
#[derive(Serialize, Debug, Clone, PartialEq, Eq, utoipa::ToSchema)]
pub struct PaperAuthorshipView {
    pub paper: PaperRefView,
    /// On the creating document, the claim's primary authors: those its
    /// creating ingest recorded when it created the claim, whose readable,
    /// in-force `authored` edge WRITTEN BY THAT SAME INGEST is not awaiting
    /// countersignature, in position order. On a corroborating document, the
    /// authors the ingests that recorded the claim through it named, not
    /// awaiting countersignature. Only the ingests that recorded the claim
    /// contribute authors, each author once.
    pub authors: Vec<PaperAuthorView>,
    /// Authors an ingester named without speaking for them, not yet
    /// countersigned (`pending_countersign: true`, `named_by`). Never
    /// primary.
    pub pending_authors: Vec<PaperAuthorView>,
    /// On the creating document only: authors its creating ingest did not
    /// record (a later ingest of the same document key that also recorded
    /// the claim added them), each with `added_by`. Never primary; empty on
    /// a corroborating document.
    pub added_authors: Vec<PaperAuthorView>,
    /// More than 50 readable authors exist (the three lists together).
    pub authors_truncated: bool,
}

/// A document node.
#[derive(Serialize, Debug, Clone, PartialEq, Eq, utoipa::ToSchema)]
pub struct PaperRefView {
    pub id: Uuid,
    /// The document key (a DOI, or another document key).
    pub doi: String,
    pub title: Option<String>,
}

/// One author of a document, from its `authored` edge.
#[derive(Serialize, Debug, Clone, PartialEq, Eq, utoipa::ToSchema)]
pub struct PaperAuthorView {
    pub id: Uuid,
    pub display_name: Option<String>,
    /// The extraction's author index; positions are not unique.
    pub position: Option<i64>,
    /// The edge's `role` (`author` when absent).
    pub role: String,
    pub affiliations: Vec<String>,
    /// The authorship awaits the person's countersignature.
    pub pending_countersign: bool,
    /// On a pending authorship, the ingester whose word it is.
    pub named_by: Option<AuthorRefView>,
    /// On an added author, the ingester whose ingest added the authorship.
    pub added_by: Option<AuthorRefView>,
}

/// One agent: the two fields `GET /api/v1/agents/:id` names.
#[derive(Serialize, Debug, Clone, PartialEq, Eq, utoipa::ToSchema)]
pub struct AuthorRefView {
    pub id: Uuid,
    pub display_name: Option<String>,
}

/// The prompt snapshot (design D4) an agent was running at an instant. No
/// prompt text: that stays behind `GET /api/v1/agents/:id/prompt-history`.
#[derive(Serialize, Debug, Clone, PartialEq, Eq, utoipa::ToSchema)]
pub struct PromptSnapshotView {
    /// The snapshot, as `GET /api/v1/agents/:id/prompt-history` lists it.
    pub snapshot_id: Uuid,
    pub model: String,
    /// The identity prompt hash (64 hex digits); the same for every snapshot
    /// of one agent.
    pub prompt_hash: String,
    /// The snapshot's latest recorded start at or before the claim's
    /// `created_at`.
    pub started_at: chrono::DateTime<chrono::Utc>,
}

#[cfg(feature = "db")]
impl From<epigraph_db::AuthorRef> for AuthorRefView {
    fn from(a: epigraph_db::AuthorRef) -> Self {
        Self {
            id: a.id,
            display_name: a.display_name,
        }
    }
}

#[cfg(feature = "db")]
impl From<epigraph_db::Filer> for FilerView {
    fn from(f: epigraph_db::Filer) -> Self {
        Self {
            agent: f.agent.into(),
            human: f.human.map(Into::into),
            prompt_snapshot: f.prompt_snapshot.map(|p| PromptSnapshotView {
                snapshot_id: p.snapshot_id,
                model: p.model,
                prompt_hash: p.prompt_hash,
                started_at: p.started_at,
            }),
        }
    }
}

#[cfg(feature = "db")]
impl From<epigraph_db::PaperAuthorship> for PaperAuthorshipView {
    fn from(p: epigraph_db::PaperAuthorship) -> Self {
        let author = |a: epigraph_db::PaperAuthor| PaperAuthorView {
            id: a.id,
            display_name: a.display_name,
            position: a.position,
            role: a.role,
            affiliations: a.affiliations,
            pending_countersign: a.pending_countersign,
            named_by: a.named_by.map(Into::into),
            added_by: a.added_by.map(Into::into),
        };
        Self {
            paper: PaperRefView {
                id: p.paper.id,
                doi: p.paper.doi,
                title: p.paper.title,
            },
            authors: p.authors.into_iter().map(author).collect(),
            pending_authors: p.pending_authors.into_iter().map(author).collect(),
            added_authors: p.added_authors.into_iter().map(author).collect(),
            authors_truncated: p.authors_truncated,
        }
    }
}

#[cfg(feature = "db")]
impl From<epigraph_db::Ingester> for IngesterView {
    fn from(i: epigraph_db::Ingester) -> Self {
        Self {
            agent: i.agent.into(),
            human: i.human.map(Into::into),
            paper_id: i.paper_id,
            created_claim: i.created_claim,
            recorded_at: i.recorded_at,
        }
    }
}

#[cfg(feature = "db")]
impl From<epigraph_db::AuthoredBy> for AuthoredByView {
    fn from(b: epigraph_db::AuthoredBy) -> Self {
        let papers = |v: Vec<epigraph_db::PaperAuthorship>| v.into_iter().map(Into::into).collect();
        let ingesters = |v: Vec<epigraph_db::Ingester>| v.into_iter().map(Into::into).collect();
        match b {
            epigraph_db::AuthoredBy::Agent(a) => {
                let f = FilerView::from(a.filer);
                let c = a.corroboration;
                Self::Agent {
                    agent: f.agent,
                    human: f.human,
                    prompt_snapshot: f.prompt_snapshot,
                    corroborated_by: papers(c.corroborated_by),
                    corroborated_by_truncated: c.corroborated_by_truncated,
                    ingesters: ingesters(c.ingesters),
                    ingesters_truncated: c.ingesters_truncated,
                }
            }
            epigraph_db::AuthoredBy::Literature(l) => {
                let c = l.corroboration;
                Self::Literature {
                    paper: l.paper.into(),
                    ingested_by: l.ingested_by.into(),
                    corroborated_by: papers(c.corroborated_by),
                    corroborated_by_truncated: c.corroborated_by_truncated,
                    ingesters: ingesters(c.ingesters),
                    ingesters_truncated: c.ingesters_truncated,
                }
            }
        }
    }
}

impl From<Claim> for ClaimResponse {
    fn from(claim: Claim) -> Self {
        Self {
            id: claim.id.into(),
            content: claim.content,
            truth_value: claim.truth_value.value(),
            agent_id: claim.agent_id.into(),
            trace_id: claim.trace_id.map(Into::into),
            created_at: claim.created_at,
            updated_at: claim.updated_at,
            privacy_tier: None,
            encrypted_content: None,
            encryption_epoch: None,
            group_id: None,
            labels: Vec::new(),
            was_created: false,
            authored_by: None,
            visibility: None,
            owner_group_id: None,
            visibility_note: None,
        }
    }
}

/// Pagination query parameters
#[derive(Deserialize, Debug)]
pub struct PaginationParams {
    /// Maximum number of items to return (default: 20, max: 100)
    #[serde(default = "default_limit")]
    pub limit: i64,
    /// Number of items to skip (default: 0)
    #[serde(default)]
    pub offset: i64,
    /// Optional search string to match against claim content
    #[serde(default)]
    pub search: Option<String>,
    /// Accepted for wire compatibility and DELIBERATELY IGNORED — `list_claims`
    /// never reads it. Identical in kind to [`GetClaimQuery::agent_id`]: the
    /// requester's identity comes from the bearer token, never from a query
    /// parameter.
    #[serde(default)]
    pub agent_id: Option<Uuid>,
    /// A membership ASSERTION `list_claims` verifies, not a visibility grant
    /// and not an RLS context. The session GUCs migration 077's policies read
    /// are stamped from the token-derived viewer, not from this field; supplying
    /// it can only 403 a request that would otherwise have succeeded. See
    /// [`GetClaimQuery::group_id`].
    #[serde(default)]
    pub group_id: Option<Uuid>,
}

/// Returns the default pagination limit.
///
/// Used by serde when deserializing `PaginationParams` without a limit field.
fn default_limit() -> i64 {
    DEFAULT_PAGE_LIMIT
}

/// Validated pagination parameters ready for database queries.
///
/// Contains bounds-checked limit and offset values.
#[derive(Debug, Clone, Copy)]
pub struct ValidatedPagination {
    /// Number of items to return, clamped to [MIN_PAGE_LIMIT, MAX_PAGE_LIMIT]
    pub limit: i64,
    /// Number of items to skip, guaranteed non-negative
    pub offset: i64,
}

impl ValidatedPagination {
    /// Validate and clamp pagination parameters.
    ///
    /// # Arguments
    /// * `params` - Raw pagination parameters from the request
    ///
    /// # Returns
    /// Validated pagination with bounds-checked values:
    /// - `limit` is clamped to [MIN_PAGE_LIMIT, MAX_PAGE_LIMIT]
    /// - `offset` is clamped to minimum of 0
    ///
    /// # Example
    /// ```rust,ignore
    /// let validated = ValidatedPagination::from_params(&params);
    /// assert!(validated.limit >= MIN_PAGE_LIMIT);
    /// assert!(validated.limit <= MAX_PAGE_LIMIT);
    /// assert!(validated.offset >= 0);
    /// ```
    #[must_use]
    pub fn from_params(params: &PaginationParams) -> Self {
        Self {
            limit: params.limit.clamp(MIN_PAGE_LIMIT, MAX_PAGE_LIMIT),
            offset: params.offset.max(0),
        }
    }
}

/// Paginated list response
#[derive(Serialize, Debug)]
pub struct PaginatedResponse<T> {
    pub items: Vec<T>,
    pub total: i64,
    pub limit: i64,
    pub offset: i64,
}

/// Maximum encrypted content size after base64 decode (64 KB)
const MAX_ENCRYPTED_CONTENT_SIZE: usize = 65_536;

/// Validate privacy tier fields on a CreateClaimRequest.
/// Returns the parsed privacy tier string ("public" if omitted).
#[cfg(feature = "db")]
fn validate_privacy_fields(req: &CreateClaimRequest) -> Result<&str, ApiError> {
    let tier = req.privacy_tier.as_deref().unwrap_or("public");

    match tier {
        // Narrowed to match migration 060's
        // `claim_encryption_privacy_tier_check CHECK (privacy_tier = 'fully_private')`.
        // Accepting `encrypted_content` here would bind straight through to
        // `ClaimEncryptionRepository::insert_conn` and surface as a 23514 → 500.
        "public" | "fully_private" => {}
        other => {
            return Err(ApiError::ValidationError {
                field: "privacy_tier".to_string(),
                reason: format!(
                    "Unknown privacy tier '{}'. Must be: public, fully_private",
                    other
                ),
            });
        }
    }

    if tier != "public" {
        if req.group_id.is_none() {
            return Err(ApiError::ValidationError {
                field: "group_id".to_string(),
                reason: "group_id required for encrypted/private claims".to_string(),
            });
        }
        let enc = req
            .encrypted_content
            .as_deref()
            .ok_or(ApiError::ValidationError {
                field: "encrypted_content".to_string(),
                reason: "encrypted_content required for encrypted/private claims".to_string(),
            })?;
        if enc.len() > MAX_ENCRYPTED_CONTENT_SIZE * 4 / 3 + 4 {
            return Err(ApiError::ValidationError {
                field: "encrypted_content".to_string(),
                reason: format!(
                    "encrypted_content exceeds {} bytes after decode",
                    MAX_ENCRYPTED_CONTENT_SIZE
                ),
            });
        }
        match req.encryption_epoch {
            None => {
                return Err(ApiError::ValidationError {
                    field: "encryption_epoch".to_string(),
                    reason: "encryption_epoch required for encrypted/private claims".to_string(),
                });
            }
            Some(e) if e < 0 => {
                return Err(ApiError::ValidationError {
                    field: "encryption_epoch".to_string(),
                    reason: "encryption_epoch must be >= 0".to_string(),
                });
            }
            _ => {}
        }
    }

    Ok(tier)
}

/// Create a new claim
///
/// POST /claims
///
/// Creates a new claim in the database. The claim must have:
/// - Non-empty content
/// - Valid agent_id (existing agent)
/// - Valid trace_id (existing reasoning trace)
/// - Optional initial_truth in [0.0, 1.0] (defaults to 0.5)
///
/// For encrypted claims (privacy_tier == "fully_private"):
/// - group_id, encrypted_content, and encryption_epoch are required
/// - Agent must be a live writer or admin of the specified group (a reader is
///   refused 403)
/// - encryption_epoch must match the group's current epoch
/// - Claim + encryption metadata are written atomically in a transaction
///
/// # Transport contract: this route is the RAW write (backlog 9cd904df)
///
/// It runs no semantic novelty gate and no calibrated truth seeding. MCP
/// `submit_claim` (and `batch_submit_claims` and `memorize`, which go through
/// the same gate) differ on both, and that difference is deliberate:
///
/// - **Novelty gate.** MCP suppresses a new claim that lies within
///   `novelty_threshold` cosine distance of an existing one and returns the
///   existing id (`epigraph_mcp::tools::novelty_gate::decide`). This route
///   inserts it. Its only dedup is exact: `(content_hash, agent_id)`, a 409
///   by default or the existing row with `if_not_exists: true`.
/// - **Truth seeding.** MCP seeds `truth_value` from `confidence` times the
///   calibrated evidence-type weight (`CalibrationConfig::get_evidence_type_weight`),
///   clamped to `[0.01, 0.99]`. This route stores `initial_truth` as given,
///   or 0.5 when it is omitted, and applies no weight.
///
/// The gate and the seeding are MCP-side steps that run before the claim
/// write. A client that wants either one calls MCP or applies it itself. The
/// same contract holds for `POST /api/v1/claims/batch`, which runs this
/// route's code once per item.
#[cfg(feature = "db")]
pub async fn create_claim(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    // Still `Option<Extension<..>>` rather than a required extractor: PR-07
    // replaces the whole `Option<AuthContext>` idiom with `ViewerExtractor`
    // across all 39 sites at once. Until then `create_claim_core` rejects
    // `None` explicitly rather than falling open.
    auth_ctx: Option<axum::Extension<crate::middleware::bearer::AuthContext>>,
    Json(request): Json<CreateClaimRequest>,
) -> Result<Json<ClaimResponse>, ApiError> {
    create_claim_core(
        &state,
        &viewer,
        auth_ctx.as_ref().map(|axum::Extension(a)| a),
        request,
    )
    .await
    .map(Json)
}

/// BLAKE3 of the `submitted` claim content, for the provenance row.
/// `stored_digest` is BLAKE3 of the `stored` content, already computed by
/// [`create_claim_core`]; when the two contents are the same (every tier but
/// fully_private, which stores a "[private]" placeholder) it is returned as
/// is rather than hashing the same bytes a second time (backlog 90e994f0).
#[cfg(feature = "db")]
fn provenance_content_digest(submitted: &str, stored: &str, stored_digest: [u8; 32]) -> [u8; 32] {
    if submitted == stored {
        stored_digest
    } else {
        epigraph_crypto::ContentHasher::hash(submitted.as_bytes())
    }
}

/// The body of `POST /api/v1/claims`, shared with `POST /api/v1/claims/batch`
/// (one call per item) so the two cannot drift. Opens and commits its own
/// transaction.
///
/// It runs no novelty gate and no calibrated truth seeding; see
/// [`create_claim`]'s "Transport contract" (backlog 9cd904df). Do not add
/// either one here without changing that documented contract.
#[cfg(feature = "db")]
pub(crate) async fn create_claim_core(
    state: &AppState,
    viewer: &epigraph_db::visibility::Viewer,
    auth_ctx: Option<&crate::middleware::bearer::AuthContext>,
    request: CreateClaimRequest,
) -> Result<ClaimResponse, ApiError> {
    // Bind the caller FIRST, then check its scope unconditionally.
    //
    // This is the prescribed shape from `tests/viewer_route_table_lint.rs`
    // (`let Some(..) = auth_ctx else { return Err(Unauthorized) }`), not the
    // `if let Some(..) = auth_ctx { check_scopes(..) }` idiom it registers as
    // fail-open. The move out of `create_claim` respelled that idiom over
    // `Option<&AuthContext>`, a spelling the lint's needles do not match, so
    // the site dropped out of its registers without being fixed; hoisting the
    // guard is what actually retires it. `None` is unreachable over HTTP
    // (`ViewerExtractor` and the bearer middleware 401 first), so the only
    // observable change is for a direct caller: `None` is now refused before
    // the privacy and content validation below rather than after it.
    let Some(ctx) = auth_ctx else {
        return Err(ApiError::Unauthorized {
            reason: "authentication required to create a claim".to_string(),
        });
    };
    crate::middleware::scopes::check_scopes(ctx, &["claims:write"])?;

    // Validate privacy fields first (needed to know if content check applies)
    let privacy_tier = validate_privacy_fields(&request)?;

    // S1 noun-claims-and-verb-edges validations:
    // (see docs/architecture/noun-claims-and-verb-edges.md)
    if request.if_not_exists {
        if privacy_tier != "public" {
            return Err(ApiError::ValidationError {
                field: "if_not_exists".to_string(),
                reason: "if_not_exists=true is only supported for privacy_tier=public; encrypted/private claims do not have a coherent cross-group dedup design (deferred to a future spec)".to_string(),
            });
        }
        if request.content_hash.is_some() {
            return Err(ApiError::ValidationError {
                field: "if_not_exists".to_string(),
                reason: "if_not_exists=true is incompatible with the content_hash override; new ingestion paths should compute hashes server-side".to_string(),
            });
        }
    }

    // Derivation evidence copies the parent's text into an evidence row that
    // inherits THIS claim's tenancy; only a public claim has a coherent
    // answer for that, and the encrypted tiers have their own evidence path.
    if let Some(ref d) = request.derived_from {
        if privacy_tier != "public" {
            return Err(ApiError::ValidationError {
                field: "derived_from".to_string(),
                reason: "derived_from is only supported for privacy_tier=public".to_string(),
            });
        }
        // `method` lands verbatim in a public evidence row every viewer reads
        // through lineage/provenance, so it is a short machine name
        // (`decompose_claims`), never free text.
        if !is_derivation_method_name(&d.method) {
            return Err(ApiError::ValidationError {
                field: "derived_from.method".to_string(),
                reason: format!(
                    "derived_from.method must be 1-{DERIVATION_METHOD_MAX_LEN} characters \
                     of [a-z_]"
                ),
            });
        }
    }

    // Validate content is not empty (skip for fully_private — content will be overridden to "[private]")
    if privacy_tier != "fully_private" && request.content.trim().is_empty() {
        return Err(ApiError::ValidationError {
            field: "content".to_string(),
            reason: "Content cannot be empty".to_string(),
        });
    }

    // Refuse labels-at-creation carrying an unexpanded shell variable. Checked
    // here with the other 400s rather than at the `UPDATE claims SET labels`
    // below, so the request is refused before the claim row is written.
    epigraph_db::reject_unexpanded_labels(&request.labels).map_err(|e| {
        ApiError::ValidationError {
            field: "labels".to_string(),
            reason: match e {
                epigraph_db::DbError::InvalidData { reason } => reason,
                other => other.to_string(),
            },
        }
    })?;

    // If encrypted, validate group membership and epoch
    if privacy_tier != "public" {
        let group_id = request.group_id.unwrap(); // safe: validated above

        // SECURITY: Use ONLY authenticated identity for membership check, never request body
        // Prefer agent_id, fall back to client_id (sub) for human clients
        let caller_agent_id = ctx.agent_id.unwrap_or(ctx.client_id);

        // Verify the caller is a LIVE member of the group that may WRITE into
        // it (backlog f712db53), on a connection stamped from its own viewer:
        // since migration 236 the live-membership definer answers only for the
        // stamped principal, and on an RLS-subject raw pool the old raw read
        // saw no row at all. The role is the caller's strongest live one: a
        // member derived from a role binding counts, a lapsed row does not. A
        // `reader` (explicit or derived) is refused here with a 403: it is not
        // in the viewer's writable set, so the stamped insert below would only
        // be refused by row security, which surfaced as a 500.
        let live_role = {
            let mut read = state.read_as(viewer).await.map_err(|e| {
                tracing::error!(
                    target: "tenancy.scoped_read",
                    error = %e,
                    handler = "create_claim_core",
                    "could not acquire a viewer-stamped connection"
                );
                ApiError::InternalError {
                    message: "Failed to acquire a scoped connection".to_string(),
                }
            })?;
            GroupMembershipRepository::get_member_role_conn(&mut read, group_id, caller_agent_id)
                .await
                .map_err(|e| ApiError::DatabaseError {
                    message: format!("Failed to check group membership: {e}"),
                })?
        };
        match live_role.as_deref() {
            None => {
                return Err(ApiError::Forbidden {
                    reason: "Agent is not a member of the specified group".to_string(),
                });
            }
            Some("admin" | "writer") => {}
            Some(role) => {
                return Err(ApiError::Forbidden {
                    reason: format!(
                        "Agent's role in the specified group is {role}; sealing a claim into \
                         it needs writer or admin"
                    ),
                });
            }
        }

        // Verify the claim is sealed under the group's CURRENT epoch, which is
        // `active` or — while a removal's re-key obligation is outstanding —
        // `rotating`. The strings below say "current" rather than "active"
        // because the row this accepts may be either, and an error that names
        // the wrong status sends the caller looking for a state the database
        // does not report.
        let current_epoch = GroupKeyEpochRepository::get_current_epoch(&state.db_pool, group_id)
            .await
            .map_err(|e| ApiError::DatabaseError {
                message: format!("Failed to query current epoch: {e}"),
            })?;
        let current_epoch_num = match current_epoch {
            Some(e) => e.epoch,
            None => {
                return Err(ApiError::ValidationError {
                    field: "encryption_epoch".to_string(),
                    reason: "No current epoch found for this group".to_string(),
                });
            }
        };
        if request.encryption_epoch.unwrap() != current_epoch_num {
            return Err(ApiError::ValidationError {
                field: "encryption_epoch".to_string(),
                reason: format!(
                    "Epoch {} is not the group's current epoch (current: {})",
                    request.encryption_epoch.unwrap(),
                    current_epoch_num,
                ),
            });
        }
    }

    // Validate and create truth value
    let initial_truth = request.initial_truth.unwrap_or(DEFAULT_INITIAL_TRUTH);
    let truth_value = TruthValue::new(initial_truth).map_err(|_| ApiError::ValidationError {
        field: "initial_truth".to_string(),
        reason: "Truth value must be between 0.0 and 1.0".to_string(),
    })?;

    // Resolve the author's public key from the OAuth2 AuthContext. One source,
    // no fallbacks.
    //
    // This chain used to have three more arms, each of which produced a claim
    // whose recorded author key was a lie:
    //
    //   * `verified_agent.public_key` — the legacy Ed25519 request-signing
    //     path. Its only writer (`middleware::require_signature`) is deleted.
    //   * `[0u8; 32]` when the token carried no `agent_id`.
    //   * `[0u8; 32]` when there was no credential at all.
    //
    // and a fourth that survived unremarked: `.unwrap_or([0u8; 32])` when the
    // `agent_id` named no row in `agents`. A zero public key is precisely the
    // served-with-no-principal shape this PR exists to remove — it is a valid
    // 32-byte value that no private key can ever sign for, so a claim carrying
    // one is permanently unverifiable and indistinguishable from every other
    // such claim.
    //
    // Every arm now resolves to 401. That is the right code rather than 403 or
    // 500 in all three cases: no credential, a credential with no principal,
    // and a credential naming a principal that does not exist are all "re-mint
    // your token", which is what RFC 6750 `invalid_token` means. (The
    // no-credential arm is the guard at the top of this function.)
    let Some(author_agent_id) = ctx.agent_id else {
        return Err(ApiError::Unauthorized {
            reason: "token carries no agent_id; re-authenticate to obtain a \
                     token bound to a principal"
                .to_string(),
        });
    };
    let public_key = epigraph_db::AgentRepository::get_by_id(
        &state.db_pool,
        AgentId::from_uuid(author_agent_id),
    )
    .await?
    .ok_or_else(|| ApiError::Unauthorized {
        reason: format!("token names agent {author_agent_id}, which does not exist"),
    })?
    .public_key;

    // For fully_private tier, override content to "[private]" (spec §5)
    let content_for_db = if privacy_tier == "fully_private" {
        "[private]".to_string()
    } else {
        request.content.clone()
    };

    // KNOWN AND DELIBERATELY UNCHANGED HERE: `claims.agent_id` comes from the
    // request BODY while `claims.public_key` comes from the TOKEN, so a caller
    // can record `(agent_id = X, public_key = key(Y))` — a pairing that looks
    // like a well-formed attribution to X but carries Y's key.
    //
    // This decoupling is older than PR-03: the pre-existing chain also read the
    // key from `ctx.agent_id` and the author from `request.agent_id`. PR-03
    // strictly reduces the number of lying shapes (it deletes the four
    // `[0u8; 32]` arms); it does not introduce this one and does not close it.
    //
    // Closing it is a wire-behaviour change with an in-repo consumer:
    // `crates/epigraph-cli/src/bin/decompose_claims.rs:243` posts atoms with
    // `agent_id = parent_agent_id` — the *parent claim's* author, not its own
    // principal — and it holds an opaque `EPIGRAPH_TOKEN` from which it cannot
    // learn its own agent id. Rejecting the mismatch here (403) breaks it with
    // no client-side remedy; silently overriding the field changes what that
    // tool records without telling it. Either is a decision about delegated
    // authorship, which is what `ownership` and the `Viewer` write half are
    // for, and it belongs with them rather than smuggled into a router
    // inversion.
    //
    // Until then: the body's `agent_id` is NOT a credential and never was, and
    // nothing downstream may treat it as one. What PR-03 does guarantee is that
    // the *key* is now always a real agent's key, resolved from an
    // authenticated principal.
    //
    // ── Server attestation (backlog 953d5707) ──
    //
    // With the API's signing key configured (`EPIGRAPH_API_SIGNING_KEY_FILE`,
    // the key its edge writers attest with), the server attests the row it
    // writes: a v1 claim signature over the digest the INSERT stores
    // (`blake3(content_for_db)`), recorded with the API's signer agent as
    // `claims.signer_id`, exactly as MCP `submit_claim` attests with its
    // server key. The signer is not the author: `claims.agent_id` stays the
    // body's author, and `verify_claim` checks the signature against
    // `signer_id`'s key. The claim carries the SIGNER's public key so the
    // repository's store gate (`v1_claim_signature_to_store`) verifies the
    // signature under it; `claims` has no public-key column, so the author's
    // key resolved above is not lost (it still proves the principal exists).
    //
    // What the signature attests is "this server recorded this row", not "the
    // author signed this content". With no key the row stays unsigned, as
    // before (no fail-closed boot), and `system_stats` counts it in
    // `claims_unsigned`.
    //
    // A `fully_private` row is NOT attested. It stores the constant
    // `[private]` placeholder, so a signature over it would cover nothing of
    // the sealed content, and (Ed25519 being deterministic) every sealed
    // claim would carry the same bytes while `verify_claim` and
    // `claims_signed` reported it as attested. It stays unsigned and is
    // counted as such.
    let attest = if privacy_tier == "fully_private" {
        None
    } else {
        state.edge_signing_key()
    };
    let row_key = attest.map_or(public_key, |k| k.signer.public_key());
    let mut claim = if let Some(trace_uuid) = request.trace_id {
        Claim::new_with_trace(
            content_for_db,
            AgentId::from_uuid(request.agent_id),
            row_key,
            TraceId::from_uuid(trace_uuid),
            truth_value,
        )
    } else {
        Claim::new(
            content_for_db,
            AgentId::from_uuid(request.agent_id),
            row_key,
            truth_value,
        )
    };
    // BLAKE3 of the STORED content (`content_for_db`, so the "[private]"
    // placeholder for the fully_private tier), computed ONCE and reused by the
    // attestation below, the (content_hash, agent_id) duplicate check and the
    // `content_hash` override check (backlog 90e994f0). It is NOT written to
    // `claim.content_hash` here: `Claim::new` leaves that [0u8; 32] and only
    // the attest path fills it, so the override must be compared against this
    // digest, never against `claim.content_hash` (which would accept 64 zeros).
    let content_digest = epigraph_crypto::ContentHasher::hash(claim.content.as_bytes());
    let attest_signer_id = attest.map(|k| {
        claim.content_hash = content_digest;
        claim.signature = Some(
            k.signer
                .sign_entity(epigraph_crypto::SignedEntity::Claim, &content_digest),
        );
        k.signer_id
    });
    // The provenance row hashes the SUBMITTED content. It equals the stored
    // content on every tier but fully_private, so `content_digest` is reused
    // there instead of hashing the same bytes again.
    let provenance_digest =
        provenance_content_digest(&request.content, &claim.content, content_digest);

    // Use a transaction for claim + encryption metadata atomicity, STAMPED
    // with the authenticated viewer: migration 122's claims trigger binds the
    // session principal whenever it differs from the body's `agent_id`, so the
    // caller must be bound and may name only an author of its own human. On
    // the raw pool the trigger saw no principal at all (and, once armed, now
    // refuses the write outright rather than checking the body's author).
    // ── Visibility (docs/tenancy/claim-visibility-controls.md) ──
    //
    // Plain tier only. Resolved for the AUTHENTICATED principal
    // (`author_agent_id`, never the body's `agent_id`, for the reason the
    // PR-16 block below gives), BEFORE the transaction: a team the caller writes
    // only through its human (D-V3) must be stamped into it.
    let resolved = if privacy_tier == "public" {
        let choice =
            match (request.visibility.as_deref(), &request.derived_from) {
                // A derivation of a PUBLIC parent stays public unless the caller
                // says otherwise (`decompose_claims` posts atoms this way).
                (None, Some(_)) => epigraph_core::VisibilityChoice::Public,
                (v, _) => epigraph_core::VisibilityChoice::parse(v, request.group_id).map_err(
                    |reason| ApiError::ValidationError {
                        field: "visibility".to_string(),
                        reason,
                    },
                )?,
            };
        if request.derived_from.is_some() && choice != epigraph_core::VisibilityChoice::Public {
            return Err(ApiError::ValidationError {
                field: "visibility".to_string(),
                reason: "derived_from is only supported for a public claim".to_string(),
            });
        }
        let mut conn = state
            .db_pool
            .acquire()
            .await
            .map_err(|e| ApiError::DatabaseError {
                message: format!("Failed to acquire a connection: {e}"),
            })?;
        Some(ClaimRepository::resolve_write_decl(&mut conn, author_agent_id, choice).await?)
    } else {
        if request.visibility.is_some() {
            return Err(ApiError::ValidationError {
                field: "visibility".to_string(),
                reason: "visibility applies to the plain tier; a fully_private claim is sealed \
                         into its group_id"
                    .to_string(),
            });
        }
        None
    };
    // A home group the resolution just PROVISIONED (`default_decl_for_author`
    // mints a personal group on a miss) is not in the viewer resolved at the
    // start of the request. A private claim written there would then be
    // invisible to this request's own dedup find, so a second identical item in
    // the same batch would land as a second row. Re-resolve the caller once in
    // that case. Production tokens are provisioned at mint (PR-02), so this is
    // the rare first-write path.
    let refreshed = match &resolved {
        Some(r)
            if r.decl.visibility_bind() == Some("group")
                && r.operator_grant.is_none()
                && viewer.principal() == Some(author_agent_id)
                && viewer.group_bind().is_some_and(|g| {
                    r.decl.owner_group_bind().is_some_and(|o| !g.contains(&o))
                }) =>
        {
            Some(epigraph_db::visibility::Viewer::resolve(&state.db_pool, author_agent_id).await?)
        }
        _ => None,
    };
    let viewer = refreshed.as_ref().unwrap_or(viewer);
    let granted = resolved
        .as_ref()
        .and_then(|r| r.operator_grant.as_ref())
        .and_then(|g| viewer.with_team_write_grant(g));
    let viewer = granted.as_ref().unwrap_or(viewer);
    let mut tx = state.begin_claim_write(viewer, "create_claim").await?;

    // ── Tenancy declaration (PR-16) ──
    //
    // THIS SURFACE ALREADY HAS A PRIVACY CHOICE, and the declaration must
    // follow it. `privacy_tier = "fully_private"` requires `group_id`, and the
    // block above has already verified — against the AUTHENTICATED identity,
    // never the request body — that the caller is a live member of that group
    // and that the group has an active key epoch.
    //
    // Declaring `('public', <author's personal group>)` on that path would be a
    // disclosure, not a cosmetic mismatch: the row would carry
    // `visibility = 'public'` while a `claim_encryption` row is written for it
    // a few lines below, so every authenticated agent could read the sealed
    // claim's labels, properties and existence. And it would be UNFIXABLE
    // in place — migration 074's `claims_block_widening` refuses to make a
    // sealed claim public on UPDATE, but it is a BEFORE UPDATE trigger and
    // cannot see an INSERT that starts out public. The row would have to be
    // unsealed to be corrected.
    //
    // For the public tier the declaration is the AUTHENTICATED PRINCIPAL's own
    // personal group, publicly visible: what the row carried before migration
    // 074 dropped the defaults, minus the world ownership §8.2 A4 forbids.
    //
    // NOT `claim.agent_id`, and that is a correction made in review. The block
    // above spells out at length that `claims.agent_id` comes from the request
    // BODY and is NOT a credential — `decompose_claims` deliberately posts
    // atoms under the parent claim's author — and that nothing downstream may
    // treat it as one. Deriving `owner_group_id` from it would have done
    // exactly that, and `owner_group_id` is the column PR-17's RLS predicate
    // keys on. Two concrete consequences of the body-derived version:
    //
    //   * a caller could place rows into a group it is not a member of, which
    //     is inert while the rows are `public` and becomes a disclosure the
    //     moment that group privatizes its corpus and the injected rows ride
    //     along;
    //   * `personal_group_of` MINTS a `groups` row and an admin
    //     `group_memberships` row when none exists, so a third-party agent
    //     could be provisioned as a side effect of an unrelated claim write.
    //
    // `author_agent_id` above is `ctx.agent_id`, already required, already
    // resolved against `agents`, and already the only identity this handler
    // trusts for the encrypted-tier membership check a few lines up. It also
    // cannot mint: PR-02's token mint has provisioned its personal group.
    //
    // Authorship and ownership can now disagree on a delegated write. That is
    // the correct direction of the two: `agent_id` records WHO SAID IT,
    // `owner_group_id` records WHO IS ACCOUNTABLE FOR THE ROW, and only the
    // second is a security decision. Closing the authorship half — checking the
    // caller MAY author as `request.agent_id` — is the write-side gate's, and
    // is recorded as `D-PR16-claim-authorship-is-not-a-credential`.
    //
    // Resolved inside the same transaction as the insert, so a rollback takes
    // any minted personal group with it.
    let decl = if let Some(r) = &resolved {
        // The plain tier: the caller's visibility, resolved above through
        // `resolve_write_decl` (which runs `default_decl_for_author` first).
        r.decl
    } else {
        // `validate_privacy_fields` above rejects a non-public tier with no
        // `group_id`, and the membership check has already run against it.
        epigraph_core::TenancyDecl::group(request.group_id.ok_or_else(|| {
            ApiError::ValidationError {
                field: "group_id".to_string(),
                reason: "group_id required for encrypted/private claims".to_string(),
            }
        })?)
    };

    // Persist claim — branch on if_not_exists per noun-claims-and-verb-edges S1.
    let (created_claim, was_created) = if request.if_not_exists {
        // A matched row is returned as it is: its signature (or its absence)
        // is another write's and is never rewritten.
        ClaimRepository::create_or_get_signed(&mut tx, viewer, &claim, decl, attest_signer_id)
            .await?
    } else {
        // create_strict's 409-on-duplicate contract relied on the
        // (content_hash, agent_id) UNIQUE constraint migration 013 added. It is
        // absent on the long-lived database (dropped out-of-band; 20+ identical
        // claims accumulated, bug c11c1295) and migration 150 drops it
        // everywhere (backlog 00f1a517), so create_strict silently INSERTs
        // duplicates. The contract is re-asserted here at the app layer:
        // lock_content_hash_agent, then a find, refusing a duplicate up front
        // with the same 409 the constraint would have produced.
        let agent_uuid: Uuid = claim.agent_id.into();
        let dup_conflict = || {
            ApiError::Conflict {
            reason: "claim already exists for this (content_hash, agent_id); use if_not_exists=true to retrieve it".to_string(),
        }
        };
        // The check is serialized, not just made: without the constraint two
        // concurrent requests both miss the find and both insert. The
        // transaction-scoped lock (the same key `create_or_get` takes, so the
        // two branches serialize against each other too) is held on `tx` until
        // this handler commits, so a racer's find runs after this row is
        // visible and answers 409 (backlog 00f1a517).
        //
        // NOT for the `fully_private` tier (backlog 55c12085). Its stored
        // content is the constant "[private]" (set above), so every such claim
        // by one author has the SAME `(content_hash, agent_id)`: the check
        // answered 409 to an author's second private claim, and
        // `if_not_exists=true` is refused for this tier, so there was no way to
        // write one. The digest of a placeholder says nothing about whether the
        // ciphertexts are duplicates, and the server cannot compare those.
        if privacy_tier != "fully_private" {
            ClaimRepository::lock_content_hash_agent(
                &mut tx,
                content_digest.as_slice(),
                agent_uuid,
            )
            .await?;
            if ClaimRepository::find_by_content_hash_and_agent(
                &mut tx,
                viewer,
                content_digest.as_slice(),
                agent_uuid,
            )
            .await?
            .is_some()
            {
                return Err(dup_conflict());
            }
        }
        match ClaimRepository::create_strict_signed(&mut tx, &claim, decl, attest_signer_id).await {
            Ok(c) => (c, true),
            // Belt-and-suspenders: if a unique constraint on the pair is ever
            // restored and a writer that bypassed the lock wins between the
            // check above and this INSERT, still surface 409 rather than a
            // generic 500.
            Err(epigraph_db::DbError::DuplicateKey { .. }) => return Err(dup_conflict()),
            Err(e) => return Err(e.into()),
        }
    };
    let claim_uuid = Uuid::from(created_claim.id);

    // Verify the optional content_hash and apply optional properties only when
    // we inserted a new row. Mutating an existing canonical noun-claim from a
    // different caller's request would bypass ownership/authorisation checks
    // and can clobber metadata that another agent set previously. See
    // docs/architecture/noun-claims-and-verb-edges.md §"if_not_exists semantics".
    if was_created {
        // `content_hash` is VERIFY-ONLY: it must equal the server-computed
        // BLAKE3(content) and is never written (the row already carries that
        // digest). A freshly-created claim can never already be a
        // compound/parent in a decomposes_to edge at insert time, so this
        // handler always operates on a non-compound claim.
        if let Some(ref hex_hash) = request.content_hash {
            let decoded = hex::decode(hex_hash).map_err(|_| ApiError::ValidationError {
                field: "content_hash".to_string(),
                reason: "content_hash must be valid hex (64 chars for BLAKE3)".to_string(),
            })?;
            // `content_digest`: BLAKE3(content_for_db), computed once above.
            if decoded.as_slice() != content_digest.as_slice() {
                return Err(ApiError::ValidationError {
                    field: "content_hash".to_string(),
                    reason: "content_hash override does not match BLAKE3(content); for non-compound claims the override must equal the server-computed hash of the claim content".to_string(),
                });
            }
        }

        if let Some(ref properties) = request.properties {
            sqlx::query("UPDATE claims SET properties = $1 WHERE id = $2")
                .bind(properties)
                .bind(claim_uuid)
                .execute(&mut *tx)
                .await
                .map_err(|e| ApiError::DatabaseError {
                    message: format!("Failed to set properties: {e}"),
                })?;
        }
    }

    // Apply optional labels within the same transaction.
    //
    // Guarded on `was_created` for the same reason the properties write above
    // is: on an `if_not_exists` dedup hit this handler returns a row
    // it did not create, and a caller-supplied label array must not rewrite that
    // row's labels. `policies.rs` keys on `'policy:active' = ANY(labels)`, so
    // an unguarded write here silently detaches a policy claim from the policy
    // list. Mirrors `submit.rs`, which already
    // guards the identical statement with `was_created && !labels.is_empty()`.
    if was_created && !request.labels.is_empty() {
        sqlx::query("UPDATE claims SET labels = $1 WHERE id = $2")
            .bind(&request.labels)
            .bind(claim_uuid)
            .execute(&mut *tx)
            .await
            .map_err(|e| ApiError::DatabaseError {
                message: format!("Failed to set labels: {e}"),
            })?;
    }

    // Derivation provenance (U041 option A), on BOTH arms: a dedup hit is a
    // re-applied plan line or a second parent stating the same atom, and each
    // still deserves its row. In the claim's own stamped transaction, so a
    // refused parent rolls the claim back with it and the evidence can never
    // exist without the claim (nor the claim, on this request, without it).
    if let Some(ref d) = request.derived_from {
        match epigraph_db::EvidenceRepository::record_derivation_conn(
            &mut tx,
            viewer,
            state.edge_signing_key(),
            claim_uuid,
            d.claim_id,
            &d.method,
        )
        .await?
        {
            epigraph_db::DerivationEvidence::ParentUnavailable => {
                // One answer for absent, retired, invisible and non-public:
                // the caller must not learn which.
                return Err(ApiError::ValidationError {
                    field: "derived_from.claim_id".to_string(),
                    reason: format!(
                        "derived_from.claim_id {} does not name a current public claim",
                        d.claim_id
                    ),
                });
            }
            epigraph_db::DerivationEvidence::Recorded(_)
            | epigraph_db::DerivationEvidence::AlreadyPresent
            | epigraph_db::DerivationEvidence::SelfReference => {}
        }
    }

    let mut encryption_response = (None, None, None, None);

    if privacy_tier != "public" {
        let group_id = request.group_id.unwrap();
        let epoch = request.encryption_epoch.unwrap();
        let encrypted_bytes = base64::engine::general_purpose::STANDARD
            .decode(request.encrypted_content.as_deref().unwrap())
            .map_err(|e| ApiError::ValidationError {
                field: "encrypted_content".to_string(),
                reason: format!("Invalid base64: {e}"),
            })?;

        if encrypted_bytes.len() > MAX_ENCRYPTED_CONTENT_SIZE {
            return Err(ApiError::ValidationError {
                field: "encrypted_content".to_string(),
                reason: format!(
                    "Decrypted content exceeds {} bytes",
                    MAX_ENCRYPTED_CONTENT_SIZE
                ),
            });
        }

        ClaimEncryptionRepository::insert_conn(
            &mut tx,
            claim_uuid,
            group_id,
            epoch,
            privacy_tier,
            &encrypted_bytes,
            None,
        )
        .await
        .map_err(|e| ApiError::DatabaseError {
            message: format!("Failed to insert claim encryption: {e}"),
        })?;

        encryption_response = (
            Some(privacy_tier.to_string()),
            request.encrypted_content.clone(),
            Some(epoch),
            Some(group_id),
        );
    }

    tx.commit().await.map_err(|e| ApiError::DatabaseError {
        message: format!("Failed to commit transaction: {e}"),
    })?;

    // Embed inline, best-effort. Mirrors POST /api/v1/submit/packet
    // (`routes/submit.rs::submit_packet`, step 8). Failures are warned but
    // never fail the claim create — embedding is recoverable via backfill;
    // the claim is not.
    // Skip embedding when privacy_tier != "public" — encrypted/fully_private
    // claims have placeholder or ciphertext content that wouldn't yield a
    // useful semantic vector.
    if privacy_tier == "public" && was_created {
        if let Some(embedder) = state.storing_embedding_service() {
            match embedder.generate(&request.content).await {
                Ok(embedding) => {
                    let pgvector_str = epigraph_db::pgvector_literal(&embedding);
                    // On the authority that wrote the claim (the caller's
                    // stamp), never the unstamped `db_pool`, where row
                    // security refused this UPDATE for every writer
                    // (`AppState::store_claim_embedding_as`).
                    match state
                        .store_claim_embedding_as(
                            viewer,
                            claim_uuid,
                            &pgvector_str,
                            "create_claim.embed",
                        )
                        .await
                    {
                        Ok(true) => tracing::debug!(
                            claim_id = %claim_uuid,
                            embedding_dim = embedding.len(),
                            "Generated and stored embedding on create_claim"
                        ),
                        Ok(false) => tracing::warn!(
                            claim_id = %claim_uuid,
                            "create_claim embedding matched no row (claim missing, sealed, \
                             superseded, or not writable by the caller); no vector stored"
                        ),
                        Err(e) => tracing::warn!(
                            claim_id = %claim_uuid,
                            error = %e,
                            "Failed to store embedding on create_claim"
                        ),
                    }
                }
                Err(e) => {
                    tracing::warn!(
                        claim_id = %claim_uuid,
                        error = %e,
                        "Failed to generate embedding on create_claim"
                    );
                }
            }
        } else {
            tracing::debug!(
                claim_id = %claim_uuid,
                "embedding_service not configured; create_claim skipping embed"
            );
        }
    }

    // Materialize edges (best-effort, after commit).
    //
    // A row this call CREATED gets its structural edges: `AUTHORED`, and
    // `HAS_TRACE` / `DERIVED_FROM` when the request names a trace / evidence.
    //
    // On an `if_not_exists` dedup hit `created_claim` is a row someone else
    // may own: `create_or_get` matches on `(content_hash, agent_id)`, and
    // `agent_id` is the request BODY's (see the note on `claim` above), so any
    // caller can name another agent's public claim. These statements run
    // after the commit, outside migration 122's trigger (no claims INSERT
    // happens), and an agent-sourced edge is world-owned, which migration 120
    // makes administrative: neither the caller nor the claim's owner can
    // retract it. Unguarded, a dedup hit let a caller hang `AUTHORED`,
    // `HAS_TRACE` and `DERIVED_FROM` edges off another tenant's claim, so a
    // dedup hit writes them only for the matched claim's AUTHOR.
    //
    // For that author a resubmission is itself an authorship event, so it
    // gets its own `AUTHORED` edge, as MCP's `submit_claim` emits on every
    // submission (`claim_helper::create_claim_idempotent`; backlog 4952d77a).
    // The author is the AUTHENTICATED principal (`author_agent_id`, never the
    // body's `agent_id`), and the matched row's `agent_id` must equal it.
    // `HAS_TRACE` / `DERIVED_FROM` are still not re-emitted on a resubmit
    // (docs/architecture/noun-claims-and-verb-edges.md, `if_not_exists`
    // semantics).
    let resubmitted_by_author =
        !was_created && Uuid::from(created_claim.agent_id) == author_agent_id;
    if was_created || resubmitted_by_author {
        let mut structural: Vec<(Uuid, &str, Uuid, &str, &str)> = if was_created {
            vec![(request.agent_id, "agent", claim_uuid, "claim", "AUTHORED")]
        } else {
            vec![(author_agent_id, "agent", claim_uuid, "claim", "AUTHORED")]
        };
        if was_created {
            if let Some(trace_uuid) = request.trace_id {
                structural.push((claim_uuid, "claim", trace_uuid, "trace", "HAS_TRACE"));
            }
            if let Some(evidence_id) = request.evidence_id {
                structural.push((claim_uuid, "claim", evidence_id, "evidence", "DERIVED_FROM"));
            }
        }
        // A group-visible claim (the team / private default,
        // docs/tenancy/claim-visibility-controls.md) is invisible to the
        // unstamped pool, so the edge trigger's reference check refuses these
        // inserts there and the `let _` below would drop them silently. Write
        // them as the caller that just wrote the claim, one transaction per
        // edge so one bad reference does not take the others with it (the
        // same best-effort contract as the public path).
        //
        // A dedup hit's row is the one the author wrote EARLIER, whose
        // visibility need not be the one this request asked for (a public
        // resubmit can match the author's private claim), so that arm always
        // writes as the caller: the author can see and reference its own row.
        let group_visible = resubmitted_by_author
            || resolved
                .as_ref()
                .is_some_and(|r| r.decl.visibility_bind() == Some("group"));
        for (source, source_type, target, target_type, relationship) in structural {
            if group_visible {
                let written = async {
                    let mut etx = state
                        .begin_claim_write(viewer, "create_claim_edges")
                        .await?;
                    epigraph_db::EdgeRepository::create_signed_conn(
                        &mut etx,
                        state.edge_signing_key(),
                        source,
                        source_type,
                        target,
                        target_type,
                        relationship,
                        None,
                        None,
                        None,
                    )
                    .await?;
                    etx.commit().await?;
                    Ok::<(), ApiError>(())
                }
                .await;
                if let Err(e) = written {
                    tracing::warn!(
                        claim_id = %claim_uuid,
                        relationship,
                        error = ?e,
                        "could not write a group-visible claim's structural edge"
                    );
                }
            } else {
                let _ = epigraph_db::EdgeRepository::create_signed(
                    &state.db_pool,
                    state.edge_signing_key(),
                    source,
                    source_type,
                    target,
                    target_type,
                    relationship,
                    None,
                    None,
                    None,
                )
                .await;
            }
        }
    }

    let mut response: ClaimResponse = created_claim.into();
    response.privacy_tier = encryption_response.0;
    response.encrypted_content = encryption_response.1;
    response.encryption_epoch = encryption_response.2;
    response.group_id = encryption_response.3;
    response.labels = request.labels;
    response.was_created = was_created;
    if let Some(r) = &resolved {
        // Read the stored tenancy back AS THE CALLER, on a transaction stamped
        // like the write's (`begin_claim_write`). On the raw application pool
        // a group-visible row is invisible, so the report would echo what was
        // asked and drop D-V4's note for a resubmit that matched the caller's
        // existing private or team claim. Nothing is written; the transaction
        // rolls back on drop.
        let report = async {
            let mut rtx = state
                .begin_claim_write(viewer, "create_claim_tenancy_report")
                .await?;
            Ok::<_, ApiError>(
                ClaimRepository::write_tenancy_report(&mut rtx, response.id, r, was_created)
                    .await?,
            )
        }
        .await;
        match report {
            Ok(rep) => {
                response.visibility = Some(rep.visibility.to_string());
                response.owner_group_id = Some(rep.owner_group_id);
                response.visibility_note = rep.note;
            }
            // The stamped read failed (begin, stamp or query): report what
            // was declared rather than fail a claim that is already written.
            Err(_) => {
                response.visibility = Some(r.resolved.to_string());
                response.owner_group_id = r.decl.owner_group_bind();
                response.visibility_note = r.note.clone();
            }
        }
    }

    // Record provenance chain of custody. Unconditional on the caller (`ctx`
    // is bound by the guard at the top of this function), but only for a row
    // this call created: the action recorded is "create", and on an
    // `if_not_exists` dedup hit nothing was.
    if was_created {
        // Content hash for provenance: BLAKE3 of the submitted content,
        // computed above (`provenance_digest`).
        // `provenance_log.provenance_sig` is the AGENT's signature over its
        // request body. An HTTP caller authenticates with a bearer token and
        // signs no body, so it is empty. The row-level attestation is a
        // different thing: the server's signature on the claim row itself
        // (`claims.signature` / `signer_id`, above, when the API has a key).
        let provenance_sig: &[u8] = &[];

        if let Err(e) = crate::middleware::provenance::record_provenance(
            &state.db_pool,
            ctx,
            "claim",
            claim_uuid,
            "create",
            &provenance_digest,
            provenance_sig,
            None,
        )
        .await
        {
            tracing::warn!(
                claim_id = %claim_uuid,
                error = %e,
                "Failed to record provenance for claim creation"
            );
        }
    }

    Ok(response)
}

/// Create a new claim (placeholder - no database)
///
/// POST /claims
///
/// Returns a placeholder response when DB is not enabled.
#[cfg(not(feature = "db"))]
pub async fn create_claim(
    State(_state): State<AppState>,
    Json(request): Json<CreateClaimRequest>,
) -> Result<Json<ClaimResponse>, ApiError> {
    // Validate content is not empty
    if request.content.trim().is_empty() {
        return Err(ApiError::ValidationError {
            field: "content".to_string(),
            reason: "Content cannot be empty".to_string(),
        });
    }

    // Validate initial_truth if provided
    if let Some(truth) = request.initial_truth {
        if !(0.0..=1.0).contains(&truth) {
            return Err(ApiError::ValidationError {
                field: "initial_truth".to_string(),
                reason: "Truth value must be between 0.0 and 1.0".to_string(),
            });
        }
    }

    // Return placeholder response (no DB available)
    let now = chrono::Utc::now();
    let response = ClaimResponse {
        id: Uuid::new_v4(),
        content: request.content,
        truth_value: request.initial_truth.unwrap_or(DEFAULT_INITIAL_TRUTH),
        agent_id: request.agent_id,
        trace_id: request.trace_id,
        created_at: now,
        updated_at: now,
        privacy_tier: None,
        encrypted_content: None,
        encryption_epoch: None,
        group_id: None,
        labels: Vec::new(),
        was_created: false,
        authored_by: None,
        visibility: None,
        owner_group_id: None,
        visibility_note: None,
    };

    Ok(Json(response))
}

/// Query parameters for `get_claim`.
///
/// NEITHER FIELD WIDENS WHAT THE CALLER MAY SEE. Both are named for a
/// post-fetch filtering pass that no longer exists; the doc is corrected here
/// rather than the fields removed, because removing them is a wire-contract
/// change with its own acceptance.
#[derive(Deserialize, Debug, Default)]
pub struct GetClaimQuery {
    /// Accepted for wire compatibility and DELIBERATELY IGNORED — the handler
    /// never reads it. The requester's identity comes from the bearer token
    /// (see the `SECURITY:` comment in `get_claim`), so a query parameter can
    /// neither select nor widen a principal.
    #[serde(default)]
    pub agent_id: Option<Uuid>,
    /// A membership ASSERTION the handler verifies, not a visibility grant.
    /// When present, `get_claim` checks that the authenticated principal
    /// belongs to this group and returns 403 otherwise; it grants no additional
    /// visibility, because the viewer's group set is resolved from the token by
    /// `Viewer::resolve` and never from this parameter. Its only reachable
    /// effect is to narrow — supplying it can 403 a request that would
    /// otherwise have succeeded.
    #[serde(default)]
    pub group_id: Option<Uuid>,
}

/// Get a claim by ID
///
/// GET /claims/:id
///
/// Returns the claim if found, or 404 if not found.
///
/// THERE IS NO CONTENT-REDACTION PASS. Filtering happens inside
/// `ClaimRepository::get_by_id_with_labels`'s spliced viewer predicate, so a claim the
/// caller may not read is 404 — never a 200 whose `content` has been blanked.
/// (The post-fetch pass this doc used to describe was deleted with
/// `access_control` in PR-14; see the comment at the end of the handler body.)
#[cfg(feature = "db")]
pub async fn get_claim(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Query(params): Query<GetClaimQuery>,
    auth_ctx: Option<axum::Extension<crate::middleware::bearer::AuthContext>>,
) -> Result<Json<ClaimResponse>, ApiError> {
    let claim_id = ClaimId::from_uuid(id);

    // A VIEWER-STAMPED connection, replacing a bare `db_pool.begin()`. The
    // two statements below share one connection, and that
    // connection also carries the session GUCs migration 077's `claims` and
    // `claim_encryption` policies read, so the policy and the in-query `$V`
    // predicate describe the same group set instead of disagreeing.
    //
    // THE GUC-HYGIENE PROPERTY THE OLD COMMENT CLAIMED STILL HOLDS, BY A
    // DIFFERENT MECHANISM, AND THE COMMENT IS REWRITTEN RATHER THAN DELETED SO
    // IT DOES NOT BECOME A FALSE CLAIM. `ScopedRead` is a transaction under
    // `SessionGucMode::Transaction` (rolled back on drop, exactly as before) and
    // a pooled connection under `Session`, where the settings are removed by the
    // pool's `after_release` scrub, installed at pool construction. Neither arm
    // can leak a setting to the next borrower. No `commit()` is needed on
    // either: this is a read.
    let mut read = state.read_as(&viewer).await.map_err(|e| {
        tracing::error!(
            target: "tenancy.scoped_read",
            error = %e,
            handler = "get_claim",
            "could not acquire a viewer-stamped connection"
        );
        ApiError::InternalError {
            message: "Failed to acquire a scoped connection".to_string(),
        }
    })?;

    // If group_id provided, verify the caller is a LIVE member of it
    // (backlog f712db53), on this same stamped connection: see the module
    // doc. SECURITY: the authenticated identity only, never a query-param
    // agent_id. The `client_id` fallback cannot diverge from the principal
    // `read_as` stamped: `ViewerExtractor` rejects a token with no agent.
    if let Some(group_id) = params.group_id {
        let caller_agent_id = auth_ctx
            .as_ref()
            .and_then(|axum::Extension(ctx)| ctx.agent_id.or(Some(ctx.client_id)));
        let Some(agent_id) = caller_agent_id else {
            return Err(ApiError::Forbidden {
                reason: "Authentication required to access group-scoped claims".to_string(),
            });
        };
        let is_member = GroupMembershipRepository::is_member_conn(&mut read, group_id, agent_id)
            .await
            .map_err(|e| ApiError::DatabaseError {
                message: format!("Failed to check group membership: {e}"),
            })?;
        if !is_member {
            return Err(ApiError::Forbidden {
                reason: "Agent is not a member of the specified group".to_string(),
            });
        }
    }

    // The row AND its labels in ONE spliced statement. Labels used to be a
    // second `SELECT unnest(labels) …` whose error was `.unwrap_or_default()`-ed
    // into `labels: []` — a 200 indistinguishable from an unlabelled claim —
    // and, as two statements under READ COMMITTED, not one snapshot with the
    // row (drain unit U008, backlog `1e6efd2d` residual). A failed read now
    // fails the request. `get_by_id_with_labels` projects the same columns
    // `get_by_id_conn` did (retirement state and crypto columns post-fixed) plus
    // `c.labels`, under the same `{VISIBILITY:c}` predicate.
    let (claim, labels) = ClaimRepository::get_by_id_with_labels(&mut *read, &viewer, claim_id)
        .await?
        .ok_or_else(|| ApiError::NotFound {
            entity: "Claim".to_string(),
            id: id.to_string(),
        })?;

    // Encryption metadata, on the same stamped connection
    let encryption = ClaimEncryptionRepository::get_by_claim_id_conn(&mut read, id)
        .await
        .map_err(|e| ApiError::DatabaseError {
            message: format!("Failed to query claim encryption: {e}"),
        })?;

    // Who wrote it, on the same stamped connection: the asserting documents'
    // authors under this caller's edge visibility, the filer's human from its
    // binding, the prompt snapshot through the audience
    // `PROMPT_SNAPSHOT_AUDIENCE` names (ruled: the prompt-history gate).
    // Only reached for a claim the caller has just read.
    let authored_by = epigraph_db::AuthoredByRepository::for_claim(
        &mut read,
        &viewer,
        claim.id.as_uuid(),
        claim.agent_id.as_uuid(),
        claim.created_at,
        epigraph_db::PROMPT_SNAPSHOT_AUDIENCE,
    )
    .await?;

    // Whether the caller may read the trace the claim names, on the same
    // stamped connection: a claim's `trace_id` is a bare FK, and a trace
    // private to another group can hang off a public claim. Unreadable, the
    // body's `trace_id` is null, the same answer as no trace and the answer
    // `POST /api/v1/claims/batch-get` gives (backlog b3d3049b). This changed
    // GET's wire: it used to name the trace whatever the trace's own tenancy.
    let trace_readable = match claim.trace_id {
        Some(t) => {
            let t: Uuid = t.into();
            epigraph_db::ReasoningTraceRepository::readable_ids(&mut *read, &viewer, &[t])
                .await?
                .contains(&t)
        }
        None => true,
    };

    drop(read);

    let mut response = claim_response_for_read(claim, labels, encryption, trace_readable);
    // GET only: `POST /api/v1/claims/batch-get` shares the body above and
    // carries no `authored_by` (the field is omitted there).
    response.authored_by = Some(authored_by.into());

    // No redaction pass. `get_by_id_with_labels` above already ran under `&viewer`,
    // so reaching this line means the claim is readable; the post-pass that
    // used to overwrite `response.content` here could only ever downgrade a row
    // the viewer had ALREADY been allowed to fetch, and its absence-vs-blanking
    // disagreement with the `ok_or_else` 404 above is exactly the
    // confirmation oracle PR-14 removes.
    Ok(Json(response))
}

/// The `GET /api/v1/claims/:id` body for a claim the caller has already been
/// allowed to read. Shared with `POST /api/v1/claims/batch-get` so the two
/// cannot drift.
///
/// `trace_readable` is whether the caller may read the trace `claim.trace_id`
/// names; when false the body's `trace_id` is null, the same answer as no
/// trace.
#[cfg(feature = "db")]
pub(crate) fn claim_response_for_read(
    claim: Claim,
    labels: Vec<String>,
    encryption: Option<epigraph_db::ClaimEncryptionRow>,
    trace_readable: bool,
) -> ClaimResponse {
    let mut response: ClaimResponse = claim.into();
    response.labels = labels;

    if let Some(enc) = encryption {
        response.privacy_tier = Some(enc.privacy_tier);
        response.encrypted_content =
            Some(base64::engine::general_purpose::STANDARD.encode(&enc.encrypted_content));
        response.encryption_epoch = Some(enc.epoch);
        response.group_id = Some(enc.group_id);
    }

    if !trace_readable {
        response.trace_id = None;
    }
    response
}

/// Get a claim by ID (placeholder - no database)
///
/// GET /claims/:id
///
/// Returns a placeholder response when DB is not enabled.
#[cfg(not(feature = "db"))]
pub async fn get_claim(
    State(_state): State<AppState>,
    Path(id): Path<Uuid>,
    Query(_params): Query<GetClaimQuery>,
) -> Result<Json<ClaimResponse>, ApiError> {
    // Return placeholder response (no DB available)
    let now = chrono::Utc::now();
    let response = ClaimResponse {
        id,
        content: "Placeholder claim content".to_string(),
        truth_value: 0.75,
        agent_id: Uuid::new_v4(),
        trace_id: Some(Uuid::new_v4()),
        created_at: now,
        updated_at: now,
        privacy_tier: None,
        encrypted_content: None,
        encryption_epoch: None,
        group_id: None,
        labels: Vec::new(),
        was_created: false,
        authored_by: None,
        visibility: None,
        owner_group_id: None,
        visibility_note: None,
    };

    Ok(Json(response))
}

/// List claims with pagination
///
/// GET /claims?limit=20&offset=0
///
/// Returns a paginated list of claims ordered by creation date (newest first).
#[cfg(feature = "db")]
pub async fn list_claims(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    Query(params): Query<PaginationParams>,
    auth_ctx: Option<axum::Extension<crate::middleware::bearer::AuthContext>>,
) -> Result<Json<PaginatedResponse<ClaimResponse>>, ApiError> {
    let pagination = ValidatedPagination::from_params(&params);

    // A VIEWER-STAMPED connection, replacing a bare `db_pool.begin()`. The
    // statements below still share one connection, and that connection now
    // carries the session GUCs migration 077's policies read, so the policy and
    // the in-query `$V` predicate describe the same group set. The
    // rollback-on-drop the previous comment relied on for GUC hygiene still
    // holds and is restated on `get_claim`; it is not deleted silently.
    //
    // THE LIST AND THE COUNT SHARING ONE CONNECTION IS NOW LOAD-BEARING FOR
    // MORE THAN STYLE: they are two separate statements feeding one paginated
    // answer, and a `total` computed under a different tenancy stamp from
    // `items` would produce a page count the page itself contradicts.
    let mut read = state.read_as(&viewer).await.map_err(|e| {
        tracing::error!(
            target: "tenancy.scoped_read",
            error = %e,
            handler = "list_claims",
            "could not acquire a viewer-stamped connection"
        );
        ApiError::InternalError {
            message: "Failed to acquire a scoped connection".to_string(),
        }
    })?;

    // If group_id provided, verify the caller is a LIVE member of it
    // (backlog f712db53), on this same stamped connection: see the module
    // doc. SECURITY: the authenticated identity only, never a query-param
    // agent_id. The `client_id` fallback cannot diverge from the principal
    // `read_as` stamped: `ViewerExtractor` rejects a token with no agent.
    if let Some(group_id) = params.group_id {
        let caller_agent_id = auth_ctx
            .as_ref()
            .and_then(|axum::Extension(ctx)| ctx.agent_id.or(Some(ctx.client_id)));
        let Some(agent_id) = caller_agent_id else {
            return Err(ApiError::Forbidden {
                reason: "Authentication required to access group-scoped claims".to_string(),
            });
        };
        let is_member = GroupMembershipRepository::is_member_conn(&mut read, group_id, agent_id)
            .await
            .map_err(|e| ApiError::DatabaseError {
                message: format!("Failed to check group membership: {e}"),
            })?;
        if !is_member {
            return Err(ApiError::Forbidden {
                reason: "Agent is not a member of the specified group".to_string(),
            });
        }
    }

    let claims = ClaimRepository::list_conn(
        &mut read,
        &viewer,
        pagination.limit,
        pagination.offset,
        params.search.as_deref(),
    )
    .await?;
    let total = ClaimRepository::count_conn(&mut read, &viewer, params.search.as_deref()).await?;

    let mut items: Vec<ClaimResponse> = claims.into_iter().map(Into::into).collect();

    // Labels for all listed claims in one viewer-spliced repo read, on the same
    // stamped connection. This was an inline, unspliced
    // `SELECT id, unnest(labels) …` whose error was `.unwrap_or_default()`-ed
    // into every item answering `labels: []` (drain unit U008, backlog
    // `1e6efd2d` residual); a failed read now fails the request.
    if !items.is_empty() {
        let claim_ids: Vec<Uuid> = items.iter().map(|i| i.id).collect();
        let mut labels_map = ClaimRepository::labels_by_ids(&mut *read, &viewer, &claim_ids)
            .await
            .map_err(|e| ApiError::DatabaseError {
                message: format!("Failed to query labels: {e}"),
            })?;
        for item in &mut items {
            item.labels = labels_map.remove(&item.id).unwrap_or_default();
        }
    }

    // Fetch encryption metadata on the SAME stamped connection, so the tenancy
    // context that selected `items` is still the one in force.
    if !items.is_empty() {
        for item in &mut items {
            if let Ok(Some(enc)) =
                ClaimEncryptionRepository::get_by_claim_id_conn(&mut read, item.id).await
            {
                item.privacy_tier = Some(enc.privacy_tier);
                item.encrypted_content =
                    Some(base64::engine::general_purpose::STANDARD.encode(&enc.encrypted_content));
                item.encryption_epoch = Some(enc.epoch);
                item.group_id = Some(enc.group_id);
            }
        }
    }

    drop(read);

    // No redaction pass: `ClaimRepository::list_conn` was already spliced with
    // `&viewer`, so a row the caller may not read is not in `items` at all.
    Ok(Json(PaginatedResponse {
        items,
        total,
        limit: pagination.limit,
        offset: pagination.offset,
    }))
}

/// Query keys `GET /claims` receives but has no predicate for.
///
/// [`PaginationParams`] carries no `deny_unknown_fields`, so each of these
/// used to be dropped in silence: `?created_after=2999-…` answered the
/// unfiltered newest-first page with the whole visible corpus as `total`, an
/// answer that looks filtered and is not. They are the
/// filters the two endpoints that DO honour them accept, so a caller sending
/// one plainly meant it. Every other key stays accepted: a blanket
/// `deny_unknown_fields` would break callers that send harmless extras, and
/// `agent_id` is accepted-and-ignored for wire compatibility.
#[cfg(feature = "db")]
const LEGACY_LIST_UNHONORED_FILTERS: &[&str] = &[
    "label",
    "labels",
    "tags",
    "exclude_labels",
    "created_after",
    "created_before",
    "date",
    "truth_min",
    "truth_max",
    "is_current",
    "exclude_agent_id",
    "sort_by",
    "sort_order",
    "content_contains",
    "methodology",
    "evidence_type",
];

/// Refuse the first query key in `unhonored` with a 400 naming it, rather than
/// let a listing handler drop a filter it cannot apply and answer as if it had.
///
/// Reads the raw query string, so it sees keys the typed `Query<…>` struct has
/// no field for (which is exactly the set it exists to catch).
#[cfg(feature = "db")]
pub(crate) fn refuse_unhonored_filters(
    raw_query: Option<&str>,
    unhonored: &[&str],
    hint: &str,
) -> Result<(), ApiError> {
    let Some(raw) = raw_query else {
        return Ok(());
    };
    for (key, _) in url::form_urlencoded::parse(raw.as_bytes()) {
        // `labels[]=x` and `Label=x` are the same intent as `labels=x`; serde
        // drops them just as silently, so they are refused the same way.
        let key = key.strip_suffix("[]").unwrap_or(&key).to_ascii_lowercase();
        if let Some(name) = unhonored.iter().find(|name| **name == key) {
            return Err(ApiError::ValidationError {
                field: (*name).to_string(),
                reason: format!(
                    "`{name}` is not a filter this endpoint applies, so it would be \
                     silently ignored. {hint}"
                ),
            });
        }
    }
    Ok(())
}

/// The handler `GET /claims` is routed to: [`list_claims`] behind a refusal of
/// the filters it cannot honour ([`LEGACY_LIST_UNHONORED_FILTERS`]).
///
/// A wrapper rather than an extra extractor on `list_claims` itself so that
/// handler's signature, which tests call directly, is unchanged.
#[cfg(feature = "db")]
pub async fn list_claims_route(
    viewer: crate::middleware::bearer::ViewerExtractor,
    state: State<AppState>,
    axum::extract::RawQuery(raw_query): axum::extract::RawQuery,
    params: Query<PaginationParams>,
    auth_ctx: Option<axum::Extension<crate::middleware::bearer::AuthContext>>,
) -> Result<Json<PaginatedResponse<ClaimResponse>>, ApiError> {
    refuse_unhonored_filters(
        raw_query.as_deref(),
        LEGACY_LIST_UNHONORED_FILTERS,
        "GET /claims applies only limit, offset, search and group_id. Use GET \
         /api/v1/claims for time, truth, currency, author and sort filters, or GET \
         /api/v1/claims/by-labels for label filters.",
    )?;
    list_claims(viewer, state, params, auth_ctx).await
}

/// List claims with pagination (placeholder - no database)
///
/// GET /claims?limit=20&offset=0
///
/// Returns an empty list when DB is not enabled.
#[cfg(not(feature = "db"))]
pub async fn list_claims(
    State(_state): State<AppState>,
    Query(params): Query<PaginationParams>,
) -> Result<Json<PaginatedResponse<ClaimResponse>>, ApiError> {
    let pagination = ValidatedPagination::from_params(&params);

    Ok(Json(PaginatedResponse {
        items: vec![],
        total: 0,
        limit: pagination.limit,
        offset: pagination.offset,
    }))
}

// =============================================================================
// EVIDENCE BY CLAIM
// =============================================================================

/// Evidence response matching the UI's Evidence interface
#[derive(Debug, Serialize)]
pub struct EvidenceResponse {
    pub id: String,
    pub claim_id: String,
    pub content: String,
    pub content_hash: String,
    pub source_url: Option<String>,
    pub evidence_type: String,
    pub created_at: String,
}

/// List evidence for a specific claim
///
/// GET /api/v1/claims/:id/evidence
#[cfg(feature = "db")]
pub async fn list_claim_evidence(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    Path(claim_id): Path<Uuid>,
) -> Result<Json<Vec<EvidenceResponse>>, ApiError> {
    let mut read = state.read_as(&viewer).await.map_err(|e| {
        tracing::error!(
            target: "tenancy.scoped_read",
            error = %e,
            handler = "list_claim_evidence",
            "could not acquire a viewer-stamped connection"
        );
        ApiError::InternalError {
            message: "Failed to acquire a scoped connection".to_string(),
        }
    })?;

    let evidence_list =
        EvidenceRepository::get_by_claim(&mut *read, &viewer, ClaimId::from_uuid(claim_id)).await?;

    let responses: Vec<EvidenceResponse> = evidence_list
        .into_iter()
        .map(|e| {
            let (evidence_type, source_url) = match &e.evidence_type {
                EvidenceType::Document { source_url, .. } => {
                    ("empirical".to_string(), source_url.clone())
                }
                EvidenceType::Observation { .. } => ("empirical".to_string(), None),
                EvidenceType::Testimony { source, .. } => {
                    ("testimonial".to_string(), Some(source.clone()))
                }
                EvidenceType::Literature { doi, .. } => {
                    ("analytical".to_string(), Some(doi.clone()))
                }
                EvidenceType::Consensus { .. } => ("statistical".to_string(), None),
                EvidenceType::Figure { doi, .. } => ("figure".to_string(), Some(doi.clone())),
                EvidenceType::Dataset { root_uri, .. } => {
                    ("dataset".to_string(), Some(root_uri.clone()))
                }
            };

            EvidenceResponse {
                id: Uuid::from(e.id).to_string(),
                claim_id: Uuid::from(e.claim_id).to_string(),
                content: e.raw_content.unwrap_or_default(),
                content_hash: hex::encode(e.content_hash),
                source_url,
                evidence_type,
                created_at: e.created_at.to_rfc3339(),
            }
        })
        .collect();

    Ok(Json(responses))
}

#[cfg(not(feature = "db"))]
pub async fn list_claim_evidence(
    State(_state): State<AppState>,
    Path(_claim_id): Path<Uuid>,
) -> Result<Json<Vec<EvidenceResponse>>, ApiError> {
    Ok(Json(vec![]))
}

#[derive(Debug, Deserialize)]
pub struct NeedingEmbeddingsQuery {
    /// Max claims to return (default 100, max 500)
    pub limit: Option<i64>,
}

/// GET /api/v1/claims/needing-embeddings
///
/// Returns claims with NULL embeddings for the caller to process
/// through an embedding service and write back.
///
/// # Authorization
///
/// Requires `claims:admin`. This is a **maintenance** endpoint: it enumerates
/// claim ids AND raw content corpus-wide, ordered by an internal invariant
/// (which rows the embedder has not reached yet), and it sat in the anonymous
/// router until PR-03. `claims:read` is not enough — the result set is a
/// worklist for an operator's backfill job, not a query anyone would ask.
#[cfg(feature = "db")]
pub async fn find_claims_needing_embeddings(
    State(state): State<AppState>,
    _admin: crate::middleware::bearer::RequireScopeAdmin,
    Query(params): Query<NeedingEmbeddingsQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let limit = params.limit.unwrap_or(100).min(500);
    // MAINTENANCE ROUTE, not a content read. A `ViewerExtractor` here would be
    // wrong in the dangerous direction: the caller's group set would decide
    // which rows the embedder is told about, so every claim outside the
    // operator's own groups would stay unembedded forever and semantic recall
    // would go quietly blind for those tenants. `claims:admin` is the gate; the
    // read itself runs under `SystemReason::EmbeddingBackfill`.
    //
    // The lease comes from `AppState::maintenance_viewer` rather than being
    // minted here, because `tests/no_bypass_in_handlers.rs` bans the literals
    // `Viewer::system(` and `MaintenanceLease` under `routes/` — correctly.
    //
    // THE STATEMENT RUNS ON `maint_conn`, NOT ON `state.db_pool`. That is the
    // whole substance of this call site. A bypass viewer emits no predicate, so
    // once RLS is active the connection decides what the enumerator sees;
    // holding the privileged connection and then querying the application pool
    // would return an empty worklist and HTTP 200 — the silent no-op shape,
    // with the operator's backfill quietly told there is nothing to embed. It
    // is also the exact privileged-viewer/ordinary-pool hybrid PR-15 deleted
    // from the CLI fleet, which is why the repo method takes an executor rather
    // than a `&PgPool`.
    //
    // Operator decision D9 (batch W12a): a request-serving `server` holds no
    // maintenance connection, so this answers 501 MOVED, naming the operator
    // CLI (`embed_backfill`) that enumerates and embeds on its own maintenance
    // DSN. The gate is `AppState::maintenance_viewer`'s, so it holds on a
    // superuser application DSN too.
    let mut session = state
        .maintenance_viewer(epigraph_db::visibility::SystemReason::EmbeddingBackfill)
        .await
        .map_err(|e| match e {
            crate::state::MaintenanceViewerError::NotServed => {
                ApiError::moved_to_cli("find_claims_needing_embeddings", "embed_backfill")
            }
            crate::state::MaintenanceViewerError::Db(e) => ApiError::DatabaseError {
                message: e.to_string(),
            },
        })?;
    // `split` and not two separate accessors: the repo call needs the connection
    // mutably and the viewer immutably at the same moment, which one `&mut`
    // borrow of the session cannot otherwise express.
    let (maint_conn, viewer) = session.split();
    let claims = ClaimRepository::find_claims_needing_embeddings(&mut *maint_conn, viewer, limit)
        .await
        .map_err(|e| ApiError::DatabaseError {
            message: e.to_string(),
        })?;

    Ok(Json(serde_json::json!({
        "claims": claims.iter().map(|(id, content)| {
            serde_json::json!({"id": id, "content": content})
        }).collect::<Vec<_>>(),
        "count": claims.len(),
    })))
}

#[cfg(not(feature = "db"))]
pub async fn find_claims_needing_embeddings(
    State(_state): State<AppState>,
    _admin: crate::middleware::bearer::RequireScopeAdmin,
    Query(_params): Query<NeedingEmbeddingsQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(serde_json::json!({
        "claims": [],
        "count": 0,
        "status": "stub"
    })))
}

// =============================================================================
// UPDATE CLAIM
// =============================================================================

/// Request to update an existing claim
#[derive(Deserialize)]
pub struct UpdateClaimRequest {
    /// New truth value in [0.0, 1.0]
    pub truth_value: Option<f64>,
    /// New trace_id to associate with this claim
    pub trace_id: Option<Uuid>,
    /// Optional embedding vector (reserved for future use)
    pub embedding: Option<Vec<f32>>,
    /// Optional JSONB properties (reserved for future use)
    pub properties: Option<serde_json::Value>,
}

/// Request body for PATCH /api/v1/claims/:id
///
/// All fields are optional. Only provided fields are updated.
/// `properties` is merged (JSONB `||`) — existing keys not in the patch are preserved.
/// `add_labels` / `remove_labels` follow the same semantics as PATCH /labels.
#[derive(Deserialize, Debug, utoipa::ToSchema)]
pub struct PatchClaimRequest {
    /// New trace_id to link to this claim.
    pub trace_id: Option<Uuid>,
    /// Properties to merge into the claim's JSONB properties column.
    /// Keys in this object overwrite matching keys; unmentioned keys are preserved.
    pub properties: Option<serde_json::Value>,
    /// Labels to add (idempotent).
    #[serde(default)]
    pub add_labels: Option<Vec<String>>,
    /// Labels to remove (idempotent).
    #[serde(default)]
    pub remove_labels: Option<Vec<String>>,
}

impl PatchClaimRequest {
    /// Returns true if there is nothing to patch.
    pub fn is_empty(&self) -> bool {
        self.trace_id.is_none()
            && self.properties.is_none()
            && self.add_labels.as_deref().is_none_or(|v| v.is_empty())
            && self.remove_labels.as_deref().is_none_or(|v| v.is_empty())
    }
}

/// Update an existing claim
///
/// PUT /api/v1/claims/:id
///
/// Updates mutable fields on a claim. Content is immutable (create a new
/// superseding claim instead). Truth value and trace_id can be updated.
#[cfg(feature = "db")]
pub async fn update_claim(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    auth_ctx: Option<axum::Extension<crate::middleware::bearer::AuthContext>>,
    Path(id): Path<Uuid>,
    Json(request): Json<UpdateClaimRequest>,
) -> Result<Json<ClaimResponse>, ApiError> {
    // Require authentication
    let auth = auth_ctx
        .ok_or_else(|| ApiError::Unauthorized {
            reason: "PUT /api/v1/claims/:id requires authentication".into(),
        })?
        .0;
    crate::middleware::scopes::check_scopes(&auth, &["claims:write"])?;

    let claim_id = ClaimId::from_uuid(id);

    // The write target, read through the CALLER's viewer, as `patch_claim` and
    // `update_labels` do. A claim the caller cannot read is 404, exactly like
    // one that does not exist, and 404 fires before the 403 below.
    let claim_agent_id = {
        let mut read = state.read_as(&viewer).await.map_err(|e| {
            tracing::error!(
                target: "tenancy.scoped_read",
                error = %e,
                handler = "update_claim",
                "could not acquire a viewer-stamped connection"
            );
            ApiError::InternalError {
                message: "Failed to acquire a scoped connection".to_string(),
            }
        })?;
        ClaimRepository::write_target_of(&mut *read, &viewer, id)
            .await
            .map_err(|e| ApiError::InternalError {
                message: format!("DB error fetching claim owner: {e}"),
            })?
            .ok_or_else(|| ApiError::NotFound {
                entity: "Claim".to_string(),
                id: id.to_string(),
            })?
            .0
    };

    // Ownership / admin gate (after the 404 to avoid leaking existence).
    crate::middleware::scopes::require_owner_or_admin(&auth, claim_agent_id)?;

    // EVERY write runs on one transaction stamped from the CALLER's viewer
    // (backlog a2d3e945). The gate above admits by authorship; whether the
    // caller may still WRITE the claim is `claims_tenancy`'s WITH CHECK on
    // this stamp: an author whose membership in the owning group was revoked
    // or downgraded to `reader` is refused (42501, answered 403, nothing
    // written). These writes ran on the unstamped `state.db_pool`: on the
    // application role they reached no row for any caller, and on a pool with
    // a permissive orphan policy authorship alone would have decided the write.
    // A `claims:admin` caller is stamped as itself too: this route has no
    // audited admin path (`PATCH` has one), so it writes only where the admin
    // writes.
    let refused = |e: epigraph_db::DbError| -> ApiError {
        if crate::errors::db_is_insufficient_privilege(&e) {
            tracing::warn!(
                target: "tenancy.scoped_write",
                handler = "update_claim",
                claim = %id,
                error = %e,
                "the database refused the update"
            );
            return crate::errors::write_refused("claim");
        }
        e.into()
    };
    let mut tx = state.write_as(&viewer, "update_claim").await?;

    // Update truth value if provided
    if let Some(tv) = request.truth_value {
        let truth = TruthValue::new(tv).map_err(|_| ApiError::ValidationError {
            field: "truth_value".to_string(),
            reason: "Truth value must be between 0.0 and 1.0".to_string(),
        })?;
        ClaimRepository::update_truth_value_conn(&mut tx, claim_id, truth)
            .await
            .map_err(refused)?;
    }

    // Update trace_id if provided
    if let Some(trace_uuid) = request.trace_id {
        let trace_id = TraceId::from_uuid(trace_uuid);
        ClaimRepository::update_trace_id_conn(&mut tx, claim_id, trace_id)
            .await
            .map_err(refused)?;
    }

    // Update embedding if provided (used by backfill_embeddings.py)
    if let Some(ref embedding) = request.embedding {
        let pgvector = epigraph_db::pgvector_literal(embedding);
        let stored = ClaimRepository::store_embedding_if_unsealed(&mut tx, &viewer, id, &pgvector)
            .await
            .map_err(|e| {
                if crate::errors::db_is_insufficient_privilege(&e) {
                    return refused(e);
                }
                ApiError::DatabaseError {
                    message: format!("Failed to store embedding: {e}"),
                }
            })?;
        // The store filters to current, unsealed rows the caller may write,
        // so a refusal matches zero rows and raises nothing. Answering 200
        // then would report a vector that was never stored; say which of the
        // three it was instead (the transaction is dropped, so nothing else in
        // this request is written either).
        if !stored {
            return Err(
                match ClaimRepository::embedding_refusal_of_conn(&mut tx, &viewer, id).await? {
                    None => ApiError::NotFound {
                        entity: "Claim".to_string(),
                        id: id.to_string(),
                    },
                    Some((false, _)) => ApiError::Conflict {
                        reason: "the claim is superseded; embed its current version. \
                                 Nothing was written"
                            .to_string(),
                    },
                    Some((true, true)) => ApiError::Conflict {
                        reason: "the claim is sealed and takes no embedding. \
                                 Nothing was written"
                            .to_string(),
                    },
                    Some((true, false)) => crate::errors::write_refused("claim"),
                },
            );
        }
    }

    // Update properties if provided
    if let Some(ref properties) = request.properties {
        sqlx::query("UPDATE claims SET properties = $1 WHERE id = $2")
            .bind(properties)
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(|e| {
                let e = epigraph_db::DbError::from(e);
                if crate::errors::db_is_insufficient_privilege(&e) {
                    return refused(e);
                }
                ApiError::DatabaseError {
                    message: format!("Failed to update properties: {e}"),
                }
            })?;
    }

    // The claim as this transaction leaves it, read on the same stamp.
    let current = ClaimRepository::get_by_id_conn(&mut tx, &viewer, claim_id)
        .await?
        .ok_or_else(|| ApiError::NotFound {
            entity: "Claim".to_string(),
            id: id.to_string(),
        })?;
    tx.commit().await.map_err(|e| ApiError::DatabaseError {
        message: format!("Failed to commit transaction: {e}"),
    })?;

    // Record provenance
    {
        let content_hash = blake3::hash(id.as_bytes());
        if let Err(e) = crate::middleware::provenance::record_provenance(
            &state.db_pool,
            &auth,
            "claim",
            id,
            "update",
            content_hash.as_bytes(),
            &[],
            None,
        )
        .await
        {
            tracing::warn!(claim_id = %id, error = %e, "Failed to record claim update provenance");
        }
    }

    Ok(Json(current.into()))
}

/// Update an existing claim (placeholder - no database)
#[cfg(not(feature = "db"))]
pub async fn update_claim(
    State(_state): State<AppState>,
    Path(_id): Path<Uuid>,
    Json(_request): Json<UpdateClaimRequest>,
) -> Result<Json<ClaimResponse>, ApiError> {
    Err(ApiError::ServiceUnavailable {
        service: "Claim updates require database".to_string(),
    })
}

// ── Partial Update (PATCH) ──

/// Partial update of a claim with full transactional provenance.
///
/// PATCH /api/v1/claims/:id
///
/// All fields are optional. Only provided fields are mutated. `properties` uses
/// JSONB merge (`||`) — existing keys not in the patch are preserved.
///
/// Auth is required: returns 401 if no bearer token is present.
/// All mutations and the provenance record are committed atomically.
#[cfg(feature = "db")]
#[utoipa::path(
    patch,
    path = "/api/v1/claims/{id}",
    params(("id" = uuid::Uuid, Path, description = "UUID of the claim to patch")),
    request_body = PatchClaimRequest,
    responses(
        (status = 200, body = ClaimResponse),
        (status = 400),
        (status = 401),
        (status = 403),
        (status = 404),
    ),
    security(("ed25519_signature" = [])),
    tag = "claims"
)]
pub async fn patch_claim(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    auth_ctx: Option<axum::Extension<crate::middleware::bearer::AuthContext>>,
    Path(id): Path<Uuid>,
    Json(request): Json<PatchClaimRequest>,
) -> Result<Json<ClaimResponse>, ApiError> {
    use epigraph_db::repos::provenance::AUTO_POLICY_AUTHORIZER_ID;
    use epigraph_db::ProvenanceRepository;

    // ── 1. Require authentication ────────────────────────────────────────────
    let auth = match auth_ctx {
        Some(axum::Extension(ref a)) => a.clone(),
        None => {
            return Err(ApiError::Unauthorized {
                reason: "PATCH /api/v1/claims/:id requires authentication".to_string(),
            });
        }
    };

    // ── 2. Scope check ───────────────────────────────────────────────────────
    crate::middleware::scopes::check_scopes(&auth, &["claims:write"])?;

    // ── 3. Validate request — nothing to patch → 400 ────────────────────────
    if request.is_empty() {
        return Err(ApiError::BadRequest {
            message: "At least one field must be specified to patch".to_string(),
        });
    }

    let claim_id = ClaimId::from_uuid(id);

    // ── 4. Ownership / admin gate ────────────────────────────────────────────
    // The write target, read through the CALLER's viewer, as `update_labels`
    // does. This was `SELECT agent_id FROM claims WHERE id = $1` on the raw
    // pool (backlog 4073bbb6): a non-admin caller got 403 for a claim it
    // cannot read and 404 for one that does not exist, which told it the
    // unreadable claim exists. An unreadable claim is now 404, exactly like a
    // missing one, and 404 still fires before the 403 below.
    let (claim_agent_id, owner_group_id) = {
        let mut read = state.read_as(&viewer).await.map_err(|e| {
            tracing::error!(
                target: "tenancy.scoped_read",
                error = %e,
                handler = "patch_claim",
                "could not acquire a viewer-stamped connection"
            );
            ApiError::InternalError {
                message: "Failed to acquire a scoped connection".to_string(),
            }
        })?;
        ClaimRepository::write_target_of(&mut *read, &viewer, id)
            .await
            .map_err(|e| ApiError::InternalError {
                message: format!("DB error fetching claim owner: {e}"),
            })?
            .ok_or_else(|| ApiError::NotFound {
                entity: "Claim".to_string(),
                id: id.to_string(),
            })?
    };
    crate::middleware::scopes::require_owner_or_admin(&auth, claim_agent_id)?;

    // ── 4a. THE AUDITED ADMIN PATH (batch H-b, D2; review finding) ───────────
    // A `claims:admin` caller whose own writable set does not hold the claim's
    // owning group goes through migration 111's definer, exactly as
    // `PATCH /api/v1/claims/:id/labels` and MCP `patch_claim` do. Measured by
    // the review on config B before this: an admin `PATCH /api/v1/claims/:id`
    // with `add_labels: [.., "resolved"]` on a world-owned public claim landed
    // (200, label on the row) through the orphan policy with NO audit row and
    // no admin principal, bypassing D2 on the one route it had not reached.
    // The owning group comes from the viewer-scoped read above.
    let admin_path =
        auth.has_scope("claims:admin") && !viewer.writable_groups().contains(&owner_group_id);

    // ── 5. Open transaction — all mutations + provenance are atomic ──────────
    // EVERY path runs on a transaction stamped from the CALLER's own viewer.
    // On the admin path that makes `epigraph.principal_id` the admin, which
    // the definer records. On the plain path (backlog 7c2a0b36) it is what
    // lets `claims_tenancy`'s WITH CHECK decide the write: this branch used
    // `state.db_pool.begin()`, an unstamped transaction, so on the application
    // role every author was refused (500, even on its own group's claim), and
    // on a privileged pool an author patched a claim owned by a group it
    // cannot write. A caller that cannot write the owning group is now refused
    // by the database (uncoded 42501) and answered 403 with nothing written,
    // exactly as `PATCH /api/v1/claims/:id/labels` answers it. That refusal is
    // not pre-empted in Rust, for the reason `update_labels` gives.
    let mut tx = state.write_as(&viewer, "patch_claim").await?;

    // ── 6 & 7. Fetch before-state and apply mutations atomically ─────────────
    let (before_labels, after_labels, before_props, after_props, before_trace, after_trace) =
        if admin_path {
            let w = ClaimRepository::admin_patch_claim_conn(
                &mut tx,
                epigraph_db::AdminToken {
                    client_id: auth.client_id,
                    jti: auth.jti,
                },
                id,
                epigraph_db::AdminClaimAction::PatchClaim,
                request.add_labels.as_deref().unwrap_or_default(),
                request.remove_labels.as_deref().unwrap_or_default(),
                request.properties.as_ref(),
                request.trace_id,
            )
            .await
            .map_err(|e| admin_patch_error(e, id))?;
            (
                w.before_labels,
                w.labels,
                w.before_properties,
                w.properties,
                w.before_trace_id,
                w.trace_id,
            )
        } else {
            let patch_input = epigraph_db::PatchClaimInput {
                trace_id: request.trace_id,
                properties: request.properties.clone(),
                add_labels: request.add_labels.clone().unwrap_or_default(),
                remove_labels: request.remove_labels.clone().unwrap_or_default(),
            };
            let diff = epigraph_db::ClaimRepository::patch_claim_atomic_conn(
                &mut tx,
                claim_id,
                &patch_input,
            )
            .await
            .map_err(|e| match e {
                epigraph_db::DbError::NotFound { id: eid, .. } => ApiError::NotFound {
                    entity: "Claim".to_string(),
                    id: eid.to_string(),
                },
                // Same 400-not-500 reason as the PATCH /labels handler:
                // `update_labels_conn` refuses an `add_labels` entry carrying
                // an unexpanded shell variable with `InvalidData`.
                epigraph_db::DbError::InvalidData { reason } => ApiError::ValidationError {
                    field: "add_labels".to_string(),
                    reason,
                },
                // 42501: `claims_tenancy`'s WITH CHECK refused the caller's
                // stamp, so the caller cannot write the owning group. The
                // transaction is dropped uncommitted: nothing was written.
                e if crate::errors::db_is_insufficient_privilege(&e) => {
                    tracing::warn!(
                        target: "tenancy.scoped_write",
                        handler = "patch_claim",
                        claim = %id,
                        owner_group = %owner_group_id,
                        error = %e,
                        "the database refused the patch"
                    );
                    crate::errors::write_refused("claim")
                }
                other => ApiError::DatabaseError {
                    message: other.to_string(),
                },
            })?;
            (
                diff.before_labels,
                diff.after_labels,
                diff.before_props,
                diff.after_props,
                diff.before_trace,
                diff.after_trace,
            )
        };

    // ── 8. Re-fetch updated claim (for response) ─────────────────────────────
    let updated_claim = ClaimRepository::get_by_id_conn(&mut tx, &viewer, claim_id)
        .await
        .map_err(|e| ApiError::DatabaseError {
            message: e.to_string(),
        })?
        .ok_or_else(|| ApiError::NotFound {
            entity: "Claim".to_string(),
            id: id.to_string(),
        })?;

    // ── 9. Compute field-level diff ──────────────────────────────────────────
    let mut diff: Vec<serde_json::Value> = Vec::new();

    if request.trace_id.is_some() && after_trace != before_trace {
        diff.push(serde_json::json!({
            "field": "trace_id",
            "before": before_trace,
            "after": after_trace,
        }));
    }

    if request.properties.is_some() && after_props != before_props {
        diff.push(serde_json::json!({
            "field": "properties",
            "before": before_props,
            "after": after_props,
        }));
    }

    let labels_changed = request.add_labels.is_some() || request.remove_labels.is_some();
    if labels_changed {
        let mut before_sorted = before_labels.clone();
        let mut after_sorted = after_labels.clone();
        before_sorted.sort();
        after_sorted.sort();
        if before_sorted != after_sorted {
            diff.push(serde_json::json!({
                "field": "labels",
                "before": before_sorted,
                "after": after_sorted,
            }));
        }
    }

    let diff_value = serde_json::Value::Array(diff);

    // ── 10. Compute content_hash = BLAKE3(serialized diff) ──────────────────
    let diff_bytes = serde_json::to_vec(&diff_value).unwrap_or_default();
    let content_hash = blake3::hash(&diff_bytes);

    // ── 11. Append provenance — fail hard, inside transaction ────────────────
    let principal_id = auth.owner_id.unwrap_or(auth.client_id);
    ProvenanceRepository::append_conn(
        &mut tx,
        "claim",
        id,
        "patch",
        auth.client_id,
        principal_id,
        &[AUTO_POLICY_AUTHORIZER_ID],
        "auto_policy",
        content_hash.as_bytes(),
        &[],
        auth.jti,
        &auth.scopes,
        Some(&diff_value),
    )
    .await
    .map_err(|e| ApiError::InternalError {
        message: format!("Failed to record provenance: {e}"),
    })?;

    // ── 12. Commit ───────────────────────────────────────────────────────────
    tx.commit().await.map_err(|e| ApiError::InternalError {
        message: format!("Failed to commit transaction: {e}"),
    })?;

    Ok(Json(updated_claim.into()))
}

/// The audited admin path's refusals, mapped as `PATCH /labels` maps them:
/// `InvalidData` (an unexpanded shell label) 400, `P0002` (no claim) 404,
/// `42501` (no live grant on the token's client record, or no principal) 403.
#[cfg(feature = "db")]
fn admin_patch_error(e: epigraph_db::DbError, id: Uuid) -> ApiError {
    let code = match &e {
        epigraph_db::DbError::QueryFailed { source } => source
            .as_database_error()
            .and_then(sqlx::error::DatabaseError::code)
            .map(|c| c.to_string()),
        _ => None,
    };
    match (e, code.as_deref()) {
        (epigraph_db::DbError::InvalidData { reason }, _) => ApiError::ValidationError {
            field: "add_labels".to_string(),
            reason,
        },
        (_, Some("P0002")) => ApiError::NotFound {
            entity: "Claim".to_string(),
            id: id.to_string(),
        },
        (e, Some("42501")) => {
            tracing::warn!(
                target: "tenancy.scoped_write",
                handler = "patch_claim",
                claim = %id,
                error = %e,
                "the audited admin path refused the token"
            );
            ApiError::Forbidden {
                reason: "the audited admin path refused this token: it needs a live \
                         claims:admin grant on the token's own client record; nothing was \
                         written"
                    .to_string(),
            }
        }
        (other, _) => ApiError::DatabaseError {
            message: other.to_string(),
        },
    }
}

/// Stub for non-db builds
#[cfg(not(feature = "db"))]
pub async fn patch_claim(
    State(_state): State<AppState>,
    _auth_ctx: Option<axum::Extension<crate::middleware::bearer::AuthContext>>,
    Path(_id): Path<Uuid>,
    Json(_request): Json<PatchClaimRequest>,
) -> Result<Json<ClaimResponse>, ApiError> {
    Err(ApiError::ServiceUnavailable {
        service: "Claim patches require database".to_string(),
    })
}

// ── Label Mutation ──

/// Request body for PATCH /api/v1/claims/:id/labels
#[derive(Deserialize, utoipa::ToSchema)]
pub struct UpdateLabelsRequest {
    #[serde(default)]
    pub add: Vec<String>,
    #[serde(default)]
    pub remove: Vec<String>,
}

/// Response body for label update
#[derive(Serialize, utoipa::ToSchema)]
pub struct UpdateLabelsResponse {
    pub id: Uuid,
    pub labels: Vec<String>,
}

/// PATCH /api/v1/claims/:id/labels
///
/// Add and/or remove labels on an existing claim atomically.
/// Idempotent: adding a duplicate is a no-op, removing a nonexistent label is a no-op.
#[cfg(feature = "db")]
#[utoipa::path(
    patch,
    path = "/api/v1/claims/{id}/labels",
    params(("id" = uuid::Uuid, Path, description = "UUID of the claim")),
    request_body = UpdateLabelsRequest,
    responses(
        (status = 200, body = UpdateLabelsResponse),
        (status = 400),
        (status = 401),
        (status = 403),
        (status = 404),
    ),
    security(("ed25519_signature" = [])),
    tag = "claims"
)]
pub async fn update_labels(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    auth_ctx: Option<axum::Extension<crate::middleware::bearer::AuthContext>>,
    Path(id): Path<Uuid>,
    Json(body): Json<UpdateLabelsRequest>,
) -> Result<Json<UpdateLabelsResponse>, ApiError> {
    // Require authentication
    let auth = auth_ctx
        .ok_or_else(|| ApiError::Unauthorized {
            reason: "PATCH /api/v1/claims/:id/labels requires authentication".into(),
        })?
        .0;
    crate::middleware::scopes::check_scopes(&auth, &["claims:write"])?;

    if body.add.is_empty() && body.remove.is_empty() {
        return Err(ApiError::BadRequest {
            message: "At least one of 'add' or 'remove' must be non-empty".to_string(),
        });
    }

    // ── The write target, read through the CALLER's viewer ──
    //
    // This was `SELECT agent_id FROM claims WHERE id = $1` on the raw pool,
    // unfiltered, and the handler held no Viewer at all (batch H6, the sibling
    // of supersede's `F-write-authz-reads-unfiltered`). A `claims:admin`
    // principal could therefore relabel a claim it cannot read. A claim the
    // caller cannot see is now 404, exactly like one that does not exist, and
    // 404 still fires before the 403 below, so ownership leaks nothing either.
    let (claim_agent_id, owner_group_id) = {
        let mut read = state.read_as(&viewer).await.map_err(|e| {
            tracing::error!(
                target: "tenancy.scoped_read",
                error = %e,
                handler = "update_labels",
                "could not acquire a viewer-stamped connection"
            );
            ApiError::InternalError {
                message: "Failed to acquire a scoped connection".to_string(),
            }
        })?;
        ClaimRepository::write_target_of(&mut *read, &viewer, id)
            .await
            .map_err(|e| ApiError::InternalError {
                message: format!("DB error fetching claim owner: {e}"),
            })?
            .ok_or_else(|| ApiError::NotFound {
                entity: "Claim".to_string(),
                id: id.to_string(),
            })?
    };
    crate::middleware::scopes::require_owner_or_admin(&auth, claim_agent_id)?;

    // ── Whose write authority the transaction is stamped with: the CALLER's ──
    //
    // Migration 077's `claims_tenancy` WITH CHECK admits the UPDATE only when
    // the claim's `owner_group_id` is in `epigraph_writable_groups()`. On the
    // raw, unstamped pool that set is empty, so without the orphan
    // `claims_privacy` policy (config A) this route refused EVERY caller with
    // 42501, owners included. Stamped with the caller's viewer, an owner (or any
    // writer of the owning group) relabels; a caller that cannot write the group
    // is refused by the database with 42501, answered 403 below with nothing
    // written. That refusal is NOT pre-empted in Rust: on a schema that still
    // carries the orphan policies the write is admitted, and a Rust-side refusal
    // would be a regression there.
    //
    // NO AUTHORITY IS BORROWED. An earlier revision of this route stamped a
    // `claims:admin` caller that could not write the group with the claim
    // AUTHOR's viewer. The batch H-a review measured what that means on config
    // A: an admin that is only a READER of a team group relabelled that group's
    // private claims, because the author could write them, and the session named
    // the author as its principal. The admin's own role in the group was
    // irrelevant, the database recorded the wrong principal, and MCP
    // `update_labels` / `patch_claim` refuse the same act. Whether `claims:admin`
    // should carry write authority into groups the admin cannot write is the
    // cross-agent ownership decision (H-b, #374); lending the author's stamp
    // decided it silently, so the route stamps the caller only.
    //
    // THE AUDITED ADMIN PATH (batch H-b, D2). A `claims:admin` caller whose own
    // writable set does not hold the claim's owning group no longer gets a bare
    // 403: its write goes through migration 111's
    // `epigraph_admin_patch_claim`, on this SAME caller-stamped transaction (so
    // `epigraph.principal_id` is the ADMIN), which re-checks the token's client
    // record for a live `claims:admin` grant, writes the labels and records a
    // `security_events` row (`claims.admin_write`: admin, token, target,
    // before/after). Everyone else stays on the caller's own stamp. MCP
    // `update_labels` routes identically (`epigraph-mcp/src/tools/admin_write.rs`).
    let stamp: &epigraph_db::Viewer = &viewer;
    let admin_path =
        auth.has_scope("claims:admin") && !viewer.writable_groups().contains(&owner_group_id);

    // Never a fallback to `state.db_pool`: an unstamped write is exactly what
    // this conversion removes.
    let mut tx = state.write_as(stamp, "update_labels").await?;

    if admin_path {
        let written = ClaimRepository::admin_patch_claim_conn(
            &mut tx,
            epigraph_db::AdminToken {
                client_id: auth.client_id,
                jti: auth.jti,
            },
            id,
            epigraph_db::AdminClaimAction::UpdateLabels,
            &body.add,
            &body.remove,
            None,
            None,
        )
        .await
        .map_err(|e| match e {
            epigraph_db::DbError::InvalidData { reason } => ApiError::ValidationError {
                field: "add".to_string(),
                reason,
            },
            epigraph_db::DbError::QueryFailed { ref source }
                if source
                    .as_database_error()
                    .and_then(sqlx::error::DatabaseError::code)
                    .as_deref()
                    == Some("P0002") =>
            {
                ApiError::NotFound {
                    entity: "Claim".to_string(),
                    id: id.to_string(),
                }
            }
            epigraph_db::DbError::QueryFailed { ref source }
                if source
                    .as_database_error()
                    .and_then(sqlx::error::DatabaseError::code)
                    .as_deref()
                    == Some("42501") =>
            {
                tracing::warn!(
                    target: "tenancy.scoped_write",
                    handler = "update_labels",
                    claim = %id,
                    owner_group = %owner_group_id,
                    error = %e,
                    "the audited admin path refused the token"
                );
                ApiError::Forbidden {
                    reason: "the audited admin path refused this token: it needs a live \
                             claims:admin grant on the token's own client record; nothing \
                             was written"
                        .to_string(),
                }
            }
            other => ApiError::DatabaseError {
                message: other.to_string(),
            },
        })?;
        tx.commit().await.map_err(|e| ApiError::DatabaseError {
            message: format!("Failed to commit transaction: {e}"),
        })?;
        return Ok(Json(UpdateLabelsResponse {
            id,
            labels: written.labels,
        }));
    }

    let labels = ClaimRepository::update_labels_conn(&mut tx, id, &body.add, &body.remove)
        .await
        .map_err(|e| match e {
            epigraph_db::DbError::NotFound { .. } => ApiError::NotFound {
                entity: "Claim".to_string(),
                id: id.to_string(),
            },
            // A refused label is caller error, not a database fault. Without
            // this arm the `other =>` catch-all below would report the
            // unexpanded-shell-variable rejection as a 500.
            epigraph_db::DbError::InvalidData { reason } => ApiError::ValidationError {
                field: "add".to_string(),
                reason,
            },
            // 42501: the WITH CHECK refused the stamp chosen above, so no
            // viewer this request may act under can write the owning group.
            epigraph_db::DbError::QueryFailed { ref source }
                if source
                    .as_database_error()
                    .and_then(sqlx::error::DatabaseError::code)
                    .as_deref()
                    == Some("42501") =>
            {
                tracing::warn!(
                    target: "tenancy.scoped_write",
                    handler = "update_labels",
                    claim = %id,
                    owner_group = %owner_group_id,
                    error = %e,
                    "the database refused the label write"
                );
                ApiError::Forbidden {
                    reason: "no write authority over the group that owns this claim; \
                             nothing was written"
                        .to_string(),
                }
            }
            other => ApiError::DatabaseError {
                message: other.to_string(),
            },
        })?;

    tx.commit().await.map_err(|e| ApiError::DatabaseError {
        message: format!("Failed to commit transaction: {e}"),
    })?;

    Ok(Json(UpdateLabelsResponse { id, labels }))
}

/// Stub for non-db builds
#[cfg(not(feature = "db"))]
pub async fn update_labels(
    State(_state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(_body): Json<UpdateLabelsRequest>,
) -> Result<Json<UpdateLabelsResponse>, ApiError> {
    Ok(Json(UpdateLabelsResponse { id, labels: vec![] }))
}

// =============================================================================
// GET /api/v1/claims/by-labels
// =============================================================================

/// Query parameters for `GET /api/v1/claims/by-labels`.
///
/// `labels` and `exclude_labels` are comma-separated strings (not repeated
/// query keys) to keep the API trivially callable from the Python cleanup +
/// reconciler scripts that drive backlog retirement (Tasks 7 + 8).
#[derive(Deserialize)]
pub struct ClaimsByLabelsQuery {
    /// Comma-separated labels; a claim must carry ALL of them to match.
    pub labels: String,
    /// Comma-separated labels; a claim carrying ANY of them is excluded.
    #[serde(default)]
    pub exclude_labels: Option<String>,
    /// When true, drops claims with `is_current = false`.
    #[serde(default)]
    pub current_only: Option<bool>,
    /// Minimum truth_value (default 0.0).
    #[serde(default)]
    pub min_truth: Option<f64>,
    /// Max claims to return (clamped to [`MIN_PAGE_LIMIT`, `MAX_PAGE_LIMIT`]).
    #[serde(default)]
    pub limit: Option<i64>,
    /// Skip the first N matching claims (default 0; negative values clamped to 0).
    /// Kept for compatibility; prefer `after`. Claims are ordered by
    /// `(created_at DESC, id DESC)`.
    #[serde(default)]
    pub offset: Option<i64>,
    /// Opaque keyset cursor: the `X-Next-Cursor` response header of the
    /// previous page, passed back unchanged. Returns the claims strictly after
    /// that page's last row, so a page boundary does not drift under
    /// concurrent writes. Empty = first page. Cannot be combined with a
    /// non-zero `offset`.
    #[serde(default)]
    pub after: Option<String>,
}

/// Response header of `GET /api/v1/claims/by-labels` carrying the opaque
/// next-page cursor: present only on a full page, passed back as `after`.
pub const NEXT_CURSOR_HEADER: &str = "x-next-cursor";

/// Response row for `GET /api/v1/claims/by-labels`.
///
/// Distinct from [`ClaimResponse`] because we surface `is_current` and
/// `supersedes` unconditionally — backlog tooling needs to see the
/// open/superseded distinction in every row, not have it elided.
#[derive(Serialize)]
pub struct ClaimByLabelsResponse {
    pub id: Uuid,
    pub content: String,
    pub truth_value: f64,
    pub agent_id: Uuid,
    pub created_at: String,
    pub labels: Vec<String>,
    pub is_current: bool,
    pub supersedes: Option<Uuid>,
}

/// GET /api/v1/claims/by-labels?labels=backlog[&exclude_labels=resolved][&current_only=true]
///
/// Mirrors the MCP `query_claims_by_label` tool over plain HTTP so the
/// backlog cleanup + reconciler Python scripts can read without direct DB
/// access.
///
/// NOT public, despite what this doc said until conversion shard 7 corrected
/// it: the handler carries a `ViewerExtractor`, which 401s an unauthenticated
/// caller, and as of this shard the read runs on a viewer-stamped connection,
/// so the rows returned are the caller's own visible set rather than "public
/// claim metadata". The scripts named above authenticate.
///
/// So the same labels can return fewer rows here than the MCP tool returns
/// to another caller: a service token reads a person's personal group only
/// if the operator gave it a writer row there (migration 235's personal-group
/// arm), and without one a claim there is absent rather than flagged as
/// hidden (backlog f0a817fb). See `docs/tenancy.md`, "Same query, different
/// principal".
///
/// # Paging
/// A full page (as many rows as the clamped `limit`) carries the
/// [`NEXT_CURSOR_HEADER`] response header; pass it back as `after` for the next
/// page. No header means the set is exhausted. The body stays a bare JSON
/// array, so a client that ignores the header is unaffected, and `offset`
/// still works (it re-reads skipped rows and drifts under writes).
#[cfg(feature = "db")]
pub async fn list_by_labels(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    Query(q): Query<ClaimsByLabelsQuery>,
) -> Result<(axum::http::HeaderMap, Json<Vec<ClaimByLabelsResponse>>), ApiError> {
    use epigraph_db::repos::claim::LabelCursor;
    let labels: Vec<String> = q
        .labels
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    if labels.is_empty() {
        return Err(ApiError::BadRequest {
            message: "labels query parameter required (comma-separated, non-empty)".into(),
        });
    }
    let exclude_labels: Vec<String> = q
        .exclude_labels
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    let current_only = q.current_only.unwrap_or(false);
    let min_truth = q.min_truth.unwrap_or(0.0);
    let limit = q
        .limit
        .unwrap_or(DEFAULT_PAGE_LIMIT)
        .clamp(MIN_PAGE_LIMIT, MAX_PAGE_LIMIT);
    let offset = q.offset.unwrap_or(0).max(0);
    let after = match q.after.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(token) => Some(
            LabelCursor::decode(token).ok_or_else(|| ApiError::BadRequest {
                message: format!(
                    "malformed `after` cursor; pass back the {NEXT_CURSOR_HEADER} header of the \
                 previous page unchanged"
                ),
            })?,
        ),
    };
    if after.is_some() && offset > 0 {
        return Err(ApiError::BadRequest {
            message: "`after` and a non-zero `offset` cannot be combined; page with `after` alone"
                .into(),
        });
    }

    let mut read = state.read_as(&viewer).await.map_err(|e| {
        tracing::error!(
            target: "tenancy.scoped_read",
            error = %e,
            handler = "list_by_labels",
            "could not acquire a viewer-stamped connection"
        );
        ApiError::InternalError {
            message: "Failed to acquire a scoped connection".to_string(),
        }
    })?;

    let rows = ClaimRepository::list_by_labels(
        &mut *read,
        &viewer,
        epigraph_db::LabelQuery {
            labels: &labels,
            exclude_labels: &exclude_labels,
            is_current: current_only.then_some(true),
            min_truth,
            limit,
            offset,
            after,
        },
    )
    .await
    .map_err(|e| ApiError::InternalError {
        message: e.to_string(),
    })?;

    let mut headers = axum::http::HeaderMap::new();
    if let Some(next) = LabelCursor::next_page(&rows, limit) {
        let value = axum::http::HeaderValue::from_str(&next.encode()).map_err(|e| {
            ApiError::InternalError {
                message: format!("next cursor is not a header value: {e}"),
            }
        })?;
        headers.insert(NEXT_CURSOR_HEADER, value);
    }

    let body = Json(
        rows.into_iter()
            .map(|(c, claim_labels)| ClaimByLabelsResponse {
                id: c.id.as_uuid(),
                content: c.content,
                truth_value: c.truth_value.value(),
                agent_id: c.agent_id.as_uuid(),
                created_at: c.created_at.to_rfc3339(),
                labels: claim_labels,
                is_current: c.is_current,
                supersedes: c.supersedes.map(|s| s.as_uuid()),
            })
            .collect(),
    );
    Ok((headers, body))
}

/// Stub for non-db builds — returns an empty list (and so no cursor).
#[cfg(not(feature = "db"))]
pub async fn list_by_labels(
    State(_state): State<AppState>,
    Query(_q): Query<ClaimsByLabelsQuery>,
) -> Result<(axum::http::HeaderMap, Json<Vec<ClaimByLabelsResponse>>), ApiError> {
    Ok((axum::http::HeaderMap::new(), Json(vec![])))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Backlog 90e994f0: `create_claim_core` hashes the claim content ONCE.
    /// It hashed it up to three times (attestation, the (content_hash,
    /// agent_id) duplicate check, the `content_hash` override check). A static
    /// read of this file, since a digest count has no observable output; the
    /// override's behaviour (mismatch and all-zero -> 400, correct -> created)
    /// is `tests/content_hash_override_verification_test.rs`.
    #[test]
    fn create_claim_core_hashes_the_content_once() {
        let src = include_str!("claims.rs");
        let start = src
            .find("pub(crate) async fn create_claim_core(")
            .expect("create_claim_core is defined in this file");
        let len = src[start..]
            .find("\n}\n")
            .expect("create_claim_core ends with a column-0 brace");
        let body = &src[start..start + len];
        let needle = concat!("ContentHasher", "::hash(");
        assert_eq!(
            body.matches(needle).count(),
            1,
            "create_claim_core must compute BLAKE3(content_for_db) once and reuse it"
        );
        // The provenance row's hash goes through `provenance_content_digest`,
        // which reuses that digest; a direct BLAKE3 call here hashes again.
        let direct = concat!("blake3", "::hash(");
        assert_eq!(
            body.matches(direct).count(),
            0,
            "create_claim_core must not hash the content again for provenance"
        );
    }

    /// The provenance digest reuses the stored-content digest when the
    /// submitted content was stored as is (a sentinel digest proves it is not
    /// recomputed), and hashes the submitted content when the stored content
    /// differs (fully_private's "[private]" placeholder), as before.
    #[cfg(feature = "db")]
    #[test]
    fn provenance_digest_reuses_the_stored_digest() {
        let sentinel = [7u8; 32];
        assert_eq!(
            provenance_content_digest("a claim", "a claim", sentinel),
            sentinel
        );
        assert_eq!(
            provenance_content_digest("a claim", "[private]", sentinel),
            *blake3::hash(b"a claim").as_bytes()
        );
    }

    #[test]
    fn test_claim_response_from_claim() {
        let agent_id = AgentId::new();
        let public_key = [0u8; 32];
        let claim = Claim::new(
            "Test claim".to_string(),
            agent_id,
            public_key,
            TruthValue::new(0.75).unwrap(),
        );

        // Consume claim directly - no need to clone since we compare with local vars
        let response: ClaimResponse = claim.into();

        assert_eq!(response.content, "Test claim");
        assert_eq!(response.truth_value, 0.75);
        assert_eq!(response.agent_id, Uuid::from(agent_id));
        assert_eq!(response.trace_id, None);
    }

    #[test]
    fn test_pagination_params_defaults() {
        let json = "{}";
        let params: PaginationParams = serde_json::from_str(json).unwrap();

        assert_eq!(params.limit, DEFAULT_PAGE_LIMIT);
        assert_eq!(params.offset, 0);
    }

    #[test]
    fn test_pagination_params_custom() {
        let json = r#"{"limit": 50, "offset": 10}"#;
        let params: PaginationParams = serde_json::from_str(json).unwrap();

        assert_eq!(params.limit, 50);
        assert_eq!(params.offset, 10);
    }

    // ── update_labels HTTP-level tests ──

    #[test]
    fn test_update_labels_request_deserialize_add_only() {
        let json = r#"{"add": ["foo", "bar"]}"#;
        let req: UpdateLabelsRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.add, vec!["foo", "bar"]);
        assert!(req.remove.is_empty());
    }

    #[test]
    fn test_update_labels_request_deserialize_remove_only() {
        let json = r#"{"remove": ["baz"]}"#;
        let req: UpdateLabelsRequest = serde_json::from_str(json).unwrap();
        assert!(req.add.is_empty());
        assert_eq!(req.remove, vec!["baz"]);
    }

    #[test]
    fn test_update_labels_request_deserialize_both() {
        let json = r#"{"add": ["new"], "remove": ["old"]}"#;
        let req: UpdateLabelsRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.add, vec!["new"]);
        assert_eq!(req.remove, vec!["old"]);
    }

    #[test]
    fn test_update_labels_response_serialization() {
        let resp = UpdateLabelsResponse {
            id: Uuid::nil(),
            labels: vec!["a".into(), "b".into()],
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["labels"], serde_json::json!(["a", "b"]));
    }

    #[test]
    fn test_update_labels_request_empty_defaults() {
        let json = "{}";
        let req: UpdateLabelsRequest = serde_json::from_str(json).unwrap();
        assert!(req.add.is_empty());
        assert!(req.remove.is_empty());
    }

    #[test]
    fn test_claim_response_labels_omitted_when_empty() {
        let agent_id = AgentId::new();
        let public_key = [0u8; 32];
        let claim = Claim::new(
            "Labels test".to_string(),
            agent_id,
            public_key,
            TruthValue::new(0.5).unwrap(),
        );
        let response: ClaimResponse = claim.into();
        let json = serde_json::to_value(&response).unwrap();
        // labels field should be omitted when empty (skip_serializing_if)
        assert!(
            json.get("labels").is_none(),
            "labels should be omitted when empty"
        );
    }

    // ── PatchClaimRequest unit tests ──

    #[test]
    fn test_patch_request_truth_value_ignored() {
        // truth_value is read-only post-creation; the field is not in PatchClaimRequest.
        // Sending it in JSON is silently ignored (unknown fields are dropped by serde).
        let json = r#"{"truth_value": 0.8, "properties": {"x": 1}}"#;
        let req: PatchClaimRequest = serde_json::from_str(json).unwrap();
        assert!(req.properties.is_some(), "properties still parsed");
        assert!(req.trace_id.is_none());
        assert!(req.add_labels.is_none());
        assert!(req.remove_labels.is_none());
    }

    #[test]
    fn test_patch_request_deserialize_labels() {
        let json = r#"{"add_labels": ["foo"], "remove_labels": ["bar"]}"#;
        let req: PatchClaimRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.add_labels, Some(vec!["foo".to_string()]));
        assert_eq!(req.remove_labels, Some(vec!["bar".to_string()]));
    }

    #[test]
    fn test_patch_request_deserialize_properties() {
        let json = r#"{"properties": {"status": "done"}}"#;
        let req: PatchClaimRequest = serde_json::from_str(json).unwrap();
        let props = req.properties.unwrap();
        assert_eq!(props["status"], serde_json::json!("done"));
    }

    #[test]
    fn test_patch_request_is_empty_all_none() {
        let req = PatchClaimRequest {
            trace_id: None,
            properties: None,
            add_labels: None,
            remove_labels: None,
        };
        assert!(req.is_empty());
    }

    #[test]
    fn test_patch_request_not_empty_with_properties() {
        let req = PatchClaimRequest {
            trace_id: None,
            properties: Some(serde_json::json!({"k": "v"})),
            add_labels: None,
            remove_labels: None,
        };
        assert!(!req.is_empty());
    }

    #[test]
    fn test_patch_request_not_empty_with_add_labels() {
        let req = PatchClaimRequest {
            trace_id: None,
            properties: None,
            add_labels: Some(vec!["tag".to_string()]),
            remove_labels: None,
        };
        assert!(!req.is_empty());
    }

    #[test]
    fn test_patch_request_empty_with_only_empty_label_lists() {
        // Empty vecs in both lists with no other fields → nothing to patch
        let req = PatchClaimRequest {
            trace_id: None,
            properties: None,
            add_labels: Some(vec![]),
            remove_labels: Some(vec![]),
        };
        assert!(req.is_empty());
    }
}

#[cfg(all(test, feature = "db"))]
mod db_tests {
    use super::*;
    use crate::middleware::bearer::AuthContext;
    use crate::middleware::ClientType;
    use crate::state::{ApiConfig, AppState};
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use axum::routing::patch;
    use axum::Extension;
    use axum::Router;
    use sqlx::postgres::PgPoolOptions;
    use tower::ServiceExt;
    use uuid::Uuid;

    async fn try_test_pool() -> Option<epigraph_db::PgPool> {
        let url = std::env::var("DATABASE_URL").ok()?;
        let pool = PgPoolOptions::new()
            .max_connections(3)
            .connect(&url)
            .await
            .ok()?;
        // Run migrations so all tables exist before tests touch the DB.
        sqlx::migrate!("../../migrations").run(&pool).await.ok()?;
        Some(pool)
    }

    macro_rules! test_pool_or_skip {
        () => {{
            match try_test_pool().await {
                Some(p) => p,
                None => {
                    eprintln!("Skipping DB test: DATABASE_URL not set or unreachable");
                    return;
                }
            }
        }};
    }

    /// Insert a minimal agent + claim directly for test setup.
    ///
    /// `owner_id` is used as the claim's `agent_id` so that ownership checks
    /// pass when the caller's AuthContext carries the same id as `owner_id`.
    async fn insert_test_claim(
        pool: &epigraph_db::PgPool,
        claim_id: Uuid,
        owner_id: Uuid,
        truth: f64,
        properties: serde_json::Value,
        labels: &[&str],
    ) {
        // Upsert agent for the owner (unique public_key via hash)
        sqlx::query(
            r#"INSERT INTO agents (id, public_key, created_at, updated_at)
               VALUES ($1, sha256($1::text::bytea), NOW(), NOW())
               ON CONFLICT (id) DO NOTHING"#,
        )
        .bind(owner_id)
        .execute(pool)
        .await
        .expect("upsert agent");

        // Insert claim with agent_id = owner_id so ownership checks pass
        let labels_arr: Vec<String> = labels.iter().map(|s| s.to_string()).collect();
        sqlx::query(
            r#"INSERT INTO claims
               (id, content, agent_id, content_hash, truth_value, properties, labels, created_at, updated_at)
               VALUES ($1, $2, $3,
                       '\x0000000000000000000000000000000000000000000000000000000000000000'::bytea,
                       $4, $5, $6, NOW(), NOW())
               ON CONFLICT (id) DO NOTHING"#,
        )
        .bind(claim_id)
        .bind(format!("test claim {claim_id}"))
        .bind(owner_id)
        .bind(truth)
        .bind(&properties)
        .bind(&labels_arr)
        .execute(pool)
        .await
        .expect("insert claim");
    }

    /// Insert a real oauth_client row so provenance FK succeeds.
    async fn insert_oauth_client(pool: &epigraph_db::PgPool, client_id: Uuid) {
        sqlx::query(
            r#"INSERT INTO oauth_clients
               (id, client_id, client_name, client_type, allowed_scopes, granted_scopes, status, created_at, updated_at)
               VALUES ($1, $2, 'test-client', 'human',
                       ARRAY['claims:write'], ARRAY['claims:write'], 'active', NOW(), NOW())
               ON CONFLICT (id) DO NOTHING"#,
        )
        .bind(client_id)
        .bind(client_id.to_string())
        .execute(pool)
        .await
        .expect("upsert oauth_client");
    }

    /// `AppState` on a `ScopedPool`, for the `patch_claim` tests.
    ///
    /// `patch_claim` reads its write target through `AppState::read_as`, which
    /// REFUSES (500) on a state built with `AppState::with_db`: that state has
    /// no `ScopedPool`, and a fallback to the raw pool would be an unstamped
    /// read. The server binary and `tests/common` build their state this way
    /// for the same reason. The pool the tests seed with stays the plain
    /// `try_test_pool` one; both connect to `DATABASE_URL`.
    async fn scoped_test_state() -> AppState {
        let url = std::env::var("DATABASE_URL").expect("DATABASE_URL (the pool connected)");
        let scoped = epigraph_db::ScopedPool::connect_with_options(
            &url,
            epigraph_db::SessionGucMode::Session,
            epigraph_db::ScopedPoolOptions {
                max_connections: 3,
                ..Default::default()
            },
        )
        .await
        .expect("scoped pool connect");
        AppState::with_scoped_pool(
            scoped,
            ApiConfig {
                require_packet_signatures: false,
                ..Default::default()
            },
        )
    }

    /// Build a test router with patch_claim + an injected AuthContext.
    fn test_router(state: AppState, auth: AuthContext) -> Router {
        Router::new()
            .route("/api/v1/claims/:id", patch(patch_claim))
            .layer(Extension(auth))
            .with_state(state)
    }

    /// Build a valid AuthContext for a given client_id.
    fn auth_ctx(client_id: Uuid) -> AuthContext {
        AuthContext {
            client_id,
            agent_id: Some(client_id),
            owner_id: Some(client_id),
            client_type: ClientType::Service,
            scopes: vec!["claims:write".to_string()],
            jti: Uuid::new_v4(),
            family_id: None,
            elevation_claim: None,
            elevation: None,
            admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
            delegated_by: None,
        }
    }

    fn patch_request(claim_id: Uuid, body: serde_json::Value) -> Request<Body> {
        Request::builder()
            .method("PATCH")
            .uri(format!("/api/v1/claims/{claim_id}"))
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_string(&body).unwrap()))
            .unwrap()
    }

    // ────────────────────────────────────────────────────────────────────────
    // TEST 1: Properties are merged, not replaced
    // ────────────────────────────────────────────────────────────────────────

    #[tokio::test]
    async fn test_patch_properties_merges() {
        let pool = test_pool_or_skip!();
        let client_id = Uuid::new_v4();
        insert_oauth_client(&pool, client_id).await;
        let claim_id = Uuid::new_v4();
        insert_test_claim(
            &pool,
            claim_id,
            client_id,
            0.7,
            serde_json::json!({"a": 1}),
            &[],
        )
        .await;

        let state = scoped_test_state().await;
        let router = test_router(state, auth_ctx(client_id));

        let resp = router
            .oneshot(patch_request(
                claim_id,
                serde_json::json!({"properties": {"b": 2}}),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // Verify DB: both keys present
        let props: serde_json::Value =
            sqlx::query_scalar("SELECT properties FROM claims WHERE id = $1")
                .bind(claim_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(props["a"], serde_json::json!(1), "existing key preserved");
        assert_eq!(props["b"], serde_json::json!(2), "new key added");
    }

    // ────────────────────────────────────────────────────────────────────────
    // TEST 2: Patch key overwrites, other keys preserved
    // ────────────────────────────────────────────────────────────────────────

    #[tokio::test]
    async fn test_patch_properties_overwrites_key() {
        let pool = test_pool_or_skip!();
        let client_id = Uuid::new_v4();
        insert_oauth_client(&pool, client_id).await;
        let claim_id = Uuid::new_v4();
        insert_test_claim(
            &pool,
            claim_id,
            client_id,
            0.7,
            serde_json::json!({"status": "pending", "x": 99}),
            &[],
        )
        .await;

        let state = scoped_test_state().await;
        let router = test_router(state, auth_ctx(client_id));

        let resp = router
            .oneshot(patch_request(
                claim_id,
                serde_json::json!({"properties": {"status": "done"}}),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let props: serde_json::Value =
            sqlx::query_scalar("SELECT properties FROM claims WHERE id = $1")
                .bind(claim_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(
            props["status"],
            serde_json::json!("done"),
            "key overwritten"
        );
        assert_eq!(props["x"], serde_json::json!(99), "unrelated key preserved");
    }

    // ────────────────────────────────────────────────────────────────────────
    // TEST 3: truth_value in body is ignored (field removed from PatchClaimRequest)
    // ────────────────────────────────────────────────────────────────────────

    #[tokio::test]
    async fn test_patch_truth_value_ignored() {
        let pool = test_pool_or_skip!();
        let client_id = Uuid::new_v4();
        insert_oauth_client(&pool, client_id).await;
        let claim_id = Uuid::new_v4();
        insert_test_claim(&pool, claim_id, client_id, 0.5, serde_json::json!({}), &[]).await;

        let state = scoped_test_state().await;
        let router = test_router(state, auth_ctx(client_id));

        // Sending truth_value alongside a real patchable field: truth_value is silently dropped,
        // properties patch succeeds, truth_value in DB remains 0.5.
        let resp = router
            .oneshot(patch_request(
                claim_id,
                serde_json::json!({
                    "truth_value": 0.9,
                    "properties": {"patched": true}
                }),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // truth_value must be unchanged
        let tv: f64 = sqlx::query_scalar("SELECT truth_value FROM claims WHERE id = $1")
            .bind(claim_id)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert!(
            (tv - 0.5).abs() < f64::EPSILON,
            "truth_value must not be patched directly"
        );

        // Provenance diff must only mention properties, not truth_value
        let payload: serde_json::Value = sqlx::query_scalar(
            "SELECT patch_payload FROM provenance_log WHERE record_id = $1 AND action = 'patch' ORDER BY created_at DESC LIMIT 1"
        )
        .bind(claim_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        let arr = payload.as_array().unwrap();
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0]["field"], serde_json::json!("properties"));
    }

    // ────────────────────────────────────────────────────────────────────────
    // TEST 4: Labels add/remove semantics
    // ────────────────────────────────────────────────────────────────────────

    #[tokio::test]
    async fn test_patch_labels_add_remove() {
        let pool = test_pool_or_skip!();
        let client_id = Uuid::new_v4();
        insert_oauth_client(&pool, client_id).await;
        let claim_id = Uuid::new_v4();
        insert_test_claim(
            &pool,
            claim_id,
            client_id,
            0.7,
            serde_json::json!({}),
            &["existing"],
        )
        .await;

        let state = scoped_test_state().await;
        let router = test_router(state, auth_ctx(client_id));

        let resp = router
            .oneshot(patch_request(
                claim_id,
                serde_json::json!({
                    "add_labels": ["new"],
                    "remove_labels": ["existing"]
                }),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let labels: Vec<String> = sqlx::query_scalar("SELECT labels FROM claims WHERE id = $1")
            .bind(claim_id)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert!(labels.contains(&"new".to_string()), "new label added");
        assert!(
            !labels.contains(&"existing".to_string()),
            "old label removed"
        );
    }

    // ────────────────────────────────────────────────────────────────────────
    // TEST 5: Multiple fields → diff has exactly N entries
    // ────────────────────────────────────────────────────────────────────────

    #[tokio::test]
    async fn test_patch_multi_field_diff_entries() {
        let pool = test_pool_or_skip!();
        let client_id = Uuid::new_v4();
        insert_oauth_client(&pool, client_id).await;
        let claim_id = Uuid::new_v4();
        insert_test_claim(&pool, claim_id, client_id, 0.5, serde_json::json!({}), &[]).await;

        let state = scoped_test_state().await;
        let router = test_router(state, auth_ctx(client_id));

        // Patch two fields at once
        let resp = router
            .oneshot(patch_request(
                claim_id,
                serde_json::json!({
                    "properties": {"tag": "x"},
                    "add_labels": ["multi-test"]
                }),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let payload: serde_json::Value = sqlx::query_scalar(
            "SELECT patch_payload FROM provenance_log WHERE record_id = $1 AND action = 'patch' ORDER BY created_at DESC LIMIT 1"
        )
        .bind(claim_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        // Two fields changed → two diff entries
        assert_eq!(payload.as_array().unwrap().len(), 2);
    }

    // ────────────────────────────────────────────────────────────────────────
    // TEST 6: No-op patch still records provenance with empty diff
    // ────────────────────────────────────────────────────────────────────────

    #[tokio::test]
    async fn test_patch_noop_still_records_provenance() {
        let pool = test_pool_or_skip!();
        let client_id = Uuid::new_v4();
        insert_oauth_client(&pool, client_id).await;
        let claim_id = Uuid::new_v4();
        insert_test_claim(
            &pool,
            claim_id,
            client_id,
            0.7,
            serde_json::json!({"k": 1}),
            &[],
        )
        .await;

        let state = scoped_test_state().await;
        let router = test_router(state, auth_ctx(client_id));

        // Patch properties with a value that is already set → no actual change
        let resp = router
            .oneshot(patch_request(
                claim_id,
                serde_json::json!({
                    "properties": {"k": 1}
                }),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let payload: serde_json::Value = sqlx::query_scalar(
            "SELECT patch_payload FROM provenance_log WHERE record_id = $1 AND action = 'patch' ORDER BY created_at DESC LIMIT 1"
        )
        .bind(claim_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        // Value unchanged → diff is empty array, but row was written
        assert_eq!(payload.as_array().unwrap().len(), 0);
    }

    // ────────────────────────────────────────────────────────────────────────
    // TEST 7: Empty request → 400
    // ────────────────────────────────────────────────────────────────────────

    #[tokio::test]
    async fn test_patch_empty_request_400() {
        let pool = test_pool_or_skip!();
        let client_id = Uuid::new_v4();
        insert_oauth_client(&pool, client_id).await;
        let claim_id = Uuid::new_v4();
        insert_test_claim(&pool, claim_id, client_id, 0.7, serde_json::json!({}), &[]).await;

        let state = scoped_test_state().await;
        let router = test_router(state, auth_ctx(client_id));

        let resp = router
            .oneshot(patch_request(claim_id, serde_json::json!({})))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    // ────────────────────────────────────────────────────────────────────────
    // TEST 8: No auth → 401
    // ────────────────────────────────────────────────────────────────────────

    #[tokio::test]
    async fn test_patch_requires_auth_401() {
        // Only the skip matters here: the request is refused before any read.
        let _pool = test_pool_or_skip!();
        let claim_id = Uuid::new_v4();

        // Router WITHOUT injected AuthContext extension
        let state = scoped_test_state().await;
        let router = Router::new()
            .route("/api/v1/claims/:id", patch(patch_claim))
            .with_state(state);

        let resp = router
            .oneshot(patch_request(
                claim_id,
                serde_json::json!({"properties": {"k": "v"}}),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    // ────────────────────────────────────────────────────────────────────────
    // TEST 9: Auth present but wrong scope → 403
    // ────────────────────────────────────────────────────────────────────────

    #[tokio::test]
    async fn test_patch_missing_scope_403() {
        let pool = test_pool_or_skip!();
        let client_id = Uuid::new_v4();
        insert_oauth_client(&pool, client_id).await;
        let claim_id = Uuid::new_v4();
        insert_test_claim(&pool, claim_id, client_id, 0.7, serde_json::json!({}), &[]).await;

        // Auth is present but lacks claims:write
        let auth = AuthContext {
            client_id,
            agent_id: Some(client_id),
            owner_id: Some(client_id),
            client_type: ClientType::Service,
            scopes: vec!["claims:read".to_string()],
            jti: Uuid::new_v4(),
            family_id: None,
            elevation_claim: None,
            elevation: None,
            admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
            delegated_by: None,
        };

        let state = scoped_test_state().await;
        let router = test_router(state, auth);

        let resp = router
            .oneshot(patch_request(
                claim_id,
                serde_json::json!({"properties": {"k": "v"}}),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    // ────────────────────────────────────────────────────────────────────────
    // TEST 10: truth_value in body is silently ignored; request with only truth_value → 400
    // ────────────────────────────────────────────────────────────────────────

    #[tokio::test]
    async fn test_patch_truth_value_only_is_400() {
        let pool = test_pool_or_skip!();
        let client_id = Uuid::new_v4();
        insert_oauth_client(&pool, client_id).await;
        let claim_id = Uuid::new_v4();
        insert_test_claim(&pool, claim_id, client_id, 0.7, serde_json::json!({}), &[]).await;

        let state = scoped_test_state().await;
        let router = test_router(state, auth_ctx(client_id));

        // truth_value is an unknown field; after deserialization nothing to patch → 400
        let resp = router
            .oneshot(patch_request(
                claim_id,
                serde_json::json!({"truth_value": 0.9}),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    // ────────────────────────────────────────────────────────────────────────
    // TEST 11: Unknown claim → 404
    // ────────────────────────────────────────────────────────────────────────

    #[tokio::test]
    async fn test_patch_unknown_claim_404() {
        let pool = test_pool_or_skip!();
        let client_id = Uuid::new_v4();
        insert_oauth_client(&pool, client_id).await;

        let state = scoped_test_state().await;
        let router = test_router(state, auth_ctx(client_id));

        let resp = router
            .oneshot(patch_request(
                Uuid::new_v4(),
                serde_json::json!({"properties": {"x": 1}}),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    // ────────────────────────────────────────────────────────────────────────
    // TEST 12: Provenance failure rolls back — claim unchanged, no prov row
    // ────────────────────────────────────────────────────────────────────────

    #[tokio::test]
    async fn test_patch_provenance_failure_rolls_back() {
        let pool = test_pool_or_skip!();
        // Use a client_id that does NOT exist in oauth_clients → provenance FK fails
        let bad_client_id = Uuid::new_v4(); // NOT inserted into oauth_clients
        let claim_id = Uuid::new_v4();
        insert_test_claim(
            &pool,
            claim_id,
            bad_client_id,
            0.5,
            serde_json::json!({"original": true}),
            &[],
        )
        .await;

        let state = scoped_test_state().await;

        // Calibration: this state serves the route's scoped read, so the 500
        // asserted below comes from a later step. On a state with no
        // `ScopedPool` every request dies at that read with the same 500, and
        // this test then passes without reaching the provenance write.
        let probe = test_router(state.clone(), auth_ctx(bad_client_id))
            .oneshot(patch_request(
                Uuid::new_v4(),
                serde_json::json!({"properties": {"mutated": true}}),
            ))
            .await
            .unwrap();
        assert_eq!(
            probe.status(),
            StatusCode::NOT_FOUND,
            "an unknown claim is 404 on this state, so the scoped read works"
        );

        let router = test_router(state, auth_ctx(bad_client_id));

        let resp = router
            .oneshot(patch_request(
                claim_id,
                serde_json::json!({"properties": {"mutated": true}}),
            ))
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::INTERNAL_SERVER_ERROR,
            "provenance failure → 500"
        );

        // Claim must be unchanged (transaction rolled back)
        let props: serde_json::Value =
            sqlx::query_scalar("SELECT properties FROM claims WHERE id = $1")
                .bind(claim_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(
            props["original"],
            serde_json::json!(true),
            "properties rolled back"
        );
        assert!(
            props.get("mutated").is_none(),
            "mutation must not have committed"
        );

        // No provenance row must have been written
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM provenance_log WHERE record_id = $1 AND action = 'patch'",
        )
        .bind(claim_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(count, 0, "no provenance row committed");
    }

    // ────────────────────────────────────────────────────────────────────────
    // TEST 13: create_claim_core's own scope check, called directly
    // ────────────────────────────────────────────────────────────────────────

    /// Pins the scope check at the TOP of `create_claim_core`, independent of
    /// the `create_claim` HTTP handler that wraps it.
    ///
    /// `tests/create_claim_missing_scope_403.rs` proves the same refusal over
    /// HTTP, but that alone cannot distinguish "the check lives in
    /// `create_claim_core`" from "the check moved into the `create_claim`
    /// handler" — every HTTP request still goes through the handler either
    /// way. This test calls `create_claim_core` directly, bypassing
    /// `create_claim` entirely, so it fails if the check is hoisted out of
    /// the core and left only in the handler (every other caller of the core,
    /// including a future batch-item path, would then write unchecked).
    #[tokio::test]
    async fn test_create_claim_core_missing_scope_403() {
        let pool = test_pool_or_skip!();
        let client_id = Uuid::new_v4();

        // No `oauth_clients` row and no `AgentRepository::ensure_for_client`
        // call needed: `create_claim_core`'s scope check is the FIRST
        // statement in the function body, before any FK-checked write or
        // agent/personal-group provisioning, so this principal never needs
        // to exist as a real agent for the refusal to be observable. Using
        // `ensure_for_client` here would also add an unregistered call site
        // to `crates/epigraph-db/tests/personal_group_mint_ratchet.rs`'s
        // scan, which requires every call site that can reach the
        // personal-group mint to be registered with a justification.
        let viewer = epigraph_db::visibility::Viewer::resolve(&pool, client_id)
            .await
            .expect("resolve viewer");

        // Auth is present but lacks claims:write, exactly like
        // `test_patch_missing_scope_403` above.
        let auth = AuthContext {
            client_id,
            agent_id: Some(client_id),
            owner_id: Some(client_id),
            client_type: ClientType::Service,
            scopes: vec!["claims:read".to_string()],
            jti: Uuid::new_v4(),
            family_id: None,
            elevation_claim: None,
            elevation: None,
            admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
            delegated_by: None,
        };

        let state = AppState::with_db(
            pool.clone(),
            ApiConfig {
                require_packet_signatures: false,
                ..Default::default()
            },
        );

        let content = format!("create_claim_core direct scope probe {}", Uuid::new_v4());
        let request = CreateClaimRequest {
            content: content.clone(),
            agent_id: client_id,
            trace_id: None,
            initial_truth: None,
            content_hash: None,
            properties: None,
            evidence_id: None,
            privacy_tier: None,
            group_id: None,
            encrypted_content: None,
            encryption_epoch: None,
            labels: vec![],
            if_not_exists: false,
            derived_from: None,
            visibility: None,
        };

        let result = create_claim_core(&state, &viewer, Some(&auth), request).await;
        match result {
            Err(ApiError::Forbidden { reason }) => {
                assert!(
                    reason.contains("claims:write"),
                    "the refusal must name the missing scope: {reason}"
                );
            }
            other => panic!(
                "expected Err(ApiError::Forbidden {{ .. }}) naming claims:write, got {other:?}"
            ),
        }

        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM claims WHERE content = $1")
            .bind(&content)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(
            count, 0,
            "no row may land when create_claim_core's own scope check refuses the call"
        );
    }
    // ────────────────────────────────────────────────────────────────────────
    // TEST 14: create_claim_core refuses a missing caller before anything else
    // ────────────────────────────────────────────────────────────────────────

    /// Pins the `let Some(ctx) = auth_ctx else { return Err(Unauthorized) }`
    /// guard at the TOP of `create_claim_core`.
    ///
    /// `None` is unreachable over HTTP — `ViewerExtractor` and the bearer
    /// middleware answer 401 before `create_claim` runs — so only a direct
    /// call can reach this arm, and every other caller of the core (the batch
    /// route, one call per item) depends on it holding.
    ///
    /// Two requests, because one cannot tell the guard's POSITION:
    ///
    /// * a valid public request — the refusal must be `Unauthorized`, not a
    ///   scope 403 or a write;
    /// * an EMPTY-content request — with the guard anywhere below the content
    ///   check this would be a 400 `ValidationError`, so `Unauthorized` here
    ///   is what proves the caller is bound before any validation runs.
    ///
    /// No row count is asserted: the guard is the function's first statement,
    /// so there is no write it could follow, and a `SELECT .. FROM claims
    /// WHERE content = ..` read-back would add a second scalar read to this
    /// module's `TEST_ONLY_INLINE_READS` register in
    /// `tests/viewer_route_table_lint.rs` for no extra evidence.
    #[tokio::test]
    async fn test_create_claim_core_without_auth_ctx_is_401() {
        let pool = test_pool_or_skip!();
        let principal = Uuid::new_v4();
        let viewer = epigraph_db::visibility::Viewer::resolve(&pool, principal)
            .await
            .expect("resolve viewer");
        let state = AppState::with_db(
            pool.clone(),
            ApiConfig {
                require_packet_signatures: false,
                ..Default::default()
            },
        );

        for (what, content) in [
            (
                "a valid public request",
                format!("create_claim_core no-auth probe {}", Uuid::new_v4()),
            ),
            ("an empty-content request", String::new()),
        ] {
            let request = CreateClaimRequest {
                content,
                agent_id: principal,
                trace_id: None,
                initial_truth: None,
                content_hash: None,
                properties: None,
                evidence_id: None,
                privacy_tier: None,
                group_id: None,
                encrypted_content: None,
                encryption_epoch: None,
                labels: vec![],
                if_not_exists: false,
                derived_from: None,
                visibility: None,
            };
            let result = create_claim_core(&state, &viewer, None, request).await;
            assert!(
                matches!(result, Err(ApiError::Unauthorized { .. })),
                "{what}: a call with no AuthContext must be refused Unauthorized \
                 before any validation or write, got {result:?}"
            );
        }
    }
}
