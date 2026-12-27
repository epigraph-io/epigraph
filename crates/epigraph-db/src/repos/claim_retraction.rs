//! The RETRACTION act: retire a claim as retracted by a named current claim
//! (backlog 5f0c974a; migration 398, the first act of the typed-retirement
//! work, K18).
//!
//! # What it writes
//!
//! On the CALLER's stamped transaction, in one savepoint:
//!
//! * the retired claim's row: `is_current = false`, both vectors nulled (the
//!   embedding invariant every retirement keeps, migration 052), and the
//!   typed record `retired_kind = 'retraction'`, `retired_into` = the
//!   retracting claim, `retired_at`, `retired_by`. NO new claim, and
//!   `supersedes` is untouched: `supersedes` means a revision only;
//! * one `retracted_by` edge, retired claim -> retracting claim, attested at
//!   INSERT by the transport's key, carrying who retracted it, with which
//!   tool, why and when ([`RETRACTION_PROPERTY`]). Written AFTER the
//!   retirement, so `auto_create_factor_from_edge` skips it (a non-current
//!   endpoint) and the edge never becomes a belief factor.
//!
//! What it does NOT do is the administrative cascade (cause `retraction`):
//! invalidating the BBAs the retired claim's outgoing edges froze onto other
//! writers' current claims. That runs on the maintenance connection
//! afterwards, or is deferred with the act, exactly as for a supersession.
//!
//! # Which record is authoritative
//!
//! The TYPED RECORD on the row (`retired_kind`, `retired_into`) is the
//! retraction's authority: 398's deferral check (CX03), the cascade's re-check
//! ([`ClaimRepository::retraction_recorded_conn`]) and the reader surface
//! ([`ClaimRepository::retirement_record`], `get_claim`'s `retirement`) all
//! read it. The `retracted_by` edge is the traversable copy, and the incoming
//! edge re-point of a later supersession or dedup of the retracting claim may
//! move it onto that claim's successor; the record keeps naming the claim the
//! retraction was made against.
//!
//! # Refusals (by kind, as every claim act answers them)
//!
//! * `Input`: the claim names itself as its retraction;
//! * `NotFound`: either claim is missing or unreadable on this session;
//! * `State`: the retracting claim is not current, or the claim is already
//!   retired;
//! * `State`: the retracting claim is not committed (migration 417: it waits
//!   for review or was rejected), or the claim to retract waits for review and
//!   has to be decided first. A REJECTED claim can be retracted;
//! * `Authority` (FA04): the retracting claim is not public and this session
//!   cannot write it, so recording it on the retired row would publish its id
//!   to the retired claim's readers (398's guard refuses the same write).

use uuid::Uuid;

use crate::errors::DbError;
use crate::repos::claim::ClaimRepository;
use crate::repos::claim_embedding::drop_space_vectors_cte;
use crate::repos::edge_signature::EdgeSigningKey;
use epigraph_core::ClaimId;

/// The relationship of the edge the retraction act writes, retired claim ->
/// retracting claim.
pub const RETRACTED_BY_RELATIONSHIP: &str = "retracted_by";

/// The edge property that carries the act's record: `retracted_by_agent`,
/// `tool`, `reason`, `retracted_at`.
pub const RETRACTION_PROPERTY: &str = "retraction";

/// The `claims.retired_kind` the retraction act writes (migration 398).
pub const RETIRED_KIND_RETRACTION: &str = "retraction";

/// A claim's typed retirement record as one reader sees it (migration 398),
/// from [`ClaimRepository::retirement_record`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct RetirementRecord {
    /// Which relation the retirement asserts (`retraction`).
    pub kind: String,
    /// The claim the retirement points at (for a retraction: the retracting
    /// claim), or `None` when THIS reader cannot read that claim: by FA04 a
    /// public retired claim may name a claim private to a group the retiring
    /// session writes, and its id is not disclosed to anyone else.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retired_into: Option<Uuid>,
    /// When the claim was retired.
    pub retired_at: Option<chrono::DateTime<chrono::Utc>>,
    /// Why, within the kind (migration 489); `None` when none is recorded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cause: Option<String>,
    /// The act that retired the claim named no cause: a `revision` whose
    /// record is `live` and has none. `false` with no `cause` where that is not
    /// known: a record from before migration 489 or typed afterwards, and a
    /// `withdrawal`, whose acts do not record the cause they know.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub cause_not_given: bool,
    /// `live` or `backfilled` (migration 489); `None` when not recorded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provenance: Option<String>,
}

/// One row of [`ClaimRepository::retirement_record`]'s read.
type RetirementRow = (
    String,
    Option<Uuid>,
    Option<chrono::DateTime<chrono::Utc>>,
    Option<String>,
    Option<String>,
);

/// What the retraction act wrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Retraction {
    /// The retired claim.
    pub retracted: Uuid,
    /// The current claim that retracts it.
    pub retracted_by: Uuid,
    /// The `retracted_by` edge.
    pub edge_id: Uuid,
    /// A reason was given and not kept, because one of the two claims is
    /// sealed ([`super::claim::REASON_WITHHELD_NOTICE`]).
    pub reason_withheld: bool,
}

impl ClaimRepository {
    /// Retire `retracted` as RETRACTED by the current claim `retracted_by`,
    /// on the caller's stamped connection (see the module docs). `tool` names
    /// the surface (`retract_claim`, `http:retract_claim`); `reason` is the
    /// caller's text, recorded on the edge. With either claim sealed the edge
    /// records that a reason was given and withheld, not its text.
    ///
    /// Write authority is the stamped session's row security (the caller's
    /// stamp, or the server agent's on the MCP `claims:admin` borrow), as for
    /// [`Self::supersede_act_conn`] and [`Self::mark_duplicate_act_conn`]: the
    /// retiring UPDATE carries no spliced predicate, and a claim the session
    /// may read but not write is refused with nothing written.
    ///
    /// # Errors
    /// The refusals of the module docs; `DbError::WriteRefused` when the
    /// session may not write the claim; `DbError::QueryFailed` for a refused
    /// statement; `DbError::InvalidData` if the edge cannot be attested.
    pub async fn retract_act_conn(
        conn: &mut sqlx::PgConnection,
        key: Option<EdgeSigningKey<'_>>,
        retracted: ClaimId,
        retracted_by: ClaimId,
        tool: &str,
        reason: &str,
    ) -> Result<Retraction, DbError> {
        use sqlx::Acquire;
        let x: Uuid = retracted.into();
        let y: Uuid = retracted_by.into();
        if x == y {
            // Input: a claim cannot be its own retraction.
            return Err(DbError::Refused {
                kind: crate::RefusalKind::Input,
                message: format!(
                    "retract_claim: claim {x} cannot be retracted by itself; nothing was written"
                ),
            });
        }
        let mut tx = conn.begin().await?;

        // The retracting claim: readable, CURRENT, COMMITTED, and public or written by
        // this session (FA04). A plain read, not FOR SHARE (that would take
        // the UPDATE policy on a claim the caller may only read).
        let target: Option<(bool, bool, String)> = sqlx::query_as(
            r#"-- VISIBILITY-EXEMPT: WRITE path. PR-16 owns the write-side predicate; this read is part of the mutation it guards, not a disclosure to a caller.
            SELECT COALESCE(c.is_current, true),
                   NOT public.epigraph_session_is_privileged_writer()
                   AND c.visibility::text <> 'public'
                   AND NOT public.epigraph_session_writes_node(c.id, 'claim'),
                   c.candidate_state::text
              FROM claims c WHERE c.id = $1"#,
        )
        .bind(y)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((target_current, foreign_private, target_state)) = target else {
            return Err(DbError::NotFound {
                entity: "Claim".into(),
                id: y,
            });
        };
        if !target_current {
            // State: the named retraction was itself retired.
            return Err(DbError::Refused {
                kind: crate::RefusalKind::State,
                message: format!(
                    "retract_claim: the retracting claim {y} is not current; a retraction \
                     names a CURRENT claim; nothing was written"
                ),
            });
        }
        if foreign_private {
            // Authority: the session may read the retracting claim but not
            // write it, and it is not public.
            return Err(DbError::Refused {
                kind: crate::RefusalKind::Authority,
                message: format!(
                    "FA04: the retracting claim {y} is not public and this session cannot \
                     write it; a retraction may point only at a PUBLIC claim or one the \
                     session writes; nothing was written"
                ),
            });
        }

        // State: only a claim that is part of the graph retracts another
        // (migration 417). Read without a lock: a committed claim stays so.
        match target_state.as_str() {
            "committed" => {}
            "candidate" => return Err(DbError::waiting_candidate("claim", y)),
            _ => {
                return Err(DbError::Refused {
                    kind: crate::RefusalKind::State,
                    message: format!(
                        "retract_claim: the retracting claim {y} was rejected in review; a \
                         retraction names a COMMITTED claim; nothing was written"
                    ),
                })
            }
        }

        // The retired claim, locked: it must exist (to this session), be
        // current, and not wait for review.
        let current: Option<(bool, bool)> = sqlx::query_as(
            r#"-- VISIBILITY-EXEMPT: WRITE path. PR-16 owns the write-side predicate; this read is part of the mutation it guards, not a disclosure to a caller.
            SELECT COALESCE(is_current, true), candidate_state = 'candidate'
              FROM claims WHERE id = $1 FOR UPDATE"#,
        )
        .bind(x)
        .fetch_optional(&mut *tx)
        .await?;
        match current {
            None => {
                return Err(DbError::NotFound {
                    entity: "Claim".into(),
                    id: x,
                })
            }
            // State: already retired (superseded, marked, withdrawn or
            // retracted before).
            Some((false, _)) => {
                return Err(DbError::Refused {
                    kind: crate::RefusalKind::State,
                    message: format!(
                        "retract_claim: claim {x} is not current; it is already retired; \
                         nothing was written"
                    ),
                })
            }
            // State: it leaves the review queue by a decision on it.
            Some((true, true)) => return Err(DbError::waiting_candidate("claim", x)),
            Some((true, false)) => {}
        }

        // THE RETIREMENT. Both vectors nulled in the same statement as the
        // flip (chk_deprecated_no_embedding, migration 052). `retired_by` and
        // `retired_at` are the database's word: 398's guard re-stamps them on
        // an application session; set here too so a privileged session's row
        // carries them. Row security (claims_tenancy's UPDATE policy) decides
        // write authority on the stamped session.
        let flipped = sqlx::query(&format!(
            "{drop_space_vectors}\
             UPDATE claims AS c \
                SET is_current = false, embedding = NULL, embedding_3072 = NULL, \
                    retired_kind = $3, retired_into = $2, retired_at = now(), \
                    retired_by = COALESCE( \
                        public.epigraph_admin_borrow_caller(c.id), \
                        public.epigraph_principal_id()), \
                    updated_at = NOW() \
              WHERE c.id = $1 AND c.is_current",
            drop_space_vectors = drop_space_vectors_cte("= $1"),
        ))
        .bind(x)
        .bind(y)
        .bind(RETIRED_KIND_RETRACTION)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if flipped != 1 {
            // The row is locked and current (above), so the only row the
            // UPDATE policy drops is one this session may not write.
            return Err(DbError::WriteRefused {
                entity: "Claim".to_string(),
                id: x,
                action: "retract".to_string(),
            });
        }

        // The caller's words about a sealed claim are not kept. `x` is locked
        // above; the check waits for a seal of `y` in flight.
        let reason_withheld =
            !reason.is_empty() && super::claim::either_sealed_conn(&mut tx, [x, y]).await?;

        // THE RECORD as a traversable graph fact, built by the database on
        // this transaction from the row it just wrote.
        let properties: serde_json::Value = sqlx::query_scalar(
            r#"-- VISIBILITY-EXEMPT: WRITE path. PR-16 owns the write-side predicate; this read is part of the mutation it guards, not a disclosure to a caller.
            SELECT jsonb_build_object($2::text, jsonb_strip_nulls(jsonb_build_object(
                       'retracted_by_agent', c.retired_by,
                       'tool', $3::text,
                       'reason', NULLIF($4::text, ''),
                       $5::text, $6::text,
                       'retracted_at', c.retired_at)))
              FROM claims c WHERE c.id = $1"#,
        )
        .bind(x)
        .bind(RETRACTION_PROPERTY)
        .bind(tool)
        .bind(if reason_withheld { "" } else { reason })
        .bind(super::claim::REASON_WITHHELD_KEY)
        .bind(reason_withheld.then_some(super::claim::CLAIM_SEALED))
        .fetch_one(&mut *tx)
        .await?;
        let edge_id = crate::repos::edge::EdgeRepository::create_signed_conn(
            &mut tx,
            key,
            x,
            "claim",
            y,
            "claim",
            RETRACTED_BY_RELATIONSHIP,
            Some(properties),
            None,
            None,
        )
        .await?;
        tx.commit().await?;
        Ok(Retraction {
            retracted: x,
            retracted_by: y,
            edge_id,
            reason_withheld,
        })
    }

    /// The typed retirement record of `claim_id` as `viewer` sees it, or
    /// `None` when the claim is unreadable to `viewer`, missing, or carries no
    /// typed record (current, or retired by an act that does not type it
    /// yet). `retired_into` is filtered by the same viewer predicate as the
    /// claim itself, so a reader learns the id of the claim a retirement points
    /// at only when it may read that claim. The retiring agent is not
    /// returned: on the MCP `claims:admin` borrow it names the caller, and the
    /// edge's record is where an audit reads it.
    ///
    /// # Errors
    /// The query's error.
    pub async fn retirement_record<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        claim_id: Uuid,
    ) -> Result<Option<RetirementRecord>, DbError> {
        let sql = viewer.splice(
            r#"
            SELECT c.retired_kind, k.id, c.retired_at, c.retired_cause, c.retired_provenance
            FROM claims c
            LEFT JOIN claims k ON k.id = c.retired_into /* {VISIBILITY:k} */
            WHERE c.id = $1
              AND c.retired_kind IS NOT NULL
              /* {VISIBILITY:c} */
            "#,
            2,
        );
        let mut q = sqlx::query_as::<_, RetirementRow>(&sql).bind(claim_id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_optional(executor).await?.map(
            |(kind, retired_into, retired_at, cause, provenance)| RetirementRecord {
                cause_not_given: cause.is_none()
                    && kind == crate::repos::claim::RETIRED_KIND_REVISION
                    && provenance.as_deref() == Some("live"),
                kind,
                retired_into,
                retired_at,
                cause,
                provenance,
            },
        ))
    }

    /// Whether `retracted` carries a committed retraction record pointing at
    /// `retracted_by` (not current, `retired_kind = 'retraction'`,
    /// `retired_into = retracted_by`). The administrative cascade re-verifies
    /// the act with it before repairing anything.
    ///
    /// # Errors
    /// The query's error.
    pub async fn retraction_recorded_conn(
        conn: &mut sqlx::PgConnection,
        retracted: Uuid,
        retracted_by: Uuid,
    ) -> Result<bool, DbError> {
        Ok(sqlx::query_scalar(
            r#"-- VISIBILITY-EXEMPT: maintenance read; the retraction cascade re-verifies the committed act on the privileged connection.
            SELECT EXISTS (SELECT 1 FROM claims
                            WHERE id = $1 AND NOT COALESCE(is_current, true)
                              AND retired_kind = $3 AND retired_into = $2)"#,
        )
        .bind(retracted)
        .bind(retracted_by)
        .bind(RETIRED_KIND_RETRACTION)
        .fetch_one(&mut *conn)
        .await?)
    }
}
