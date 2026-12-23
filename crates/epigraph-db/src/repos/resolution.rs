//! `claim_resolutions` (migration 453): what each resolution claim settled.
//!
//! The act that writes a resolution is `epigraph_service::resolutions`; this
//! is its database half and the read every front end shows a resolution
//! through. See `docs/architecture/resolutions-are-claims.md`.

use chrono::{DateTime, Utc};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::errors::DbError;
use crate::refusal_codes::Family;
use crate::visibility::Viewer;

/// What a resolution settles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolutionSubject {
    /// A challenge, by its id.
    Challenge(Uuid),
    /// A conflict between two claims, decided for `winner`. The order of the
    /// two does not matter.
    Conflict { a: Uuid, b: Uuid, winner: Uuid },
}

impl ResolutionSubject {
    /// `(challenge, a, b, winner)` as the definers take them.
    const fn binds(self) -> (Option<Uuid>, Option<Uuid>, Option<Uuid>, Option<Uuid>) {
        match self {
            Self::Challenge(id) => (Some(id), None, None, None),
            Self::Conflict { a, b, winner } => (None, Some(a), Some(b), Some(winner)),
        }
    }
}

/// What the next resolution of a subject will be, decided by
/// `epigraph_resolution_begin` under the lock it leaves held.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ResolutionPlan {
    /// The claim decided about.
    #[sqlx(rename = "o_settled")]
    pub settled_claim_id: Uuid,
    /// The challenge whose state shows the answer; `None` when a conflict is
    /// decided against a claim that has none for it yet, which files one.
    #[sqlx(rename = "o_decided")]
    pub decided_challenge_id: Option<Uuid>,
    /// The resolutions it competes with, each of which it challenges: the one
    /// in force first, then every undecided one.
    #[sqlx(rename = "o_challenges")]
    pub challenges: Vec<Uuid>,
    /// Kept in the settled claim's own group, for readers who may not be able
    /// to read the other claim: its words must not name that claim.
    #[sqlx(rename = "o_own_home")]
    pub own_home: bool,
    /// Where the resolution claim belongs.
    #[sqlx(rename = "o_owner")]
    pub owner_group_id: Uuid,
    /// `public` or `group`.
    #[sqlx(rename = "o_visibility")]
    pub visibility: String,
}

/// One resolution as a reader is shown it.
#[derive(Debug, Clone, PartialEq, sqlx::FromRow, serde::Serialize, serde::Deserialize)]
pub struct ResolutionView {
    /// The resolution claim.
    pub resolution_claim_id: Uuid,
    /// Who made it: the claim's author.
    pub resolved_by: Uuid,
    pub created_at: DateTime<Utc>,
    /// `challenge` or `conflict`.
    pub subject: String,
    /// `accepted` or `rejected`, of a challenge on `settled_claim_id`.
    pub verdict: String,
    pub settled_claim_id: Uuid,
    /// The other claim of a conflict it was decided for.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub winner_id: Option<Uuid>,
    /// The challenge it answers.
    pub challenge_id: Uuid,
    /// Whether this is the answer that stands now.
    pub in_force: bool,
    /// Whether a challenge on the resolution claim is open.
    pub disputed: bool,
    /// Whether its author also settled a challenge on it, or one it filed: the
    /// same person on both sides of a dispute.
    pub settled_own_dispute: bool,
    /// The earlier resolutions it challenges, of those the reader can read;
    /// the one that was in force first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub challenges_resolution_ids: Vec<Uuid>,
    /// The challenge it filed on each, in the same order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub filed_challenge_ids: Vec<Uuid>,
}

pub struct ResolutionRepository;

impl ResolutionRepository {
    /// Check that the session may resolve `subject` with `verdict` and say
    /// what the resolution will be. Holds the locks of the claims concerned
    /// until the transaction ends, so `conn` must be inside one.
    ///
    /// # Errors
    /// `DbError::Refused` for `RSV03` and `RSV04`; `DbError::QueryFailed` with
    /// `epigraph_resolve_challenge`'s own SQLSTATEs (`P0002` missing or
    /// unreadable, `42501` not a writer of the claim's group, `55000`
    /// withdrawn, `22023` not a status) for the rest; and `42883` on a
    /// database below migration 453. Nothing is written.
    pub async fn begin(
        conn: &mut PgConnection,
        subject: ResolutionSubject,
        verdict: &str,
    ) -> Result<ResolutionPlan, DbError> {
        let (challenge, a, b, winner) = subject.binds();
        sqlx::query_as::<_, ResolutionPlan>(
            "SELECT o_settled, o_decided, o_challenges, o_own_home, o_owner, \
                    o_visibility::text AS o_visibility \
               FROM public.epigraph_resolution_begin($1, $2, $3, $4, $5)",
        )
        .bind(challenge)
        .bind(a)
        .bind(b)
        .bind(winner)
        .bind(verdict)
        .fetch_one(conn)
        .await
        .map_err(|e| DbError::from_definer(e, Family::Resolution))
    }

    /// Record `resolution_claim_id` as the resolution of `subject` and settle
    /// what it settles. `filed` is the pending challenges the caller filed for
    /// it: one on each of the plan's `challenges`, in that order, then one on
    /// the losing claim when the plan names no decided challenge.
    /// `epigraph_resolution_record` decides everything again.
    ///
    /// # Errors
    /// As [`Self::begin`], and `DbError::Refused` for `RSV01` (the words name
    /// a claim their readers may not be able to read), `RSV02` (it would
    /// change the answer about a claim the session does not write) and `RSV05`
    /// (the claim or a challenge is not what the resolution calls for).
    pub async fn record(
        conn: &mut PgConnection,
        resolution_claim_id: Uuid,
        subject: ResolutionSubject,
        verdict: &str,
        filed: &[Uuid],
        details: Option<&serde_json::Value>,
    ) -> Result<(), DbError> {
        let (challenge, a, b, winner) = subject.binds();
        sqlx::query("SELECT public.epigraph_resolution_record($1, $2, $3, $4, $5, $6, $7, $8)")
            .bind(resolution_claim_id)
            .bind(challenge)
            .bind(a)
            .bind(b)
            .bind(winner)
            .bind(verdict)
            .bind(filed)
            .bind(details)
            .execute(conn)
            .await
            .map_err(|e| DbError::from_definer(e, Family::Resolution))?;
        Ok(())
    }

    /// The resolutions of `challenges`, and those that filed one of them,
    /// oldest first. A resolution is listed only to a viewer that can read it
    /// and every claim it names.
    pub async fn for_challenges(
        conn: &mut PgConnection,
        viewer: &Viewer,
        challenges: &[Uuid],
    ) -> Result<Vec<ResolutionView>, DbError> {
        Self::views(
            conn,
            viewer,
            "AND (r.decided_challenge_id = ANY ($1) OR r.taken_over_ids && $1 OR r.filed_ids && $1)",
            challenges,
        )
        .await
    }

    /// The resolutions that name `claim`, and its own record when it is a
    /// resolution claim, oldest first. Listed as [`Self::for_challenges`].
    pub async fn for_claim(
        conn: &mut PgConnection,
        viewer: &Viewer,
        claim: Uuid,
    ) -> Result<Vec<ResolutionView>, DbError> {
        Self::views(
            conn,
            viewer,
            "AND (r.claim_lo = ANY ($1) OR r.claim_hi = ANY ($1) \
                  OR r.resolution_claim_id = ANY ($1))",
            &[claim],
        )
        .await
    }

    async fn views(
        conn: &mut PgConnection,
        viewer: &Viewer,
        filter: &str,
        ids: &[Uuid],
    ) -> Result<Vec<ResolutionView>, DbError> {
        let sql = viewer.splice(
            &format!(
                "SELECT r.resolution_claim_id, rc.agent_id AS resolved_by, r.created_at, \
            r.subject_kind AS subject, r.verdict, r.settled_claim_id, r.winner_id, \
            r.decided_challenge_id AS challenge_id, s.o_in_force AS in_force, \
            s.o_disputed AS disputed, s.o_settled_own_dispute AS settled_own_dispute, \
            d.on_ids AS challenges_resolution_ids, d.filed_ids AS filed_challenge_ids \
       FROM claim_resolutions r \
       JOIN claims rc ON rc.id = r.resolution_claim_id /* {{VISIBILITY:rc}} */ \
       JOIN claims lo ON lo.id = r.claim_lo /* {{VISIBILITY:lo}} */ \
       LEFT JOIN claims hi ON hi.id = r.claim_hi /* {{VISIBILITY:hi}} */ \
       LEFT JOIN claims wi ON wi.id = r.winner_id /* {{VISIBILITY:wi}} */ \
      CROSS JOIN LATERAL ( \
            SELECT COALESCE(array_agg(p.on_id ORDER BY p.n), '{{}}') AS on_ids, \
                   COALESCE(array_agg(p.filed_id ORDER BY p.n), '{{}}') AS filed_ids \
              FROM unnest(r.challenged_ids, r.filed_ids) WITH ORDINALITY p(on_id, filed_id, n) \
              JOIN claims ec ON ec.id = p.on_id /* {{VISIBILITY:ec}} */) d \
       JOIN public.epigraph_resolution_statuses(ARRAY( \
            SELECT r.resolution_claim_id FROM claim_resolutions r \
             WHERE true /* {{VISIBILITY:r}} */ {filter})) s ON s.o_resolution = r.resolution_claim_id \
      WHERE (r.claim_hi IS NULL OR hi.id IS NOT NULL) \
        AND (r.winner_id IS NULL OR wi.id IS NOT NULL) /* {{VISIBILITY:r}} */ \
             {filter} ORDER BY r.created_at, r.resolution_claim_id"
            ),
            2,
        );
        let mut q = sqlx::query_as::<_, ResolutionView>(&sql).bind(ids);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        q.fetch_all(conn).await.map_err(DbError::from)
    }
}
