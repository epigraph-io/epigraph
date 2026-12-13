//! Candidate claims and edges (migration 417, backlog d24e7189): rows stored
//! for review that move no belief until they are committed.
//!
//! A row's `candidate_state` is `committed` (the default, as every row was
//! before 417), `candidate` or `rejected`. The state machine is the database's
//! (`epigraph_candidate_state_guard`): a candidate is committed or rejected
//! once, a rejection needs a reason, and who decided and when are stamped from
//! the session, never written. What a non-committed row does NOT do:
//!
//! * the edge factor mint and the recompute enqueue skip it (migration 417);
//! * the engine's edge wire stores no edge-slot BBA for it, or for an edge
//!   whose source claim is not committed ([`CandidateStateRepository::edge_wire_blocked`],
//!   read by `epigraph_engine::edge_factor::auto_wire_ds_for_edge_with`).
//!
//! Committing wires the row the way the normal write would have; that is the
//! engine's `candidate_review`, which calls the decisions here and then wires.

use chrono::{DateTime, Utc};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::errors::DbError;
use crate::visibility::Viewer;

/// A reviewer's decision on a candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CandidateDecision {
    /// The row joins the graph: it is wired as the normal write would have
    /// wired it.
    Commit,
    /// The row is kept, with the reason, and never moves belief.
    Reject,
}

impl CandidateDecision {
    /// The `epigraph_candidate_state` label the decision writes.
    #[must_use]
    pub const fn state(self) -> &'static str {
        match self {
            Self::Commit => "committed",
            Self::Reject => "rejected",
        }
    }
}

/// An edge a decision moved out of `candidate`, with what wiring it needs.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct DecidedEdge {
    pub id: Uuid,
    pub source_id: Uuid,
    pub source_type: String,
    pub target_id: Uuid,
    pub target_type: String,
    pub relationship: String,
    /// The source claim's author (the edge BBA's `source_agent_id`, as the
    /// normal write attributes it), when the source is a claim the session
    /// can read.
    pub source_agent_id: Option<Uuid>,
}

/// One row of the review queue.
#[derive(Debug, Clone, PartialEq, sqlx::FromRow)]
pub struct CandidateQueueRow {
    /// `claim` or `edge`.
    pub kind: String,
    pub id: Uuid,
    /// The claim's text (claims only).
    pub content: Option<String>,
    /// The edge's relationship and endpoints (edges only).
    pub relationship: Option<String>,
    pub source_id: Option<Uuid>,
    pub target_id: Option<Uuid>,
    pub owner_group_id: Option<Uuid>,
    pub created_at: DateTime<Utc>,
}

/// Reads and decisions on candidate rows.
pub struct CandidateStateRepository;

impl CandidateStateRepository {
    /// Make every claim and edge this TRANSACTION inserts from now on a
    /// candidate (migration 417's `epigraph.candidate_writes`, transaction
    /// local): a route stages a whole write without changing any writer's
    /// SQL. Only ever weakens a write (a candidate moves no belief), so no
    /// viewer bounds it.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the statement fails.
    pub async fn arm_candidate_writes(conn: &mut PgConnection) -> Result<(), DbError> {
        sqlx::query("SELECT set_config('epigraph.candidate_writes', 'on', true)")
            .execute(&mut *conn)
            .await?;
        Ok(())
    }

    /// Whether wiring `edge_id` from `source_id` must store nothing: the edge,
    /// or its source claim, is a candidate or rejected row the viewer can
    /// read. A row the viewer cannot read does not block here; the wire's own
    /// source read finds no interval for an unreadable source.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the query fails.
    pub async fn edge_wire_blocked(
        conn: &mut PgConnection,
        viewer: &Viewer,
        edge_id: Uuid,
        source_id: Uuid,
    ) -> Result<bool, DbError> {
        let sql = viewer.splice(
            "SELECT EXISTS (SELECT 1 FROM edges e \
                             WHERE e.id = $1 AND e.candidate_state <> 'committed' \
                             /* {EDGE_VISIBILITY:e} */) \
                 OR EXISTS (SELECT 1 FROM claims c \
                             WHERE c.id = $2 AND c.candidate_state <> 'committed' \
                             /* {VISIBILITY:c} */)",
            3,
        );
        let mut q = sqlx::query_scalar::<_, bool>(&sql)
            .bind(edge_id)
            .bind(source_id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_one(&mut *conn).await?)
    }

    /// Commit or reject the candidate edges among `ids` the viewer may write;
    /// returns the edges decided. An id that is not a candidate, or not
    /// writable by the viewer, is left as it is and not returned.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the update fails; a guard refusal
    /// (`CND04` no principal, `CND05` a rejection without a reason) rolls the
    /// whole statement back.
    pub async fn decide_edges(
        conn: &mut PgConnection,
        viewer: &Viewer,
        ids: &[Uuid],
        decision: CandidateDecision,
        reason: Option<&str>,
    ) -> Result<Vec<DecidedEdge>, DbError> {
        let sql = viewer.splice_write(
            "UPDATE edges AS e \
                SET candidate_state = $2::epigraph_candidate_state, candidate_reason = $3 \
              WHERE e.id = ANY($1) AND e.candidate_state = 'candidate' /* {WRITABLE:e} */ \
          RETURNING e.id, e.source_id, e.source_type, e.target_id, e.target_type, \
                    e.relationship, \
                    (SELECT s.agent_id FROM claims s \
                      WHERE e.source_type = 'claim' AND s.id = e.source_id) AS source_agent_id",
            4,
        );
        let mut q = sqlx::query_as::<_, DecidedEdge>(&sql)
            .bind(ids)
            .bind(decision.state())
            .bind(reason);
        if let Some(w) = viewer.writable_bind() {
            q = q.bind(w);
        }
        Ok(q.fetch_all(&mut *conn).await?)
    }

    /// Commit or reject the candidate claims among `ids` the viewer may
    /// write; returns the ids decided. An id that is not a candidate, or not
    /// writable by the viewer, is left as it is and not returned.
    ///
    /// # Errors
    /// As [`Self::decide_edges`].
    pub async fn decide_claims(
        conn: &mut PgConnection,
        viewer: &Viewer,
        ids: &[Uuid],
        decision: CandidateDecision,
        reason: Option<&str>,
    ) -> Result<Vec<Uuid>, DbError> {
        let sql = viewer.splice_write(
            "UPDATE claims AS c \
                SET candidate_state = $2::epigraph_candidate_state, candidate_reason = $3 \
              WHERE c.id = ANY($1) AND c.candidate_state = 'candidate' /* {WRITABLE:c} */ \
          RETURNING c.id",
            4,
        );
        let mut q = sqlx::query_scalar::<_, Uuid>(&sql)
            .bind(ids)
            .bind(decision.state())
            .bind(reason);
        if let Some(w) = viewer.writable_bind() {
            q = q.bind(w);
        }
        Ok(q.fetch_all(&mut *conn).await?)
    }

    /// The committed, in-force edges out of `claim_id` the viewer can read:
    /// what committing the claim wires (each was skipped while its source was
    /// a candidate).
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the query fails.
    pub async fn committed_out_edges(
        conn: &mut PgConnection,
        viewer: &Viewer,
        claim_id: Uuid,
    ) -> Result<Vec<DecidedEdge>, DbError> {
        let sql = viewer.splice(
            "SELECT e.id, e.source_id, e.source_type, e.target_id, e.target_type, \
                    e.relationship, \
                    (SELECT s.agent_id FROM claims s \
                      WHERE s.id = e.source_id /* {VISIBILITY:s} */) AS source_agent_id \
               FROM edges e \
              WHERE e.source_id = $1 AND e.source_type = 'claim' \
                AND e.candidate_state = 'committed' \
                AND (e.valid_to IS NULL OR e.valid_to > now()) \
                /* {EDGE_VISIBILITY:e} */ \
              ORDER BY e.created_at, e.id",
            2,
        );
        let mut q = sqlx::query_as::<_, DecidedEdge>(&sql).bind(claim_id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(&mut *conn).await?)
    }

    /// The review queue: candidate claims and edges the viewer can read,
    /// oldest first, at most `limit`.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the query fails.
    pub async fn list_queue(
        conn: &mut PgConnection,
        viewer: &Viewer,
        limit: i64,
    ) -> Result<Vec<CandidateQueueRow>, DbError> {
        let sql = viewer.splice(
            "SELECT q.kind, q.id, q.content, q.relationship, q.source_id, q.target_id, \
                    q.owner_group_id, q.created_at \
               FROM (SELECT 'claim'::text AS kind, c.id, c.content, NULL::text AS relationship, \
                            NULL::uuid AS source_id, NULL::uuid AS target_id, c.owner_group_id, \
                            c.created_at \
                       FROM claims c \
                      WHERE c.candidate_state = 'candidate' /* {VISIBILITY:c} */ \
                     UNION ALL \
                     SELECT 'edge', e.id, NULL, e.relationship, e.source_id, e.target_id, \
                            e.owner_group_id, e.created_at \
                       FROM edges e \
                      WHERE e.candidate_state = 'candidate' /* {EDGE_VISIBILITY:e} */) q \
              ORDER BY q.created_at, q.id \
              LIMIT $1",
            2,
        );
        let mut q = sqlx::query_as::<_, CandidateQueueRow>(&sql).bind(limit);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(&mut *conn).await?)
    }
}
