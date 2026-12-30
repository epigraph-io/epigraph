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

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::errors::DbError;
use crate::repos::claim::{ClaimRepository, KeysetPosition};
use crate::repos::edge::EdgeRepository;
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

/// Which kind of row a queue page lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CandidateKind {
    Claim,
    Edge,
}

impl CandidateKind {
    /// The [`CandidateQueueRow::kind`] spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Claim => "claim",
            Self::Edge => "edge",
        }
    }

    /// The kind `raw` spells, exactly.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        [Self::Claim, Self::Edge]
            .into_iter()
            .find(|k| k.as_str() == raw)
    }
}

/// The rows [`CandidateStateRepository::uncommitted_among`] found, by id.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UncommittedRows(BTreeMap<Uuid, (CandidateKind, String)>);

impl UncommittedRows {
    /// `candidate` or `rejected` for a row that is not committed, else `None`:
    /// the `candidate_state` field of a reader's row.
    #[must_use]
    pub fn state_of(&self, id: Uuid) -> Option<String> {
        self.0.get(&id).map(|(_, state)| state.clone())
    }

    /// Whether the row was found, so is not committed.
    #[must_use]
    pub fn contains(&self, id: Uuid) -> bool {
        self.0.contains_key(&id)
    }

    /// The rows still waiting for review, in id order.
    pub fn waiting(&self) -> impl Iterator<Item = (CandidateKind, Uuid)> + '_ {
        self.0
            .iter()
            .filter(|(_, (_, state))| state == "candidate")
            .map(|(id, (kind, _))| (*kind, *id))
    }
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
    /// The claim's author (claims only).
    pub agent_id: Option<Uuid>,
    pub owner_group_id: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    /// Whether the reader may commit or reject it ([`session_decides_sql`]).
    pub can_decide: bool,
}

/// THE test of who may commit or reject the candidate row `alias` of `claims`
/// or `edges` (migration 417): the session writes for the group that owns it.
/// The decisions, the queue's `can_decide` and the dedup probes of live writes
/// ([`write_sees_sql`]) all spend this one. The groups are the ones the
/// transaction is stamped with, so an unstamped session decides nothing.
fn session_decides_sql(alias: &str) -> String {
    format!("{alias}.owner_group_id = ANY((SELECT public.epigraph_writable_groups())::uuid[])")
}

/// What the dedup probe of a live write matches, over the row `alias` of
/// `claims` or `edges`: a committed row, or a candidate this session could
/// decide. A rejected row is a record, and a candidate that waits for somebody
/// else is theirs to decide: the write goes through beside either, and leaves
/// it as it is.
pub(crate) fn write_sees_sql(alias: &str) -> String {
    format!(
        "({alias}.candidate_state = 'committed' \
          OR ({alias}.candidate_state = 'candidate' AND {}))",
        session_decides_sql(alias)
    )
}

/// A row just committed, and a committed one the reviewer can read that says
/// the same: the same text, or the same link in force.
#[derive(Debug, Clone, Copy, PartialEq, Eq, sqlx::FromRow, serde::Serialize)]
pub struct LiveTwin {
    pub id: Uuid,
    pub live_id: Uuid,
}

/// A link just written where a reviewer had rejected the same one.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow, serde::Serialize)]
pub struct RestoredLink {
    /// The link in force.
    pub edge_id: Uuid,
    /// The rejected one, which stays rejected.
    pub rejected_edge_id: Uuid,
    pub source_id: Uuid,
    pub target_id: Uuid,
    pub relationship: String,
}

impl CandidateQueueRow {
    /// The position after this row.
    #[must_use]
    pub const fn cursor(&self) -> KeysetPosition {
        KeysetPosition {
            created_at: self.created_at,
            id: self.id,
        }
    }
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

    /// End what [`Self::arm_candidate_writes`] began: the claims and edges
    /// this transaction inserts from now on are committed again. A route that
    /// stages one row arms only around that row's INSERT, so the record's own
    /// links (its authorship, its evidence) are not queued for review.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the statement fails.
    pub async fn disarm_candidate_writes(conn: &mut PgConnection) -> Result<(), DbError> {
        sqlx::query("SELECT set_config('epigraph.candidate_writes', 'off', true)")
            .execute(&mut *conn)
            .await?;
        Ok(())
    }

    /// Whether wiring `edge_id` from `source_id` must store nothing: the edge,
    /// or its source claim, is a candidate or rejected row the viewer can
    /// read. A row the viewer cannot read does not block here; the wire's own
    /// source read finds no interval for an unreadable source.
    ///
    /// A source that reads as waiting is read again under its link lock
    /// ([`Self::lock_claims_for_commit`] holds it exclusively), so a commit of
    /// the source that is open is waited for: it did not see this edge, and the
    /// answer must then be the committed one. A commit that starts later waits
    /// for this transaction and wires the edge itself. Any other source takes
    /// no lock, since only a waiting row's state can still change.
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
                             /* {EDGE_VISIBILITY:e} */), \
                    (SELECT c.candidate_state::text FROM claims c \
                      WHERE c.id = $2 /* {VISIBILITY:c} */)",
            3,
        );
        let mut locked = false;
        loop {
            let mut q = sqlx::query_as::<_, (bool, Option<String>)>(&sql)
                .bind(edge_id)
                .bind(source_id);
            if let Some(g) = viewer.group_bind() {
                q = q.bind(g);
            }
            let (edge_blocked, source) = q.fetch_one(&mut *conn).await?;
            if edge_blocked {
                return Ok(true);
            }
            match source.as_deref() {
                Some("candidate") if !locked => {
                    EdgeRepository::lock_link_endpoints_shared(&mut *conn, &[source_id]).await?;
                    locked = true;
                }
                state => return Ok(state.is_some_and(|s| s != "committed")),
            }
        }
    }

    /// Before the candidate claims among `ids` are committed, take the locks
    /// that make the commit and any concurrent link to or from them see each
    /// other, held to the end of the transaction. Only claims this session may
    /// decide are locked.
    ///
    /// 1. The per-claim link lock of each, EXCLUSIVE, in claim id order. A live
    ///    link holds it shared from before its INSERT, and so do
    ///    [`Self::lock_edges_for_commit`] and [`Self::edge_wire_blocked`]. So of
    ///    a claim's commit and a link's the second starts after the first has
    ///    ended: exactly one of them finds the link with both its rows committed
    ///    and wires it. A document ingest's walk holds it shared on the claims
    ///    it found waiting, before its first link, and so does the cascade that
    ///    moves a superseded claim's links, on the waiting claims at their other
    ///    ends.
    /// 2. The pairs of their symmetric links
    ///    ([`EdgeRepository::lock_symmetric_pairs_conn`]), under which a wire
    ///    asks whether another copy of the link is counted already.
    /// 3. The claims' rows and the targets their links wire, in one id order,
    ///    before any edge row (`MassFunctionRepository::lock_claim_for_refold`
    ///    states the order). The commits of a link's two ends, whose factor
    ///    needs both, meet on the target's row.
    ///
    /// The link locks come first because a link writer holds them while it
    /// waits for a target's row.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if a statement fails.
    pub async fn lock_claims_for_commit(
        conn: &mut PgConnection,
        viewer: &Viewer,
        ids: &[Uuid],
    ) -> Result<(), DbError> {
        let decides = session_decides_sql("c");
        let sql = viewer.splice(
            &format!(
                "SELECT c.id FROM claims c \
                  WHERE c.id = ANY($1) AND c.candidate_state = 'candidate' AND {decides} \
                    /* {{VISIBILITY:c}} */ ORDER BY c.id"
            ),
            2,
        );
        let mut q = sqlx::query_scalar::<_, Uuid>(&sql).bind(ids);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let own = q.fetch_all(&mut *conn).await?;
        for id in &own {
            EdgeRepository::lock_link_endpoint_for_repoint(&mut *conn, *id).await?;
        }
        // Read after the link locks: a link that was in flight is among them now.
        let sql = viewer.splice(
            "SELECT e.source_id, e.target_id, e.relationship::text FROM edges e \
              WHERE e.source_id = ANY($1) AND e.source_type = 'claim' AND e.target_type = 'claim' \
                AND e.candidate_state = 'committed' \
                AND (e.valid_to IS NULL OR e.valid_to > now()) \
                /* {EDGE_VISIBILITY:e} */",
            2,
        );
        let mut q = sqlx::query_as::<_, (Uuid, Uuid, String)>(&sql).bind(&own);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let links = q.fetch_all(&mut *conn).await?;
        Self::lock_pairs_of(&mut *conn, &links).await?;
        let mut rows: Vec<Uuid> = links.iter().map(|(_, target, _)| *target).collect();
        rows.extend(own);
        ClaimRepository::current_state_locked(&mut *conn, viewer, &rows).await?;
        Ok(())
    }

    async fn lock_pairs_of(
        conn: &mut PgConnection,
        links: &[(Uuid, Uuid, String)],
    ) -> Result<(), DbError> {
        let links: Vec<(Uuid, Uuid, &str)> = links
            .iter()
            .map(|(source, target, relationship)| (*source, *target, relationship.as_str()))
            .collect();
        EdgeRepository::lock_symmetric_pairs_conn(conn, &links).await
    }

    /// [`Self::lock_claims_for_commit`] for the candidate edges among `ids`:
    /// the link lock SHARED on each end that is still waiting (a decided
    /// claim's state is final, so it needs none), then the pairs of the
    /// symmetric ones ([`EdgeRepository::lock_symmetric_pairs_conn`]), then the
    /// target claims' rows, each in one order, before any edge row.
    ///
    /// The cascades that move links from one claim to another (supersession, the
    /// repair after a duplicate is marked, consolidation) lock the edge row
    /// first and claim rows after it, and share no lock with this commit that
    /// would order the two. A deadlock is therefore possible. It was not
    /// reproduced in four forced orderings of a link commit and a supersession;
    /// the other two cascades were not tried. The database would end one side.
    /// The commit then writes nothing and is answered as a lock conflict to
    /// retry; the cascade is recorded as failed and can be replayed
    /// (`replay_deferred_cascades`).
    ///
    /// # Errors
    /// `DbError::QueryFailed` if a statement fails.
    pub async fn lock_edges_for_commit(
        conn: &mut PgConnection,
        viewer: &Viewer,
        ids: &[Uuid],
    ) -> Result<(), DbError> {
        let decides = session_decides_sql("e");
        let sql = viewer.splice(
            &format!(
                "SELECT c.id, c.candidate_state = 'candidate', bool_or(c.id = e.target_id) \
                   FROM edges e \
                   JOIN claims c ON c.id IN (e.source_id, e.target_id) \
                  WHERE e.id = ANY($1) AND e.candidate_state = 'candidate' AND {decides} \
                    /* {{EDGE_VISIBILITY:e}} */ /* {{VISIBILITY:c}} */ \
                  GROUP BY c.id"
            ),
            2,
        );
        let mut q = sqlx::query_as::<_, (Uuid, bool, bool)>(&sql).bind(ids);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let ends = q.fetch_all(&mut *conn).await?;
        let waiting: Vec<Uuid> = ends.iter().filter(|e| e.1).map(|e| e.0).collect();
        EdgeRepository::lock_link_endpoints_shared(&mut *conn, &waiting).await?;
        let sql = viewer.splice(
            &format!(
                "SELECT e.source_id, e.target_id, e.relationship::text FROM edges e \
                  WHERE e.id = ANY($1) AND e.source_type = 'claim' AND e.target_type = 'claim' \
                    AND e.candidate_state = 'candidate' AND {decides} \
                    /* {{EDGE_VISIBILITY:e}} */"
            ),
            2,
        );
        let mut q = sqlx::query_as::<_, (Uuid, Uuid, String)>(&sql).bind(ids);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let links = q.fetch_all(&mut *conn).await?;
        Self::lock_pairs_of(&mut *conn, &links).await?;
        let targets: Vec<Uuid> = ends.iter().filter(|e| e.2).map(|e| e.0).collect();
        ClaimRepository::current_state_locked(&mut *conn, viewer, &targets).await?;
        Ok(())
    }

    /// The rows among `claim_ids` and `edge_ids` that are not committed, of
    /// those this session can see: what a reader marks its rows by, and what an
    /// ingest that converged on existing rows reports.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if a query fails.
    pub async fn uncommitted_among(
        conn: &mut PgConnection,
        viewer: &Viewer,
        claim_ids: &[Uuid],
        edge_ids: &[Uuid],
    ) -> Result<UncommittedRows, DbError> {
        let mut found = UncommittedRows::default();
        for (kind, ids, sql) in [
            (
                CandidateKind::Claim,
                claim_ids,
                "SELECT c.id, c.candidate_state::text FROM claims c \
                  WHERE c.id = ANY($1) AND c.candidate_state <> 'committed' /* {VISIBILITY:c} */",
            ),
            (
                CandidateKind::Edge,
                edge_ids,
                "SELECT e.id, e.candidate_state::text FROM edges e \
                  WHERE e.id = ANY($1) AND e.candidate_state <> 'committed' \
                    /* {EDGE_VISIBILITY:e} */",
            ),
        ] {
            if ids.is_empty() {
                continue;
            }
            let sql = viewer.splice(sql, 2);
            let mut q = sqlx::query_as::<_, (Uuid, String)>(&sql).bind(ids);
            if let Some(g) = viewer.group_bind() {
                q = q.bind(g);
            }
            for (id, state) in q.fetch_all(&mut *conn).await? {
                found.0.insert(id, (kind, state));
            }
        }
        Ok(found)
    }

    /// Of the claim to claim links `written`, those that say what a reviewer
    /// rejected: one row for each rejected link the viewer can read with the
    /// same ends and relationship, `alternative_of` either way round. A link
    /// that waits for review is not one.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the query fails.
    pub async fn rejected_beside(
        conn: &mut PgConnection,
        viewer: &Viewer,
        written: &[Uuid],
    ) -> Result<Vec<RestoredLink>, DbError> {
        if written.is_empty() {
            return Ok(Vec::new());
        }
        let sql = viewer.splice(
            "SELECT n.id AS edge_id, e.id AS rejected_edge_id, n.source_id, n.target_id, \
                    n.relationship::text AS relationship \
               FROM edges n \
               JOIN edges e \
                 ON ((e.source_id = n.source_id AND e.target_id = n.target_id) \
                     OR (n.relationship = 'alternative_of' \
                         AND e.source_id = n.target_id AND e.target_id = n.source_id)) \
                AND e.source_type = 'claim' AND e.target_type = 'claim' \
                AND e.relationship = ANY(ARRAY[n.relationship::text, \
                                               CASE WHEN lower(n.relationship) = ANY($2) \
                                                    THEN upper(n.relationship) END]) \
              WHERE n.id = ANY($1) AND n.source_type = 'claim' AND n.target_type = 'claim' \
                AND e.candidate_state = 'rejected' /* {EDGE_VISIBILITY:e} */ \
              ORDER BY n.id, e.created_at, e.id",
            3,
        );
        let mut q = sqlx::query_as::<_, RestoredLink>(&sql)
            .bind(written)
            .bind(epigraph_core::edge::relationships::CASE_FOLDED_RELATIONSHIPS);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(&mut *conn).await?)
    }

    /// [`Self::uncommitted_among`] for one claim: its `candidate_state` when it
    /// is not committed and this session can see it.
    ///
    /// # Errors
    /// As [`Self::uncommitted_among`].
    pub async fn uncommitted_state(
        conn: &mut PgConnection,
        viewer: &Viewer,
        claim_id: Uuid,
    ) -> Result<Option<String>, DbError> {
        let found = Self::uncommitted_among(conn, viewer, &[claim_id], &[]).await?;
        Ok(found.state_of(claim_id))
    }

    /// Commit or reject the candidate edges among `ids` the viewer may write;
    /// returns the edges decided. An id that is not a candidate, or not
    /// writable by the viewer, is left as it is and not returned.
    ///
    /// A rejected edge is also closed (`valid_to`), as a retracted one is: it
    /// leaves every in-force read and the in-force unique indexes, and its
    /// row keeps who rejected it, when and why. Not when it has not started
    /// yet (`valid_from` ahead), which `temporal_ordering` would refuse.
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
        let decides = session_decides_sql("e");
        let sql = viewer.splice_write(
            &format!(
                "UPDATE edges AS e \
                SET candidate_state = $2::epigraph_candidate_state, candidate_reason = $3, \
                    valid_to = CASE WHEN $2 = 'rejected' \
                                     AND (e.valid_from IS NULL OR e.valid_from < now()) \
                                    THEN LEAST(COALESCE(e.valid_to, now()), now()) \
                                    ELSE e.valid_to END \
              WHERE e.id = ANY($1) AND e.candidate_state = 'candidate' AND {decides} \
                    /* {{WRITABLE:e}} */ \
          RETURNING e.id, e.source_id, e.source_type, e.target_id, e.target_type, \
                    e.relationship, \
                    (SELECT s.agent_id FROM claims s \
                      WHERE e.source_type = 'claim' AND s.id = e.source_id) AS source_agent_id"
            ),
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
        let decides = session_decides_sql("c");
        let sql = viewer.splice_write(
            &format!(
                "UPDATE claims AS c \
                SET candidate_state = $2::epigraph_candidate_state, candidate_reason = $3 \
              WHERE c.id = ANY($1) AND c.candidate_state = 'candidate' AND {decides} \
                    /* {{WRITABLE:c}} */ \
          RETURNING c.id"
            ),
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

    /// For each row of `kind` among `ids`, the oldest OTHER committed row the
    /// viewer can read that says the same: a current claim with the same text,
    /// or a link in force over the same pair (either direction for a symmetric
    /// relationship). What a commit reports, because a live write goes through
    /// beside a candidate it could not decide.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the query fails.
    pub async fn live_twins(
        conn: &mut PgConnection,
        viewer: &Viewer,
        kind: CandidateKind,
        ids: &[Uuid],
    ) -> Result<Vec<LiveTwin>, DbError> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let sql = match kind {
            CandidateKind::Claim => viewer.splice(
                "SELECT DISTINCT ON (d.id) d.id, c.id AS live_id \
                   FROM claims d \
                   JOIN claims c ON c.content_hash = d.content_hash AND c.id <> d.id \
                  WHERE d.id = ANY($1) AND c.candidate_state = 'committed' \
                    AND COALESCE(c.is_current, true) \
                    /* {VISIBILITY:d} */ /* {VISIBILITY:c} */ \
                  ORDER BY d.id, c.created_at, c.id",
                2,
            ),
            CandidateKind::Edge => viewer.splice(
                "SELECT DISTINCT ON (d.id) d.id, e.id AS live_id \
                   FROM edges d \
                   JOIN edges e ON e.id <> d.id AND lower(e.relationship) = lower(d.relationship) \
                    AND ((e.source_id = d.source_id AND e.target_id = d.target_id) \
                         OR (lower(d.relationship) = ANY($2) \
                             AND e.source_id = d.target_id AND e.target_id = d.source_id)) \
                  WHERE d.id = ANY($1) AND e.candidate_state = 'committed' \
                    AND (e.valid_to IS NULL OR e.valid_to > now()) \
                    /* {EDGE_VISIBILITY:d} */ /* {EDGE_VISIBILITY:e} */ \
                  ORDER BY d.id, e.created_at, e.id",
                3,
            ),
        };
        let mut q = sqlx::query_as::<_, LiveTwin>(&sql).bind(ids);
        if kind == CandidateKind::Edge {
            q = q.bind(epigraph_core::edge::relationships::SYMMETRIC_CLAIM_RELATIONSHIPS);
        }
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(&mut *conn).await?)
    }

    /// One page of the review queue: candidate claims and edges the viewer
    /// can read, oldest first, at most `limit`, after `after`; one kind only
    /// when `kind` names it. An edge retired while it waited is not listed.
    ///
    /// Each arm carries the keyset, the order and the limit itself, and names
    /// the state as a literal, so a partial index `(created_at, id) WHERE
    /// candidate_state = 'candidate'` serves it (migration 525 on `claims`, 526
    /// on `edges`).
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the query fails.
    pub async fn list_queue(
        conn: &mut PgConnection,
        viewer: &Viewer,
        kind: Option<CandidateKind>,
        after: Option<KeysetPosition>,
        limit: i64,
    ) -> Result<Vec<CandidateQueueRow>, DbError> {
        let decides = session_decides_sql("q");
        let sql = viewer.splice(
            &format!(
                "SELECT q.kind, q.id, q.content, q.relationship, q.source_id, q.target_id, \
                    q.agent_id, q.owner_group_id, q.created_at, \
                    COALESCE({decides}, false) AS can_decide \
               FROM ((SELECT 'claim'::text AS kind, c.id, c.content, \
                             NULL::text AS relationship, NULL::uuid AS source_id, \
                             NULL::uuid AS target_id, c.agent_id, c.owner_group_id, \
                             c.created_at \
                        FROM claims c \
                       WHERE c.candidate_state = 'candidate' \
                         AND ($4::text IS NULL OR $4 = 'claim') \
                         AND (c.created_at, c.id) > \
                             (COALESCE($2::timestamptz, '-infinity'::timestamptz), \
                              COALESCE($3::uuid, '00000000-0000-0000-0000-000000000000'::uuid)) \
                             /* {{VISIBILITY:c}} */ \
                       ORDER BY c.created_at, c.id LIMIT $1) \
                     UNION ALL \
                     (SELECT 'edge', e.id, NULL, e.relationship, e.source_id, e.target_id, \
                             NULL::uuid, e.owner_group_id, e.created_at \
                        FROM edges e \
                       WHERE e.candidate_state = 'candidate' \
                         AND {in_force} \
                         AND ($4::text IS NULL OR $4 = 'edge') \
                         AND (e.created_at, e.id) > \
                             (COALESCE($2::timestamptz, '-infinity'::timestamptz), \
                              COALESCE($3::uuid, '00000000-0000-0000-0000-000000000000'::uuid)) \
                             /* {{EDGE_VISIBILITY:e}} */ \
                       ORDER BY e.created_at, e.id LIMIT $1)) q \
              ORDER BY q.created_at, q.id \
              LIMIT $1",
                in_force = crate::repos::edge::EDGE_IN_FORCE,
            ),
            5,
        );
        let mut q = sqlx::query_as::<_, CandidateQueueRow>(&sql)
            .bind(limit)
            .bind(after.map(|a| a.created_at))
            .bind(after.map(|a| a.id))
            .bind(kind.map(CandidateKind::as_str));
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(&mut *conn).await?)
    }
}
