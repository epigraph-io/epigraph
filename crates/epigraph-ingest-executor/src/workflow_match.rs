//! Matching a reworded goal to an existing hierarchical workflow, shared by
//! both store transports (backlog 51d599a9): MCP `store_workflow`
//! (`epigraph-mcp/src/tools/workflows.rs`) and REST `POST /api/v1/workflows`
//! (`epigraph-api/src/routes/workflows.rs::store_workflow`), and by both
//! ingest transports (backlog 1e56802f): MCP `ingest_workflow`
//! (`epigraph-mcp/src/tools/workflow_ingest.rs`) and REST
//! `POST /api/v1/workflows/ingest`, for an ingest that would start a new
//! lineage (no `parent_canonical_name`).
//!
//! The rule was written for MCP `store_workflow` (backlog 5e54282f): a goal
//! whose embedding is at or above [`STORE_WORKFLOW_MATCH_THRESHOLD`] cosine
//! similar to a live workflow's goal, with the same dates, numbers, versions
//! and ids (`goal_tokens.rs`, backlog b8dfc935), under ANOTHER canonical
//! name and in exactly the tenancy the store would use, stores nothing and returns that
//! workflow's lineage head. Both transports now ask [`matching_workflow_conn`],
//! so the same input gets the same answer on either.

use std::collections::HashSet;

use epigraph_core::TenancyDecl;
use epigraph_db::visibility::Viewer;
use epigraph_db::{DbError, WorkflowRepository};
use uuid::Uuid;

use crate::goal_tokens::GoalTokens;

/// Cosine similarity at or above which a store treats a new goal as a
/// rewording of an existing hierarchical workflow's goal (backlog 5e54282f).
/// Well above `find_workflow_hierarchical`'s 0.5 search floor: that one finds
/// candidates, this one refuses to mint a lineage.
///
/// Measured with the production embedding model (backlog b8dfc935): the
/// vectors alone do not separate rewordings from different plans. Goals that
/// differ only in a date or a number score as high as true rewordings do, so
/// no value of this constant tells them apart, and raising it would only lose
/// rewordings. It stays where it is, and [`matching_workflow_conn`] also
/// requires the two goals to carry the same distinguishing tokens.
pub const STORE_WORKFLOW_MATCH_THRESHOLD: f64 = 0.90;

/// Rows in the first page of candidates; each further page is ten times larger.
const FIRST_PAGE: i64 = 10;

/// The new lineage a store or ingest is about to mint.
#[derive(Debug, Clone, Copy)]
pub struct WorkflowGoalQuery<'a> {
    pub canonical_name: &'a str,
    pub goal: &'a str,
    /// The embedding of `goal`.
    pub qvec: &'a [f32],
}

/// A lineage head [`matching_workflow_conn`] found for a reworded goal.
#[derive(Debug, Clone)]
pub struct WorkflowGoalMatch {
    pub id: Uuid,
    pub canonical_name: String,
    pub generation: i32,
    pub goal: String,
    pub similarity: f64,
    pub visibility: String,
    pub owner_group_id: Uuid,
}

impl WorkflowGoalMatch {
    /// What the caller should do instead, the same text on both transports.
    /// `force_new` names the request field that mints anyway.
    #[must_use]
    pub fn hint(&self, store: &str) -> String {
        format!(
            "A workflow in the tenancy this store would use (visibility '{}', owner group {}) \
             already has a near-identical goal ({:.3} similar): '{}' (canonical_name '{}', \
             generation {}, the lineage head). Nothing was stored. To change its steps, call \
             improve_workflow_hierarchy with parent_canonical_name='{}'; to mint a separate \
             lineage anyway, call {store} again with force_new=true.",
            self.visibility,
            self.owner_group_id,
            self.similarity,
            self.goal,
            self.canonical_name,
            self.generation,
            self.canonical_name
        )
    }
}

/// Whether `canonical_name` already names a workflow lineage, readable or
/// not: a head the stamp sees, or rows under the name it cannot see. The
/// check [`matching_workflow_conn`] makes before it searches, exposed so an
/// ingest entry point (`ingest_workflow` on both transports, backlog
/// 1e56802f) can ask it BEFORE it embeds the goal: an ingest of an existing
/// name is the ingest's own business (a re-ingest, a new generation), never a
/// match, so it sends no goal text to the embedder for one. That keeps a row's
/// embed opt-out (migration 382) honoured by a re-ingest that passed no
/// `embed: false`, and spares a recurring re-ingest an embedder call.
///
/// Runs on `conn`, a transaction stamped from the caller; it writes nothing.
///
/// # Errors
/// A database error from either read.
pub async fn lineage_name_taken_conn(
    conn: &mut sqlx::PgConnection,
    canonical_name: &str,
) -> Result<bool, DbError> {
    Ok(
        WorkflowRepository::head_by_canonical(&mut *conn, canonical_name)
            .await?
            .is_some()
            || WorkflowRepository::name_has_hidden_rows_conn(&mut *conn, canonical_name).await?,
    )
}

/// The live (not retired, `truth_value >= 0.3`) hierarchical workflow LINEAGE HEAD whose
/// goal (or the goal of an earlier generation of its lineage) is the most
/// similar to `query.qvec`, when that clears [`STORE_WORKFLOW_MATCH_THRESHOLD`]
/// under a canonical_name other than `query.canonical_name`, AND the goals
/// carry the same distinguishing tokens, AND the head has exactly the tenancy
/// this store would give a new lineage.
///
/// Runs on `conn`, a transaction STAMPED from the caller (the principal the
/// store writes as), with `caller_viewer` that principal's viewer; it writes
/// nothing, and the caller rolls the transaction back.
///
/// # The tenancy rule
///
/// A match redirects every later outcome report (goal text, per-step
/// deviation reasons, `outcome_details`) onto the matched plan. Matching
/// anything the caller merely READS would let a store meant to stay private
/// (the undeclared default, or a declared group) land on another team's
/// public plan, or on a plan of another group the caller is also in. So the
/// target tenancy is decided first, exactly as the ingest would: `declared`,
/// else [`crate::owner::resolve_caller_owner`] for a new lineage (where the
/// caller's undeclared writes land). Only a head with the same
/// `(visibility, owner_group_id)` is a match. When the target cannot be
/// resolved (an unbound author), nothing is matched and the ingest reports
/// its own refusal.
///
/// # The token rule
///
/// Two goals whose dates, numbers, versions or ids differ are different plans
/// however similar their vectors (`goal_tokens.rs`, which also says why
/// a token on one side only is a difference). Both goals a match rests on are
/// held to it: the hit's, whose vector is the similar one, and the lineage
/// head's, the plan the caller would be sent to.
///
/// # A ruled-out candidate hides nothing
///
/// A series of dated plans can fill any fixed number of nearest rows, so a
/// page that is full and still at or above the threshold at its end is
/// followed by a larger one, until the candidates run out.
///
/// # Heads, not generations
///
/// The search covers every generation, and each hit is resolved to the head
/// of its `canonical_name`, so a match never names a superseded generation.
/// A lineage with rows the caller cannot read is skipped: its readable
/// "head" may not be the real one.
///
/// # An identical goal is not a match
///
/// `None` whenever a row named `query.canonical_name` itself exists, readable or
/// not, embedded or not, live or deprecated: an identical goal stays the
/// ingest's own business (its idempotent `already_ingested` no-op, or its
/// refusal of a name with rows the caller cannot read), never a match to
/// another lineage. That check does not go through the goal embedding, which
/// rows stored before goals were embedded (and `embed: false` ingests) do not
/// have.
///
/// # Errors
/// A database error from any read.
pub async fn matching_workflow_conn(
    conn: &mut sqlx::PgConnection,
    caller_viewer: &Viewer,
    caller: Uuid,
    declared: Option<TenancyDecl>,
    query: WorkflowGoalQuery<'_>,
) -> Result<Option<WorkflowGoalMatch>, DbError> {
    let target = match declared {
        Some(d) => d,
        None => match crate::owner::resolve_caller_owner(&mut *conn, caller, None).await {
            Ok(owner) => owner.decl,
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "store_workflow: no target tenancy for matching; not matching"
                );
                return Ok(None);
            }
        },
    };
    let (Some(target_visibility), Some(target_owner)) =
        (target.visibility_bind(), target.owner_group_bind())
    else {
        return Ok(None);
    };

    if lineage_name_taken_conn(&mut *conn, query.canonical_name).await? {
        return Ok(None);
    }
    let qvec = epigraph_db::pgvector_literal(query.qvec);

    let mut limit = FIRST_PAGE;
    let mut rows_seen: HashSet<Uuid> = HashSet::new();
    let mut lineages_seen: HashSet<String> = HashSet::new();
    loop {
        let hits = WorkflowRepository::search_hierarchical_by_embedding_scored(
            &mut *conn,
            caller_viewer,
            &qvec,
            0.3,
            limit,
            None,
        )
        .await?;
        let more = i64::try_from(hits.len()).is_ok_and(|n| n >= limit)
            && hits
                .last()
                .is_some_and(|h| h.similarity >= STORE_WORKFLOW_MATCH_THRESHOLD);

        for hit in hits
            .into_iter()
            .filter(|h| h.similarity >= STORE_WORKFLOW_MATCH_THRESHOLD)
        {
            // Rules out this row only: another generation of the lineage may
            // carry the tokens.
            if !rows_seen.insert(hit.id) || GoalTokens::of(query.goal) != GoalTokens::of(&hit.goal)
            {
                continue;
            }
            if !lineages_seen.insert(hit.canonical_name.clone()) {
                continue;
            }
            if WorkflowRepository::name_has_hidden_rows_conn(&mut *conn, &hit.canonical_name)
                .await?
            {
                continue;
            }
            let Some(head_id) =
                WorkflowRepository::head_by_canonical(&mut *conn, &hit.canonical_name).await?
            else {
                continue;
            };
            let Some(head) =
                WorkflowRepository::row_as_viewer(&mut *conn, caller_viewer, head_id).await?
            else {
                continue;
            };
            // Live is `retired_at IS NULL` (backlog 99f6dd92); a retired head is
            // never matched, whatever its belief. The 0.3 belief floor stays.
            if head.retired_at.is_some() || head.truth_value < 0.3 {
                continue;
            }
            if GoalTokens::of(query.goal) != GoalTokens::of(&head.goal) {
                continue;
            }
            let Some((visibility, owner_group_id)) =
                WorkflowRepository::tenancy_as_viewer(&mut *conn, caller_viewer, head_id).await?
            else {
                continue;
            };
            if visibility != target_visibility || owner_group_id != target_owner {
                continue;
            }
            return Ok(Some(WorkflowGoalMatch {
                id: head.id,
                canonical_name: head.canonical_name,
                generation: head.generation,
                goal: head.goal,
                similarity: hit.similarity,
                visibility,
                owner_group_id,
            }));
        }
        if !more {
            return Ok(None);
        }
        limit = limit.saturating_mul(10);
    }
}
