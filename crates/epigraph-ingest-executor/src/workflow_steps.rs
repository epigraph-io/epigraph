//! Step manipulation primitives for hierarchical workflows.
//!
//! - [`add_step`] appends or middle-inserts a step claim under an existing
//!   workflow. Idempotent on `(canonical_name, step_text)`; a reused text a
//!   workflow deprecation retired is revived.
//! - [`delete_step`] takes a step lineage out of the head workflow's plan by
//!   retiring its `executes` membership edge (`valid_to`, the edges table's
//!   retirement; backlog 99f6dd92). The step claim, which other generations
//!   of the lineage may share, is not written.
//!
//! These are called from both the HTTP route (`epigraph-api`) and the MCP
//! tool (`epigraph-mcp`); they live here so neither has to depend on the
//! other.
//!
//! # Every entry point takes a CONNECTION the caller has stamped
//!
//! The step claim [`add_step`] inserts is authored by the CALLER and owned by
//! a group the caller writes (`crate::owner`), and every write here is a row a
//! row-security `WITH CHECK` asks about, so the connection must be a
//! transaction stamped from the CALLER's own viewer: on the unstamped pool
//! migration 077's `claims_tenancy` `WITH CHECK` refuses it on a cleanly
//! migrated schema. [`delete_step`]'s retirement of the head workflow's
//! `executes` edge runs on that same stamp through migration 364's definer, so
//! the caller must write the plan's owner group or the edge's own group.
//!
//! Taking a connection is also what makes these operations ATOMIC. `add_step`
//! writes a claim, two `executes`/`decomposes_to` edges and up to three
//! `step_follows` rewires; on a pool each of those was a separate checkout, so a
//! refusal at the rewire left a step claim linked into a broken chain. Handed
//! `&mut *tx` the whole rewire is one unit.

use std::collections::HashMap;

use uuid::Uuid;

use epigraph_db::repos::edge::EDGE_IN_FORCE;
// The readers' own key, so an edit counts slots in the order a plan is shown in.
use epigraph_db::repos::workflow::PLAN_ORDER_KEY as PLAN_ORDER;
use epigraph_ingest::common::ids::{compound_claim_id, compound_content_hash, content_hash};
use epigraph_ingest::workflow::builder::{
    CONTENT_HASH_SCOPE_CANONICAL_NAME, CONTENT_HASH_SCOPE_KEY,
};

use crate::error::IngestExecutorError;

#[derive(Debug, Clone)]
pub struct AddStepResult {
    pub workflow_id: Uuid,
    pub step_claim_id: Uuid,
    pub step_index: u32,
    /// The `plan_index` on the step's `executes` edge, or `None` when it has
    /// none. Only an append to an all-public plan, and a step put back where
    /// it was in one, is indexed (see
    /// [`add_step`]'s "plan_index" section); `None` means the edge was written
    /// unindexed, and the frozen plan read reports the plan as mutated in
    /// place.
    pub plan_index: Option<u32>,
    pub step_lineage_id: Uuid,
    /// `true` if the step already existed under this workflow (idempotent
    /// re-add); the existing position/lineage_id are returned and the chain
    /// is not rewired.
    pub already_present: bool,
    /// Content of the step claim when this call put it into the plan: a new
    /// row, or an existing one (a reused text, revived if a workflow
    /// deprecation had retired it). `None` if the step was already present
    /// (idempotent re-add). The caller embeds when `Some(_)`; see CLAUDE.md
    /// "Embedding policy".
    pub inserted_content: Option<String>,
    /// `true` only when THIS call's INSERT created the step claim row. `false`
    /// for an idempotent re-add, and also when the step was spliced into the
    /// chain but its claim id (content-addressed per workflow) already existed,
    /// e.g. a step a deprecation retired. The caller records authorship
    /// (`AUTHORED`) only for a claim it created.
    pub claim_created: bool,
}

#[derive(Debug, Clone)]
pub struct DeleteStepResult {
    pub workflow_id: Uuid,
    /// The newest claim of the lineage the head workflow executed.
    pub step_claim_id: Uuid,
    pub step_lineage_id: Uuid,
    /// The head workflow's `executes` edges into the lineage this call
    /// retired (`valid_to` set). Never empty on success.
    pub retired_edge_ids: Vec<Uuid>,
    /// The `[before, after]` neighbours of a removed step that were NOT linked,
    /// because the order is `before`'s owner's to state (migration 523), and
    /// any two steps the removal put apart in the order the plan now reads in.
    /// They stay in the plan, read by `plan_index`. Empty when the other steps
    /// keep their order and their links.
    pub gap_left_open: Vec<[Uuid; 2]>,
}

#[derive(Debug, thiserror::Error)]
pub enum StepOpError {
    #[error("workflow not found: canonical_name={0:?}")]
    WorkflowNotFound(String),
    #[error("workflow has no level-1 phase claim")]
    PhaseMissing,
    #[error("step not found: canonical_name={canonical_name:?} step_lineage_id={lineage}")]
    StepNotFound {
        canonical_name: String,
        lineage: Uuid,
    },
    #[error("invalid input: {0}")]
    Invalid(String),
    /// A mid-chain insert whose `prev -> next` `step_follows` edge neither this
    /// session (row security) nor the plan gate's authority (migration 482's
    /// `epigraph_remove_plan_step_link`) may delete. The two INSERTs that
    /// follow would leave `prev` with two successors: a forked chain. Nothing
    /// is written.
    #[error(
        "cannot insert a step between {prev} and {next}: this session may not remove the \
         step_follows edge between them ({removable} of {existing} could be removed), so the \
         insert would fork the chain; nothing was written. Append the step instead (omit \
         position), or ask a writer of the group that owns that edge, or an operator, to \
         remove it first"
    )]
    ChainRewireRefused {
        prev: Uuid,
        next: Uuid,
        existing: i64,
        removable: u64,
    },
    /// `delete_step`'s retirement changed fewer membership edges than the
    /// session sees: it may not write the plan's `executes` edge. Nothing is
    /// written.
    #[error(
        "step {step_claim_id} (lineage {lineage}) was not changed: this session cannot write \
         the workflow's executes edge into it, so it was not removed from the plan"
    )]
    StepNotWritable { step_claim_id: Uuid, lineage: Uuid },
    /// `add_step` into a GROUP plan by a caller that does not itself hold a
    /// live writer/admin membership of the plan's group (ruling R-98: the new
    /// step takes the plan's group; inheriting the plan's tenancy must not let
    /// a non-writer write into the group). The group is not named. Nothing is
    /// written.
    #[error(
        "workflow {canonical_name:?} belongs to a group the calling agent {caller} does not \
         write (it holds no live writer or admin membership of it), so it may not add a step \
         to it; nothing was written"
    )]
    GroupNotWritable {
        canonical_name: String,
        caller: Uuid,
    },
    /// `add_step` on a PUBLIC plan whose group the caller does not write: the
    /// plan's `executes` edge is the plan's group's (migration 413), so it is
    /// written through migration 414's definer, which re-checks the caller's
    /// live workflow authority in the database and refused it (`WFO07`, or
    /// `WFO01` / `WFO09`, all 42501; an armed agent scope's `AGS01` is not
    /// this: it stays [`StepOpError::Repo`] with its own coded text). The
    /// workflow gate admitted the caller, so this is a gate and database
    /// disagreeing (a link or grant that ended between the two, or a defect):
    /// refused rather than written. Nothing is written.
    #[error(
        "workflow {canonical_name:?}: the database found no live workflow authority of the \
         calling agent {caller} over it, so the step's membership edge was not written; \
         nothing was written"
    )]
    PlanMemberRefused {
        canonical_name: String,
        caller: Uuid,
    },
    #[error("db error: {0}")]
    Db(#[from] sqlx::Error),
    #[error("repo error: {0}")]
    Repo(#[from] epigraph_db::DbError),
    #[error("executor error: {0}")]
    Executor(#[from] IngestExecutorError),
}

// ── Helpers ─────────────────────────────────────────────────────────────────

/// Refuse a step edit on a lineage with rows the session cannot read
/// (migration 202), answered as an unknown name (backlog c831df4a: never the
/// hidden row's id). The write runs on the CALLER's stamp, where the latest
/// generation it can read may not be the lineage's head: editing that stale
/// generation would change a plan the members no longer run, where the system
/// agent's stamp used to find the real head and the authority gate refused.
async fn refuse_hidden_lineage(
    conn: &mut sqlx::PgConnection,
    canonical_name: &str,
) -> Result<(), StepOpError> {
    if epigraph_db::WorkflowRepository::name_has_hidden_rows_conn(&mut *conn, canonical_name)
        .await?
    {
        return Err(StepOpError::WorkflowNotFound(canonical_name.to_string()));
    }
    Ok(())
}

/// Find the latest-generation workflow row for a `canonical_name`.
pub async fn find_workflow_head(
    conn: &mut sqlx::PgConnection,
    canonical_name: &str,
) -> Result<(Uuid, i32), StepOpError> {
    let row: Option<(Uuid, i32)> = sqlx::query_as(
        "SELECT id, generation FROM workflows WHERE canonical_name = $1 \
         ORDER BY generation DESC LIMIT 1",
    )
    .bind(canonical_name)
    .fetch_optional(&mut *conn)
    .await?;
    row.ok_or_else(|| StepOpError::WorkflowNotFound(canonical_name.to_string()))
}

/// First level-1 phase claim under a workflow, in PLAN order (migrate
/// convention: one phase; for a multi-phase workflow, the plan's first).
///
/// Ordered by [`PLAN_ORDER`], not `c.created_at` alone. A multi-phase
/// workflow's phases are written in one transaction and tie on `created_at`, so
/// `ORDER BY c.created_at LIMIT 1` picked whichever phase had the smaller UUID
/// and `add_step` attached the new step under it.
pub async fn find_phase(
    conn: &mut sqlx::PgConnection,
    workflow_id: Uuid,
) -> Result<Uuid, StepOpError> {
    let sql = format!(
        "SELECT c.id FROM claims c \
         JOIN edges e ON e.target_id = c.id AND e.source_type = 'workflow' \
                      AND e.relationship = 'executes' \
         WHERE e.source_id = $1 \
           AND {EDGE_IN_FORCE} \
           AND (c.properties->>'level')::int = 1 \
         ORDER BY {PLAN_ORDER} LIMIT 1"
    );
    let row: Option<Uuid> = sqlx::query_scalar(&sql)
        .bind(workflow_id)
        .fetch_optional(&mut *conn)
        .await?;
    row.ok_or(StepOpError::PhaseMissing)
}

/// Level-2 step claims under a workflow, in the `step_follows` order every
/// plan-order reader returns: the [`PLAN_ORDER`] list reordered by
/// `epigraph_db::WorkflowRepository::order_by_step_follows`, the ONE
/// definition of the walk (operator ruling R-38). So slot `i` here, where
/// [`add_step`] inserts, is slot `i` in `find_workflow`,
/// `find_workflow_hierarchical` and the outcome reports' `step_index`.
///
/// Only steps whose `executes` edge is in force ([`EDGE_IN_FORCE`]): a step
/// [`delete_step`] removed holds no slot, here or in any of those readers
/// (backlog 99f6dd92).
///
/// The pairs are read on this connection with no viewer predicate (the caller
/// stamped it, so row security is the filter), those committed and in force
/// only, as the readers count them: a withdrawn link orders nothing. A fork (or a cycle)
/// falls back to [`PLAN_ORDER`].
pub async fn ordered_steps(
    conn: &mut sqlx::PgConnection,
    workflow_id: Uuid,
) -> Result<Vec<Uuid>, StepOpError> {
    Ok(ordered_steps_with_follows(conn, workflow_id).await?.0)
}

/// [`ordered_steps`], with the `step_follows` pairs it walked.
async fn ordered_steps_with_follows(
    conn: &mut sqlx::PgConnection,
    workflow_id: Uuid,
) -> Result<(Vec<Uuid>, Vec<(Uuid, Uuid)>), StepOpError> {
    let sql = format!(
        "SELECT c.id FROM claims c \
         JOIN edges e ON e.target_id = c.id AND e.source_type = 'workflow' \
                      AND e.relationship = 'executes' \
         WHERE e.source_id = $1 \
           AND {EDGE_IN_FORCE} \
           AND (c.properties->>'level')::int = 2 \
         ORDER BY {PLAN_ORDER}"
    );
    let all: Vec<Uuid> = sqlx::query_scalar(&sql)
        .bind(workflow_id)
        .fetch_all(&mut *conn)
        .await?;
    if all.is_empty() {
        return Ok((vec![], vec![]));
    }
    let follows: Vec<(Uuid, Uuid)> = sqlx::query_as(
        "SELECT source_id, target_id FROM edges \
         WHERE relationship = 'step_follows' \
           AND (valid_to IS NULL OR valid_to > now()) AND candidate_state = 'committed' \
           AND source_id = ANY($1::uuid[]) AND target_id = ANY($1::uuid[])",
    )
    .bind(&all)
    .fetch_all(&mut *conn)
    .await?;
    let order = epigraph_db::WorkflowRepository::order_by_step_follows(&all, &follows);
    Ok((order, follows))
}

/// The phase of this plan that `step` is nested under, the plan's first such.
async fn phase_of(
    conn: &mut sqlx::PgConnection,
    workflow_id: Uuid,
    step: Uuid,
) -> Result<Option<Uuid>, StepOpError> {
    let sql = format!(
        "SELECT c.id FROM claims c \
         JOIN edges e ON e.target_id = c.id AND e.source_type = 'workflow' \
                      AND e.relationship = 'executes' \
         WHERE e.source_id = $1 \
           AND {EDGE_IN_FORCE} \
           AND (c.properties->>'level')::int = 1 \
           AND EXISTS (SELECT 1 FROM edges n \
                        WHERE n.source_id = c.id AND n.source_type = 'claim' \
                          AND n.target_id = $2 AND n.target_type = 'claim' \
                          AND n.relationship = 'decomposes_to' \
                          AND n.candidate_state = 'committed' \
                          AND (n.valid_to IS NULL OR n.valid_to > now())) \
         ORDER BY {PLAN_ORDER} LIMIT 1"
    );
    Ok(sqlx::query_scalar(&sql)
        .bind(workflow_id)
        .bind(step)
        .fetch_optional(&mut *conn)
        .await?)
}

/// The `step_follows` pairs that keep `chain` linked once the steps in
/// `removed` leave it: one `p -> n` for each surviving `p` whose edges reach
/// exactly one surviving `n` through removed steps only (`p -> r -> n`, or a
/// run `p -> r1 -> r2 -> n`).
///
/// Without it a deleted step splits its path in two: the readers ignore every
/// pair with an end outside the plan, so `p` and `n` are unlinked, and an
/// unindexed `n` (an `add_step` insert) or the whole tail after it sorts by
/// `plan_index` instead of by the chain. Only real edges are bridged, so a
/// path break (a phase boundary, a step the session cannot see) stays a
/// break. A bridge is not written when `p -> n` already exists, when `n -> p`
/// does (it would close a cycle), or when two survivors would both bridge
/// into one `n` (a fork); a fork or cycle in `follows` already sends the
/// readers back to plan order, and a bridge would not change that.
fn bridges_around(
    chain: &[Uuid],
    removed: &std::collections::HashSet<Uuid>,
    follows: &[(Uuid, Uuid)],
) -> Vec<(Uuid, Uuid)> {
    let in_chain: std::collections::HashSet<Uuid> = chain.iter().copied().collect();
    let mut existing: std::collections::HashSet<(Uuid, Uuid)> = std::collections::HashSet::new();
    let mut succ: HashMap<Uuid, Vec<Uuid>> = HashMap::new();
    for &(a, b) in follows {
        if a != b && in_chain.contains(&a) && in_chain.contains(&b) && existing.insert((a, b)) {
            succ.entry(a).or_default().push(b);
        }
    }
    let successors = |id: &Uuid| succ.get(id).map(Vec::as_slice).unwrap_or(&[]);
    let mut found: Vec<(Uuid, Uuid)> = Vec::new();
    for &p in chain.iter().filter(|id| !removed.contains(*id)) {
        let mut stack: Vec<Uuid> = successors(&p)
            .iter()
            .copied()
            .filter(|n| removed.contains(n))
            .collect();
        let mut seen: std::collections::HashSet<Uuid> = std::collections::HashSet::new();
        let mut reached: Vec<Uuid> = Vec::new();
        while let Some(r) = stack.pop() {
            if !seen.insert(r) {
                continue;
            }
            for &n in successors(&r) {
                if removed.contains(&n) {
                    stack.push(n);
                } else if n != p && !reached.contains(&n) {
                    reached.push(n);
                }
            }
        }
        if let [n] = reached.as_slice() {
            found.push((p, *n));
        }
    }
    let mut into: HashMap<Uuid, usize> = HashMap::new();
    for (_, n) in &found {
        *into.entry(*n).or_default() += 1;
    }
    found
        .into_iter()
        .filter(|(p, n)| {
            into[n] == 1 && !existing.contains(&(*p, *n)) && !existing.contains(&(*n, *p))
        })
        .collect()
}

/// The `step_follows` pairs between `step` and a member of `chain`, either
/// direction, committed and in force (the readers count no other).
async fn follows_with_chain(
    conn: &mut sqlx::PgConnection,
    step: Uuid,
    chain: &[Uuid],
) -> Result<Vec<(Uuid, Uuid)>, StepOpError> {
    if chain.is_empty() {
        return Ok(vec![]);
    }
    Ok(sqlx::query_as(
        "SELECT DISTINCT source_id, target_id FROM edges \
         WHERE relationship = 'step_follows' \
           AND (valid_to IS NULL OR valid_to > now()) AND candidate_state = 'committed' \
           AND ((source_id = $1 AND target_id = ANY($2::uuid[])) \
             OR (target_id = $1 AND source_id = ANY($2::uuid[]))) \
         ORDER BY source_id, target_id",
    )
    .bind(step)
    .bind(chain)
    .fetch_all(&mut *conn)
    .await?)
}

// ── plan_index for an added step ────────────────────────────────────────────

/// The largest `plan_index` every plan-order reader honours: their
/// `^[0-9]{1,9}$` treats a longer one as unindexed.
const PLAN_INDEX_MAX: u32 = 999_999_999;

/// The live `executes` edges of one workflow this session can see, as read
/// for [`add_step`]'s placement.
struct PlanEdges {
    /// Each target's integer `plan_index` (`None` for an edge without one).
    /// When a target has more than one edge, an indexed one wins.
    by_target: HashMap<Uuid, Option<u32>>,
    /// The largest integer `plan_index` among them.
    max_index: Option<u32>,
    /// Whether every one of them is public.
    all_public: bool,
}

async fn plan_edges(
    conn: &mut sqlx::PgConnection,
    workflow_id: Uuid,
) -> Result<PlanEdges, StepOpError> {
    let mut plan = PlanEdges {
        by_target: HashMap::new(),
        max_index: None,
        all_public: true,
    };
    for (target, index, public) in
        epigraph_db::WorkflowRepository::executes_plan_indices(&mut *conn, workflow_id).await?
    {
        let index = index.and_then(|i| u32::try_from(i).ok());
        plan.max_index = plan.max_index.max(index);
        plan.all_public &= public;
        let slot = plan.by_target.entry(target).or_insert(None);
        if slot.is_none() {
            *slot = index;
        }
    }
    Ok(plan)
}

/// The `plan_index` an added step's `executes` edge gets, or `None` to write
/// it unindexed.
///
/// Only an APPEND to a plan whose every live `executes` edge is public is
/// indexed, one past the plan's largest index (atoms and later phases
/// included, so nothing moves), and only while that stays within
/// [`PLAN_INDEX_MAX`]. Then the level-2 `plan_index` order is the
/// `step_follows` order [`ordered_steps`] walks.
///
/// * The new edge is public: `add_step` writes a public step claim, and the
///   edge between it and the workflow is public (owned by the plan's group
///   since migration 413; world-owned before). An index derived from a group-private edge would tell every
///   reader of that edge something about the private plan (its size, or a
///   private step's position), so a plan with any non-public `executes` edge
///   gets none.
/// * An insert of a step the plan never had would have to move every `executes` edge at or past its index
///   up by one. On an all-public plan those edges are world-owned (written
///   before migration 413) or the plan group's, and the generic edge path
///   refuses to rewrite a public plan's `executes` edge (`WEX01`); taking the
///   index without moving them would give two items one index. So an insert
///   is never indexed.
///
/// An unindexed edge is what every `add_step` wrote before this: the frozen
/// plan read counts it in `unindexed_edges`. Plan order does NOT depend on it:
/// every plan-order reader walks the `step_follows` chain (ruling R-38), where
/// the step sits at the slot it was added at.
fn plan_placement(append: bool, plan: &PlanEdges) -> Option<u32> {
    if !append || !plan.all_public {
        return None;
    }
    plan.max_index
        .and_then(|max| max.checked_add(1))
        .filter(|k| *k <= PLAN_INDEX_MAX)
}

/// The ordinal in `had`, the ones a step had in this plan, that places it again
/// at `position` of `chain`: free, above every index before the slot and below
/// every one after it. `None` on a plan with any non-public `executes` edge, as
/// for an append.
///
/// The slot is then held by `plan_index` as it was before the step was taken
/// out, also where the chain breaks beside it (a phase boundary has no
/// `step_follows` link).
fn restored_placement(
    had: &[i64],
    position: usize,
    chain: &[Uuid],
    plan: &PlanEdges,
) -> Option<u32> {
    if !plan.all_public {
        return None;
    }
    let index = |step: &Uuid| plan.by_target.get(step).copied().flatten();
    let (before, after) = chain.split_at(position);
    had.iter().filter_map(|k| u32::try_from(*k).ok()).find(|k| {
        !plan.by_target.values().any(|live| *live == Some(*k))
            && before.iter().filter_map(index).all(|b| b < *k)
            && after.iter().filter_map(index).all(|a| a > *k)
    })
}

/// Why an added step was refused its slot: the fork that keeps the plan from
/// following its links, if there is one, and what the caller can do.
fn misplaced(
    canonical_name: &str,
    (step, created, position): (Uuid, bool, usize),
    placed: &[Uuid],
    follows: &[(Uuid, Uuid)],
) -> String {
    let verb = if created { "added" } else { "put back" };
    let head = format!("step {step} cannot be {verb} at position {position} of {canonical_name:?}");
    match epigraph_db::WorkflowRepository::step_follows_fork(placed, follows) {
        Some(fork) => {
            let [one, two] = fork.links;
            let (side, ends) = if fork.after {
                ("after", "to")
            } else {
                ("before", "from")
            };
            format!(
                "{head}: step {} would have two step_follows links {side} it, {ends} {one} and \
                 {two}, so the plan has no one order to put the step in; nothing was written. \
                 Append the step instead, or first withdraw the wrong link (delete_edge) or take \
                 one of the steps out (delete_step) and put it back",
                fork.step
            )
        }
        None => format!(
            "{head}: the step_follows order the plan's steps share with another generation of \
             this workflow would place it, or another step, elsewhere; nothing was written. Add \
             it at another position, or ingest a new generation"
        ),
    }
}

/// Whether a workflow other than `workflow_id` executes both `prev` and
/// `next` (retracted `executes` edges included), so that the `prev -> next`
/// `step_follows` edge is part of that workflow's chain too.
async fn pair_executed_elsewhere(
    conn: &mut sqlx::PgConnection,
    workflow_id: Uuid,
    prev: Uuid,
    next: Uuid,
) -> Result<bool, StepOpError> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS ( \
             SELECT 1 FROM edges p \
             JOIN edges n ON n.source_id = p.source_id \
                         AND n.source_type = 'workflow' \
                         AND n.relationship = 'executes' \
                         AND n.target_id = $3 \
             WHERE p.source_type = 'workflow' AND p.relationship = 'executes' \
               AND p.target_id = $2 AND p.source_id <> $1)",
    )
    .bind(workflow_id)
    .bind(prev)
    .bind(next)
    .fetch_one(&mut *conn)
    .await?)
}

/// Remove every `prev -> next` `step_follows` edge for a mid-chain insert: the
/// session's own under row security, then those the group of `prev` owns on
/// the plan gate's authority (`plan`, as [`write_plan_link`] takes it;
/// [`epigraph_db::EdgeRepository::remove_plan_step_link_conn`]). Refuse with
/// [`StepOpError::ChainRewireRefused`] when one the session can see is still in
/// force afterwards. A pair with none in force orders nothing, and is left.
async fn remove_follows_pair(
    conn: &mut sqlx::PgConnection,
    (workflow_id, admin): (Uuid, Option<epigraph_db::repos::PlanMemberAdminAct>),
    prev: Uuid,
    next: Uuid,
) -> Result<(), StepOpError> {
    // Only a link in force orders the plan (`ordered_steps` and every
    // plan-order reader), so only one is in the way of the insert.
    let existing = follows_in_force(&mut *conn, prev, next).await?;
    if existing == 0 {
        return Ok(());
    }
    let existing_ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM edges \
         WHERE source_id = $1 AND target_id = $2 AND relationship = 'step_follows'",
    )
    .bind(prev)
    .bind(next)
    .fetch_all(&mut *conn)
    .await?;
    // Migration 120: the rewire DELETEs these rows, so it withdraws them.
    // Their edge-keyed BBA cleanup (the session's own now, any other
    // writer's deferred to the maintenance replay) is recorded BEFORE the
    // DELETE, while the rows still exist. A row the session does not own is
    // left to the definer below, which withdraws it the same way.
    for id in &existing_ids {
        epigraph_db::EdgeRepository::withdraw_edge_bbas_conn(
            &mut *conn,
            *id,
            epigraph_db::EdgeWithdrawal::BeingDeleted,
            None,
            epigraph_db::EDGE_RETRACT_DEFERRAL_REASON,
        )
        .await?;
    }
    sqlx::query(
        "DELETE FROM edges \
         WHERE source_id = $1 AND target_id = $2 \
           AND relationship = 'step_follows'",
    )
    .bind(prev)
    .bind(next)
    .execute(&mut *conn)
    .await?;
    let remaining = follows_in_force(&mut *conn, prev, next).await?;
    if remaining == 0 {
        return Ok(());
    }
    // Its refusal aborts the transaction, which the caller rolls back, so the
    // count is taken before the call.
    let refused = |remaining: i64| StepOpError::ChainRewireRefused {
        prev,
        next,
        existing,
        removable: u64::try_from(existing - remaining).unwrap_or(0),
    };
    match epigraph_db::EdgeRepository::remove_plan_step_link_conn(
        &mut *conn,
        workflow_id,
        prev,
        next,
        admin,
    )
    .await
    {
        Ok(_) => {}
        Err(e) if is_plan_link_refusal(&e) => return Err(refused(remaining)),
        Err(e) => return Err(StepOpError::Repo(e)),
    }
    match follows_in_force(&mut *conn, prev, next).await? {
        0 => Ok(()),
        left => Err(refused(left)),
    }
}

/// How many `prev -> next` `step_follows` rows this session can see are
/// committed and in force: the ones the plan-order readers count.
async fn follows_in_force(
    conn: &mut sqlx::PgConnection,
    prev: Uuid,
    next: Uuid,
) -> Result<i64, StepOpError> {
    Ok(sqlx::query_scalar(
        "SELECT count(*) FROM edges \
         WHERE source_id = $1 AND target_id = $2 AND relationship = 'step_follows' \
           AND (valid_to IS NULL OR valid_to > now()) AND candidate_state = 'committed'",
    )
    .bind(prev)
    .bind(next)
    .fetch_one(&mut *conn)
    .await?)
}

/// 482's removal definer answered that this link is not the plan gate's to
/// remove (`WFO..` or `LNK01`). An armed agent scope's `AGS01` is not this: it
/// keeps its own code.
fn is_plan_link_refusal(e: &epigraph_db::DbError) -> bool {
    e.is_source_claim_link_refusal()
        || e.is_plan_shape_refusal()
        || matches!(e, epigraph_db::DbError::QueryFailed { source }
            if source
                .as_database_error()
                .is_some_and(|d| d.message().starts_with("WFO")))
}

/// A plan definer's own 42501 (414's or 482's: `WFO07`, `WFO01`, `WFO09`): the
/// database found no live workflow authority. Any other refusal (an armed
/// agent scope's `AGS01`, a source claim that is not the plan's own, `LNK01`)
/// keeps its own code.
pub(crate) fn is_plan_authority_refusal(e: &epigraph_db::DbError) -> bool {
    matches!(e, epigraph_db::DbError::QueryFailed { source }
    if source.as_database_error().is_some_and(|d| {
        d.code().as_deref() == Some("42501") && d.message().starts_with("WFO")
    }))
}

/// One chain link (no properties) between two claims of `plan`, a workflow and
/// the caller's audited admin act on it
/// ([`epigraph_db::EdgeRepository::create_plan_claim_link_signed_conn`]).
async fn write_plan_link(
    conn: &mut sqlx::PgConnection,
    key: Option<epigraph_db::repos::EdgeSigningKey<'_>>,
    (workflow_id, admin): (Uuid, Option<epigraph_db::repos::PlanMemberAdminAct>),
    source: Uuid,
    target: Uuid,
    relationship: &str,
) -> Result<(), epigraph_db::DbError> {
    epigraph_db::EdgeRepository::create_plan_claim_link_signed_conn(
        conn,
        key,
        workflow_id,
        source,
        target,
        relationship,
        serde_json::json!({}),
        admin,
        false,
    )
    .await
    .map(|_| ())
}

// ── add_step ────────────────────────────────────────────────────────────────

/// Append (`position` `None` or past the end) or insert a step at slot
/// `position` of the `step_follows` chain [`ordered_steps`] walks.
///
/// # plan_index
///
/// An append to a plan whose every live `executes` edge is public writes the
/// new edge as `{"level": 2, "plan_index": max + 1}`, and nothing else moves.
/// A step put back where it was takes the index it had (`restored_placement`).
/// Every other add (an insert, an append to a plan with a non-public
/// `executes` edge or with no integer `plan_index`) writes the edge WITHOUT
/// `plan_index`, and [`AddStepResult::plan_index`] is `None`: the frozen plan
/// read counts it in `unindexed_edges` (it reports STORED order). Every
/// plan-order reader walks the `step_follows` chain, so the step is at slot
/// `position` for them all (ruling R-38: position does not change
/// `plan_index`). `plan_placement` says why the index is withheld.
///
/// The placement sees only the edges this session can read. On a plan with
/// an item the workflow-ingest stamp cannot read, `max + 1` can repeat that
/// hidden item's index, visible only to its readers: the hidden-tail limit the
/// frozen plan read documents.
///
/// The `workflows` row is locked first, so two concurrent calls on one
/// workflow cannot both take the same index.
///
/// # Written as the caller
///
/// The step claim is authored by `caller` (`claims.agent_id`), and `conn`
/// must be a transaction stamped from `caller`'s own viewer. Its owner:
/// a GROUP plan's group (ruling R-98; `caller` must write it now, else
/// [`StepOpError::GroupNotWritable`]); otherwise
/// [`crate::owner::resolve_caller_owner`] with the plan's own owner group as
/// the public container (the plan's group when `caller` writes it, else
/// `caller`'s own group): a public plan's step stays public.
///
/// # The membership edge
///
/// Since migration 413 a PUBLIC plan's `executes` edge is owned by the plan's
/// group, so row security admits its INSERT only from a session that writes
/// that group. Since ownership P1 the workflow gate admits only a writer of
/// the plan's owner group or the audited admin arm, and the admin arm need
/// not write that group (operator ruling 2026-12-06, option 1); the recorded
/// submitter, its operator and their delegates are no arm. So when the plan
/// is public, owned by a real group, and the session's
/// row security would refuse an edge in that group
/// (`GroupMembershipRepository::session_admits_group_write_conn`: not a
/// privileged session, and the stamp does not write it), the edge goes
/// through migration 414's SECURITY
/// DEFINER (`EdgeRepository::create_plan_member_by_definer_signed_conn`),
/// which re-checks the caller's live workflow authority in the database and
/// stamps the plan's group; a refusal there is
/// [`StepOpError::PlanMemberRefused`]. Every other add writes it on the
/// caller's own stamp, unchanged. The step claim is always the caller's
/// own write.
///
/// # The chain edges
///
/// Since migration 482 a link out of a public claim is owned by the group that
/// owns that claim, so a `decomposes_to` / `step_follows` edge out of a plan
/// claim the caller does not write for goes through 482's SECURITY DEFINER,
/// which re-checks the same live workflow authority, takes only the plan's own
/// claims, and stamps the source claim's group
/// (`EdgeRepository::create_plan_claim_link_signed_conn`). Every other one is
/// the caller's own write. A chain that runs through another team's claim which
/// is no step of this workflow is refused there with `LNK01`.
///
/// The `prev -> next` edge a mid-chain insert takes out goes the same way: the
/// caller's own by its DELETE, one the group of `prev` owns through 482's
/// `epigraph_remove_plan_step_link`, on the same authority. One some other
/// group owns refuses the insert ([`StepOpError::ChainRewireRefused`]).
///
/// # Signed at INSERT
///
/// Every edge it writes (`executes`, `decomposes_to`, the `step_follows`
/// chain edges) is attested at INSERT by `key`: the entry
/// point's own signing key (the MCP server's, the API's), never `caller`'s.
/// With `None` they are written unsigned.
pub async fn add_step(
    conn: &mut sqlx::PgConnection,
    key: Option<epigraph_db::repos::EdgeSigningKey<'_>>,
    caller: Uuid,
    canonical_name: &str,
    step_text: &str,
    position: Option<u32>,
) -> Result<AddStepResult, StepOpError> {
    add_step_as(conn, key, caller, None, canonical_name, step_text, position).await
}

/// [`add_step`] for a caller the workflow gate admitted through its audited
/// `claims:admin` arm: `admin` is that act (the token's client record and
/// id), which migration 414's and 482's definers re-check when an edge
/// goes through them (see [`add_step`], "The membership edge"). `None`
/// for every other arm.
pub async fn add_step_as(
    conn: &mut sqlx::PgConnection,
    key: Option<epigraph_db::repos::EdgeSigningKey<'_>>,
    caller: Uuid,
    admin: Option<epigraph_db::repos::PlanMemberAdminAct>,
    canonical_name: &str,
    step_text: &str,
    position: Option<u32>,
) -> Result<AddStepResult, StepOpError> {
    if step_text.trim().is_empty() {
        return Err(StepOpError::Invalid("step_text must not be empty".into()));
    }
    refuse_hidden_lineage(&mut *conn, canonical_name).await?;
    let (workflow_id, _generation) = find_workflow_head(&mut *conn, canonical_name).await?;
    let step_hash = content_hash(step_text);
    let stored_hash = compound_content_hash(&step_hash, canonical_name);
    // The new step's dedup locks, before the plan lock and every row lock
    // (`ClaimRepository::lock_content_hash_agent`, "Deadlocks").
    epigraph_db::ClaimRepository::lock_claim_any_visibility(&mut *conn, &stored_hash, caller)
        .await?;
    // Before the plan is read: a concurrent add_step on this workflow waits
    // here, so the two cannot both take the same next `plan_index`.
    epigraph_db::WorkflowRepository::lock_for_plan_edit(&mut *conn, workflow_id).await?;
    // A GROUP plan's new step lands in the plan's group (below). The CALLER
    // must write that group NOW, decided here before anything is read or
    // written, on every transport, and refused by name rather than by the
    // row-security refusal of the caller's own stamp further down.
    let plan_tenancy = epigraph_db::WorkflowRepository::tenancy_of(&mut *conn, workflow_id).await?;
    let (plan_group, plan_public_owner) = match plan_tenancy {
        Some((visibility, group)) if visibility == "group" => (Some(group), None),
        Some((_, owner)) => (None, Some(owner)),
        // Read above, and not since the lock was granted: the workflow moved
        // to a group the caller does not read while this waited.
        None => return Err(StepOpError::WorkflowNotFound(canonical_name.to_string())),
    };
    if let Some(group) = plan_group {
        if !crate::owner::caller_writes_group_now(&mut *conn, caller, group).await? {
            return Err(StepOpError::GroupNotWritable {
                canonical_name: canonical_name.to_string(),
                caller,
            });
        }
    }
    let phase_id = find_phase(&mut *conn, workflow_id).await?;
    let chain = ordered_steps(&mut *conn, workflow_id).await?;
    let plan = plan_edges(&mut *conn, workflow_id).await?;

    let step_claim_id = compound_claim_id(&step_hash, canonical_name);

    if let Some(idx) = chain.iter().position(|id| *id == step_claim_id) {
        let existing_lineage: Option<Uuid> =
            sqlx::query_scalar("SELECT step_lineage_id FROM claims WHERE id = $1")
                .bind(step_claim_id)
                .fetch_optional(&mut *conn)
                .await?
                .flatten();
        return Ok(AddStepResult {
            workflow_id,
            step_claim_id,
            step_index: idx as u32,
            plan_index: plan.by_target.get(&step_claim_id).copied().flatten(),
            step_lineage_id: existing_lineage.unwrap_or_else(Uuid::nil),
            already_present: true,
            inserted_content: None,
            claim_created: false,
        });
    }

    let position = match position {
        Some(p) if (p as usize) <= chain.len() => p as usize,
        _ => chain.len(),
    };
    let plan_index = if position == chain.len() {
        plan_placement(true, &plan)
    } else {
        let had = epigraph_db::WorkflowRepository::retired_plan_indices(
            &mut *conn,
            workflow_id,
            step_claim_id,
        )
        .await?;
        restored_placement(&had, position, &chain, &plan)
    };

    // A step put back after `delete_step` took it out of this plan (its claim
    // id is content-addressed per `canonical_name`, so it is the same row)
    // still has the `step_follows` edges of its old slot: `delete_step`
    // retires the membership edge and bridges its neighbours, but leaves those
    // pairs, which the readers ignore while the step is out of the plan. Back
    // in, beside the edges of its new slot, they would fork the chain or close
    // a cycle, and every reader would fall back to `plan_index` order. So they
    // are removed first, with the same rule as the insert's rewire: refused
    // when this session may not remove one, kept when another workflow row
    // executes both ends (that row's chain).
    for (u, v) in follows_with_chain(&mut *conn, step_claim_id, &chain).await? {
        if !pair_executed_elsewhere(&mut *conn, workflow_id, u, v).await? {
            remove_follows_pair(&mut *conn, (workflow_id, admin), u, v).await?;
        }
    }

    // A mid-chain insert first removes `prev -> next`, and REFUSES before
    // writing anything if it could not: under row security (115's owner-scoped
    // DELETE) a DELETE the session may not make matches zero rows and reports
    // success, and inserting `prev -> step` beside the surviving `prev -> next`
    // forks the chain. The count is of the edges the session can SEE (it walked
    // the chain through them); a chain inferred from orphan order has none, and
    // then nothing needs removing.
    //
    // Unless ANOTHER workflow row executes both `prev` and `next`. Step claims
    // are content-addressed per `canonical_name`, not per generation, so two
    // generations that keep the same adjacent steps share their one
    // `prev -> next` edge, and deleting it here broke the other generation's
    // chain (backlog 14335111): its readers saw the two steps unlinked and
    // could reorder its plan. Then the edge is KEPT: the readers drop a pair
    // implied by a longer path (`order_by_step_follows`), so this generation
    // reads `prev -> step -> next` and the other still reads `prev -> next`.
    let rewire = if !chain.is_empty() && position > 0 && position < chain.len() {
        let (prev, next) = (chain[position - 1], chain[position]);
        if !pair_executed_elsewhere(&mut *conn, workflow_id, prev, next).await? {
            remove_follows_pair(&mut *conn, (workflow_id, admin), prev, next).await?;
        }
        Some((prev, next))
    } else {
        None
    };

    let agent_id = caller;
    let step_lineage = Uuid::new_v4();

    // ── Tenancy declaration (PR-16) ──
    //
    // This statement binds a FRESH `step_lineage_id`, so migration 074's arm 2
    // finds no sibling to inherit from and the row would fall through to the
    // seed arm (test roles) or raise 23502 (the app role). It has to declare.
    //
    // The step is authored by the CALLER and owned where the caller writes.
    // A public plan's step stays public (`find_workflow` and
    // `find_workflow_hierarchical` read it for every principal): owned by the
    // plan's own group when the caller writes it, else by the group
    // the caller's undeclared writes default to (`crate::owner`).
    //
    // A GROUP plan (ruling R-98 Q5(a), backlog 630af617): its new step takes
    // the `workflows` row's tenancy, read under the row lock taken above, so
    // the step, its `executes` edge and its chain edges (the endpoint meet)
    // are the plan's group and not public. The caller was proved to write
    // that group above.
    let decl = match plan_group {
        Some(group) => epigraph_core::TenancyDecl::group(group),
        None => {
            crate::owner::resolve_caller_owner(&mut *conn, caller, plan_public_owner)
                .await?
                .decl
        }
    };

    let (signature, signer_id) = key
        .map(|k| k.attest_claim(&stored_hash))
        .map(|(_, signature, signer_id)| (signature.to_vec(), signer_id))
        .unzip();
    let claim_created = sqlx::query(
        "INSERT INTO claims (id, content, content_hash, agent_id, truth_value, labels, properties, step_lineage_id, \
                             visibility, owner_group_id, signature, signer_id) \
         VALUES ($1, $2, $3, $4, 0.99, ARRAY['claim','workflow_step'], $5, $6, $7, $8, $9, $10) \
         ON CONFLICT (id) DO NOTHING",
    )
    .bind(step_claim_id)
    .bind(step_text)
    // Scoped to the workflow like the builder's step nodes: rows written
    // before workflow writes moved to the caller were authored by one shared
    // system agent, so a plain `blake3(step_text)` collides on the (content_hash, agent_id) dedup key with any other
    // workflow's step of the same text (backlog 6178a205; 013's
    // `uq_claims_content_hash_agent` through migration 149, the app-layer
    // lock from 150).
    .bind(stored_hash.as_slice())
    .bind(agent_id)
    .bind(serde_json::json!({
        "level": 2,
        "source_type": "workflow",
        "kind": "workflow_step",
        // Marks the digest above as canonical_name-scoped, so `verify_claim`
        // tells this row from a pre-6178a205 plain-hash step (same stamp).
        CONTENT_HASH_SCOPE_KEY: CONTENT_HASH_SCOPE_CANONICAL_NAME,
        "step_lineage_id": step_lineage.to_string(),
    }))
    .bind(step_lineage)
    .bind(decl.visibility_bind())
    .bind(decl.owner_group_bind())
    .bind(signature)
    .bind(signer_id)
    .execute(&mut *conn)
    .await?
    .rows_affected()
        == 1;

    // The claim already existed (its id is content-addressed per workflow
    // name): its own `step_lineage_id` is the step's, not the fresh one the
    // INSERT did not write, and a claim a workflow deprecation retired is
    // revived, so the plan does not execute a retired, unembedded step
    // (backlog 1767f2ae). The caller embeds `inserted_content` either way.
    let step_lineage = if claim_created {
        step_lineage
    } else {
        crate::workflow::revive_deprecation_retired(&mut *conn, step_claim_id).await?;
        sqlx::query_scalar::<_, Option<Uuid>>("SELECT step_lineage_id FROM claims WHERE id = $1")
            .bind(step_claim_id)
            .fetch_optional(&mut *conn)
            .await?
            .flatten()
            .unwrap_or(step_lineage)
    };

    let executes_properties = match plan_index {
        Some(k) => serde_json::json!({"level": 2, "plan_index": k}),
        None => serde_json::json!({"level": 2}),
    };
    let plan_refusal = |e: epigraph_db::DbError| {
        if is_plan_authority_refusal(&e) {
            StepOpError::PlanMemberRefused {
                canonical_name: canonical_name.to_string(),
                caller,
            }
        } else {
            StepOpError::Repo(e)
        }
    };
    // The membership edge of a public plan in a group the caller does not
    // write goes through migration 414's definer ("The membership edge").
    let definer_owner = match plan_public_owner {
        Some(owner) if !owner.is_nil() && owner != Uuid::from_u128(0xdead) => {
            if epigraph_db::GroupMembershipRepository::session_admits_group_write_conn(
                &mut *conn, owner,
            )
            .await?
            {
                None
            } else {
                Some(owner)
            }
        }
        _ => None,
    };
    if definer_owner.is_some() {
        epigraph_db::EdgeRepository::create_plan_member_by_definer_signed_conn(
            &mut *conn,
            key,
            workflow_id,
            step_claim_id,
            executes_properties,
            admin,
        )
        .await
        .map_err(plan_refusal)?;
    } else {
        epigraph_db::EdgeRepository::create_if_not_exists_signed_conn(
            &mut *conn,
            key,
            workflow_id,
            "workflow",
            step_claim_id,
            "claim",
            "executes",
            Some(executes_properties),
            None,
            None,
        )
        .await?;
    }
    // A step that has a phase of this plan already keeps it.
    let phase_id = if claim_created {
        phase_id
    } else {
        phase_of(&mut *conn, workflow_id, step_claim_id)
            .await?
            .unwrap_or(phase_id)
    };
    write_plan_link(
        &mut *conn,
        key,
        (workflow_id, admin),
        phase_id,
        step_claim_id,
        "decomposes_to",
    )
    .await
    .map_err(plan_refusal)?;

    // An order the owner of the earlier step does not have in its live plan
    // (migration 523) is left out, as `delete_step` leaves its bridge out. The
    // step can stand at `position` without it (the first of a phase follows the
    // last of the one before by plan order); the check below decides.
    let new_links = if chain.is_empty() {
        vec![]
    } else if let Some((prev, next)) = rewire {
        // `prev -> next` was removed (and verified) above, or kept for
        // another generation that still executes both.
        vec![(prev, step_claim_id), (step_claim_id, next)]
    } else if position == 0 {
        vec![(step_claim_id, chain[0])]
    } else {
        vec![(chain[chain.len() - 1], step_claim_id)]
    };
    for (before, after) in new_links {
        match write_plan_link(
            &mut *conn,
            key,
            (workflow_id, admin),
            before,
            after,
            "step_follows",
        )
        .await
        {
            Ok(()) => {}
            Err(e) if e.is_plan_order_refusal() => {}
            Err(e) => return Err(plan_refusal(e)),
        }
    }

    // The plan as the readers now show it must be the one asked for, every
    // step in its place, else the caller's transaction is rolled back. Links
    // this call may not remove, or may not write, can decide otherwise: those
    // another generation of the name shares, and a fork among the plan's own.
    let (placed, follows) = ordered_steps_with_follows(&mut *conn, workflow_id).await?;
    let mut whole = chain;
    whole.insert(position, step_claim_id);
    if placed != whole {
        return Err(StepOpError::Invalid(misplaced(
            canonical_name,
            (step_claim_id, claim_created, position),
            &placed,
            &follows,
        )));
    }

    Ok(AddStepResult {
        workflow_id,
        step_claim_id,
        step_index: position as u32,
        plan_index,
        step_lineage_id: step_lineage,
        already_present: false,
        inserted_content: Some(step_text.to_string()),
        claim_created,
    })
}

// ── delete_step ─────────────────────────────────────────────────────────────

/// Take step lineage `step_lineage_id` out of the plan of `canonical_name`'s
/// head workflow (its highest generation): retire every in-force `executes`
/// edge from that workflow into a claim of the lineage (`valid_to = now()`,
/// through migration 364's `epigraph_retire_plan_members`,
/// [`epigraph_db::WorkflowRepository::retire_plan_members`]), then link the
/// steps it stood between (`bridges_around`), so the chain does not split
/// where it was. The bridge edge is attested at INSERT by `key`, as
/// [`add_step`]'s edges are.
///
/// Lifecycle lives on the membership edge, not in the belief column (backlog
/// 99f6dd92): the step claim's `truth_value` is not written, and the claim
/// stays current, because other generations of the lineage execute the same
/// claim row (its id is content-addressed per `canonical_name`) and keep it in
/// their plans. Every plan-order reader drops the retired step, so it no
/// longer holds its slot; an [`add_step`] of the same text puts it back
/// through a new edge.
///
/// Plan edits of one workflow run one after another: this takes the lock
/// [`add_step`] takes, before it reads the chain.
///
/// A repeat call finds no in-force edge and answers
/// [`StepOpError::StepNotFound`]. A session that writes neither the plan's
/// owner group nor the edge's (the definer's `42501`) answers
/// [`StepOpError::StepNotWritable`], and nothing is written: the caller's
/// transaction is the unit.
pub async fn delete_step(
    conn: &mut sqlx::PgConnection,
    key: Option<epigraph_db::repos::EdgeSigningKey<'_>>,
    canonical_name: &str,
    step_lineage_id: Uuid,
) -> Result<DeleteStepResult, StepOpError> {
    refuse_hidden_lineage(&mut *conn, canonical_name).await?;
    let (workflow_id, _generation) = find_workflow_head(&mut *conn, canonical_name).await?;
    // Before the plan is read, as `add_step` does: two deletes of adjacent
    // steps that both read the chain first each bridge to the step the other
    // retires, and the chain splits there (backlog 6da423e7).
    epigraph_db::WorkflowRepository::lock_for_plan_edit(&mut *conn, workflow_id).await?;

    let sql = format!(
        "SELECT e.id, c.id FROM claims c \
         JOIN edges e ON e.target_id = c.id AND e.source_type = 'workflow' \
                      AND e.relationship = 'executes' \
         WHERE e.source_id = $1 AND c.step_lineage_id = $2 \
           AND {EDGE_IN_FORCE} \
         ORDER BY c.created_at DESC, e.id"
    );
    let members: Vec<(Uuid, Uuid)> = sqlx::query_as(&sql)
        .bind(workflow_id)
        .bind(step_lineage_id)
        .fetch_all(&mut *conn)
        .await?;

    let Some(&(_, claim_id)) = members.first() else {
        return Err(StepOpError::StepNotFound {
            canonical_name: canonical_name.to_string(),
            lineage: step_lineage_id,
        });
    };

    // Through the definer (364, re-bodied by 435), all or nothing: an older edge
    // may be its writer's (migration 120), so on a plan the shared system agent
    // ingested the edge belongs to that agent's group, and an ADMIN of the
    // plan's owner group may still retire it. A session that is no admin of
    // that group is refused with 42501 (`WFO05`), and nothing is written.
    let not_writable = || StepOpError::StepNotWritable {
        step_claim_id: claim_id,
        lineage: step_lineage_id,
    };
    // The chain as the readers walk it, read BEFORE the step leaves it.
    let (chain, follows) = ordered_steps_with_follows(&mut *conn, workflow_id).await?;
    let retired_edge_ids: Vec<Uuid> = members.iter().map(|(edge, _)| *edge).collect();
    epigraph_db::WorkflowRepository::retire_plan_members(
        &mut *conn,
        workflow_id,
        &retired_edge_ids,
    )
    .await
    .map_err(|e| match e.as_database_error().and_then(|d| d.code()) {
        Some(code) if code == "42501" => not_writable(),
        _ => StepOpError::Db(e),
    })?;

    // Then link the neighbours the step joined, AFTER the retirement admitted
    // the caller (a refused session gets `StepNotWritable`, not an edge
    // refusal). The step's own pairs stay; the readers ignore them while it is
    // out of the plan, and `add_step` removes them if it is put back.
    let removed: std::collections::HashSet<Uuid> = members.iter().map(|(_, c)| *c).collect();
    let mut gap_left_open = Vec::new();
    for (prev, next) in bridges_around(&chain, &removed, &follows) {
        match write_plan_link(
            &mut *conn,
            key,
            (workflow_id, None),
            prev,
            next,
            "step_follows",
        )
        .await
        {
            Ok(()) => {}
            Err(e) if is_plan_authority_refusal(&e) => return Err(not_writable()),
            // The owner of `prev` runs both steps in a live plan without this
            // order (migration 523): the gap stays open and the answer says so.
            // The refused insert was rolled back to its savepoint. Any other
            // refusal fails the removal.
            Err(e) if e.is_plan_order_refusal() => {
                tracing::warn!(
                    %workflow_id, before = %prev, after = %next,
                    "delete_step: the link that closes the gap is the source step's owner's to \
                     write; left out"
                );
                gap_left_open.push([prev, next]);
            }
            Err(e) => return Err(StepOpError::Repo(e)),
        }
    }

    // Where no link held the neighbours together, an unindexed step can have
    // had its place from the removed one alone. The answer names the pairs that
    // no longer stand next to each other.
    let now = ordered_steps(&mut *conn, workflow_id).await?;
    let kept: Vec<Uuid> = chain
        .iter()
        .copied()
        .filter(|c| !removed.contains(c))
        .collect();
    if now != kept {
        let next: HashMap<Uuid, Uuid> = now.windows(2).map(|w| (w[0], w[1])).collect();
        for w in kept.windows(2) {
            let pair = [w[0], w[1]];
            if next.get(&w[0]) != Some(&w[1]) && !gap_left_open.contains(&pair) {
                gap_left_open.push(pair);
            }
        }
    }

    Ok(DeleteStepResult {
        workflow_id,
        step_claim_id: claim_id,
        step_lineage_id,
        retired_edge_ids,
        gap_left_open,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan(max_index: Option<u32>, all_public: bool) -> PlanEdges {
        PlanEdges {
            by_target: HashMap::new(),
            max_index,
            all_public,
        }
    }

    #[test]
    fn an_append_to_an_all_public_plan_takes_one_past_its_largest_index() {
        assert_eq!(plan_placement(true, &plan(Some(8), true)), Some(9));
        assert_eq!(plan_placement(true, &plan(Some(0), true)), Some(1));
    }

    #[test]
    fn an_insert_is_never_indexed() {
        assert_eq!(plan_placement(false, &plan(Some(8), true)), None);
    }

    #[test]
    fn a_plan_with_a_non_public_edge_gives_no_index() {
        assert_eq!(plan_placement(true, &plan(Some(8), false)), None);
    }

    #[test]
    fn a_plan_with_no_integer_index_gives_no_index() {
        assert_eq!(plan_placement(true, &plan(None, true)), None);
    }

    /// Every plan-order reader's `^[0-9]{1,9}$` reads a ten-digit index as
    /// unindexed, so an append that would need one is written unindexed and
    /// says so, instead of reporting an index no reader honours.
    #[test]
    fn an_append_past_nine_digits_gives_no_index() {
        assert_eq!(
            plan_placement(true, &plan(Some(999_999_998), true)),
            Some(999_999_999)
        );
        assert_eq!(plan_placement(true, &plan(Some(999_999_999), true)), None);
        assert_eq!(plan_placement(true, &plan(Some(u32::MAX), true)), None);
    }

    /// A step put back takes an ordinal it had in the plan, the last retired
    /// first, only where that ordinal is free and lies between its neighbours'.
    #[test]
    fn a_step_put_back_takes_its_old_index_only_at_its_old_place() {
        let v = ids(4);
        let plan = |all_public| PlanEdges {
            // The third step is unindexed; an operation holds index 5.
            by_target: [
                (v[0], Some(2)),
                (v[1], Some(7)),
                (v[2], None),
                (v[3], Some(5)),
            ]
            .into(),
            max_index: Some(7),
            all_public,
        };
        let at = |had: &[i64], position| restored_placement(had, position, &v[..3], &plan(true));
        assert_eq!(at(&[4], 1), Some(4));
        assert_eq!(at(&[6, 4], 1), Some(6), "the last retired first");
        assert_eq!(at(&[4], 0), None, "above the step after it");
        assert_eq!(at(&[4], 2), None, "below a step before it");
        assert_eq!(at(&[5], 1), None, "taken");
        assert_eq!(at(&[5, 4], 1), Some(4), "taken, then free");
        assert_eq!(at(&[], 1), None);
        assert_eq!(restored_placement(&[4], 1, &v[..3], &plan(false)), None);
    }

    fn ids(n: u128) -> Vec<Uuid> {
        (1..=n).map(Uuid::from_u128).collect()
    }

    fn set(v: &[Uuid]) -> std::collections::HashSet<Uuid> {
        v.iter().copied().collect()
    }

    /// `a -> b -> c` with `b` deleted: `a -> c`, so the chain does not split.
    #[test]
    fn a_deleted_step_bridges_its_neighbours() {
        let v = ids(3);
        let (a, b, c) = (v[0], v[1], v[2]);
        assert_eq!(bridges_around(&v, &set(&[b]), &[(a, b), (b, c)]), [(a, c)]);
    }

    /// A run of deleted steps is crossed in one bridge.
    #[test]
    fn a_run_of_deleted_steps_is_one_bridge() {
        let v = ids(4);
        let (a, b, c, d) = (v[0], v[1], v[2], v[3]);
        assert_eq!(
            bridges_around(&v, &set(&[b, c]), &[(a, b), (b, c), (c, d)]),
            [(a, d)]
        );
    }

    /// The head or the tail of a path has one neighbour: nothing to bridge.
    /// Nor across a path break (no edge `b -> c`: a phase boundary).
    #[test]
    fn an_end_of_a_path_or_a_break_is_not_bridged() {
        let v = ids(4);
        let (a, b, c, d) = (v[0], v[1], v[2], v[3]);
        let follows = [(a, b), (c, d)];
        assert!(bridges_around(&v, &set(&[a]), &follows).is_empty());
        assert!(bridges_around(&v, &set(&[b]), &follows).is_empty());
        assert!(bridges_around(&v, &set(&[c]), &follows).is_empty());
    }

    /// No bridge that already exists, closes a two-cycle, or forks into one
    /// step from two survivors.
    #[test]
    fn no_bridge_duplicates_reverses_or_forks() {
        let v = ids(4);
        let (a, b, c, d) = (v[0], v[1], v[2], v[3]);
        let r = set(&[b]);
        assert!(bridges_around(&v, &r, &[(a, b), (b, c), (a, c)]).is_empty());
        assert!(bridges_around(&v, &r, &[(a, b), (b, c), (c, a)]).is_empty());
        assert!(bridges_around(&v, &r, &[(a, b), (d, b), (b, c)]).is_empty());
        // A pair with an end outside the chain is not followed.
        let outside = Uuid::from_u128(99);
        assert!(bridges_around(&v, &r, &[(a, b), (b, outside)]).is_empty());
    }
}
