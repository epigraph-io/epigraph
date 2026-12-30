//! A hierarchical workflow's rows, moved with its plan claims (migration 524;
//! backlogs 159c1462, b40a1dfc; `docs/tenancy/share-with-team.md` section 3.2).
//!
//! A plan is a `workflows` row, its `executes` edges and the claims they name.
//! `epigraph_share_claims_with_team` moves claims. These functions find the
//! plans a set of claims belongs to, and hand their rows to the definers that
//! move them. The definers decide everything about authority, and move a
//! lineage whole or not at all; one that may not move is an OUTCOME, not an
//! error, because a share of some of a plan's claims is a legitimate act that
//! leaves the plan where it is. A caller that asked for the workflow itself
//! turns such an outcome into [`workflow_refusal`].
//!
//! Call them through `epigraph_engine::visibility_act`, which locks the rows
//! before the claims and runs the act in one transaction.

use sqlx::PgConnection;
use uuid::Uuid;

use crate::errors::{DbError, RefusalKind};
use crate::repos::claim_visibility::{map_vis_error, refusal_text};
use crate::repos::workflow::WorkflowRepository;
use crate::visibility::Viewer;

/// An outcome report that moved with its workflow, filed by someone other than
/// the caller.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ReportByAnother {
    /// The report.
    pub report_id: Uuid,
    /// The agent or person who filed it; `null` when the report names nobody.
    pub reporter_id: Option<Uuid>,
}

/// What a share, or its undo, did with one generation of a workflow.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct WorkflowRowOutcome {
    /// The `workflows` row.
    pub workflow_id: Uuid,
    /// Its lineage; `None` for an id the caller cannot read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub canonical_name: Option<String>,
    /// Its generation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generation: Option<i32>,
    /// `shared` / `returned` / `publicized`: the row moved. `already_there`: it
    /// needed no move (public, or already in the group). `refused_*`: it stayed, and
    /// [`Self::detail`] says why.
    pub outcome: String,
    /// The reason in words, for a row that stayed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<&'static str>,
    /// For `refused_plan_behind`: the plan claims that are still in another
    /// group, and for `refused_plan_private` those that are not public; among
    /// those the caller reads.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub claims_behind: Vec<Uuid>,
    /// Execution records and outcome reports that moved with the row (240,
    /// 363). One its reporter owns stays the reporter's and is not counted.
    pub records_moved: i64,
    /// How many of them are outcome reports filed by someone other than the
    /// caller, or by nobody named, as far as the caller reads. An execution
    /// record keeps no author, so none is counted here.
    #[serde(skip_serializing_if = "is_zero")]
    pub reports_by_others: i64,
    /// The first of those reports, at most [`MAX_REPORTS_NAMED`] of each
    /// generation, oldest first.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub reports_by_others_named: Vec<ReportByAnother>,
    /// For `refused_records_since`: how many execution records and outcome
    /// reports the workflow has that its share did not list.
    #[serde(skip_serializing_if = "is_zero")]
    pub records_since: i64,
    /// Those of them the caller reads, at most 100 of each workflow.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub records_since_ids: Vec<Uuid>,
    /// Whether the call moved a workflow and left out a generation or a plan
    /// claim because the caller cannot read it. One answer for the whole call,
    /// the same on every row: [`unreadable_parts_left_out`] reports it once.
    #[serde(skip)]
    pub parts_unread: bool,
}

/// The most reports of one generation [`WorkflowRowOutcome`] names.
pub const MAX_REPORTS_NAMED: i64 = 100;

/// Whether an act that moved workflows left parts of them out because the
/// caller may not read them: yes or no, never how many or which. `None` when
/// no row moved.
#[must_use]
pub fn unreadable_parts_left_out(rows: &[WorkflowRowOutcome]) -> Option<bool> {
    rows.iter()
        .any(WorkflowRowOutcome::moved)
        .then(|| rows.iter().any(|r| r.parts_unread))
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde's signature
fn is_zero(n: &i64) -> bool {
    *n == 0
}

impl WorkflowRowOutcome {
    /// Whether the row changed group, or became public.
    #[must_use]
    pub fn moved(&self) -> bool {
        matches!(self.outcome.as_str(), "shared" | "returned") || self.publicized()
    }

    /// Whether the row became public.
    #[must_use]
    pub fn publicized(&self) -> bool {
        self.outcome == "publicized"
    }

    /// Whether the row is where the act wanted it.
    #[must_use]
    pub fn settled(&self) -> bool {
        self.moved() || self.outcome == "already_there"
    }
}

/// One row of either definer's answer.
type Row = (
    Uuid,
    Option<String>,
    Option<i32>,
    String,
    Vec<Uuid>,
    i64,
    i64,
    Vec<Uuid>,
    bool,
);

fn outcomes(rows: Vec<Row>) -> Vec<WorkflowRowOutcome> {
    rows.into_iter()
        .map(
            |(
                workflow_id,
                canonical_name,
                generation,
                outcome,
                claims_behind,
                records_moved,
                records_since,
                records_since_ids,
                parts_unread,
            )| {
                WorkflowRowOutcome {
                    workflow_id,
                    canonical_name,
                    generation,
                    detail: outcome
                        .starts_with("refused")
                        .then(|| workflow_refusal_text(&outcome)),
                    outcome,
                    claims_behind,
                    records_moved,
                    reports_by_others: 0,
                    reports_by_others_named: Vec::new(),
                    records_since,
                    records_since_ids,
                    parts_unread,
                }
            },
        )
        .collect()
}

fn workflow_refusal_text(outcome: &str) -> &'static str {
    match outcome {
        "refused_plan_behind" => {
            "part of its plan is still in another group (claims_behind), and a workflow moves \
             only with its whole plan; share or take back the workflow by workflow_id to move \
             all of it"
        }
        "refused_generation_behind" => {
            "another generation of this workflow cannot move, and a workflow's generations move \
             together"
        }
        "refused_not_private" => "the workflow is not private to your home group",
        "refused_not_writer" => {
            "you are not a live writer or admin of the group the workflow is private to"
        }
        "refused_not_author" => {
            "you did not submit this workflow, and the group it is private to is not yours alone \
             to share from"
        }
        "refused_sealed_edge" => {
            "an edge of the workflow is sealed (encrypted) for the group that owns it now; \
             unseal it first"
        }
        "refused_share_readers_losing" => {
            "SHR11 narrowing: maintenance only: someone else who reads your private group does \
             not read the target team and would lose the workflow; add them to the team or \
             remove them from your group"
        }
        "refused_not_own" => {
            "the workflow did not reach this group by a share of yours, so it is not yours to \
             take back"
        }
        "refused_readers_losing" => {
            "SHR11 narrowing: maintenance only: the undo window of your share is over, and \
             current readers would lose the workflow; an operator moves it"
        }
        "refused_built_on" => {
            "SHR13 built on: maintenance only: since your share the workflow was built on (an \
             outcome, a generation, a step or another link); one made through a tool counts \
             whoever made it, you included, because the link does not record the person; an \
             operator moves it"
        }
        "refused_records_since" => {
            "SHR13 built on: maintenance only: the workflow has run records or outcome reports \
             filed since your share (records_since counts them, records_since_ids names the ones \
             you can read); an operator moves it"
        }
        "refused_records_unknown" => {
            "SHR13 built on: maintenance only: your share did not list the run records, outcome \
             reports and links the workflow had, so the ones made since cannot be told apart; an \
             operator moves it"
        }
        "refused_needs_own_sign_in" => {
            "the row stays with its group, while plan claims of it went to another: a workflow \
             goes home only as the undo of a share, on the person's own sign-in, and this request \
             was not one. If your own share moved it, name it in workflow_ids on your own \
             sign-in; otherwise an operator moves it"
        }
        "refused_plan_private" => {
            "part of its plan is not public (claims_behind), and a workflow is published only \
             with its whole plan; publish those claims in the same call"
        }
        "refused_row_not_admin" => {
            "only a live admin of the group that owns the workflow may publish it"
        }
        "refused_not_named" => {
            "the workflow's own row (its name and goal), its run records and its outcome \
             reports are not published with its claims; to publish them too, name it in \
             workflow_ids"
        }
        "refused_stays_public" => {
            "the workflow stays public, though plan claims of it were taken back: everyone still \
             reads its own row (its name and goal), its run records and its outcome reports; \
             narrow_claims does not take a public workflow back, an operator does"
        }
        "refused_no_home" => "you have no home group to take the workflow back into",
        _ => refusal_text(outcome),
    }
}

/// The refusal of `act` for a workflow it was asked to move, from the rows of
/// that lineage: `None` when every one is where the act wanted it. An id the
/// caller cannot read answers as a missing workflow.
#[must_use]
pub fn workflow_refusal(act: &str, rows: &[WorkflowRowOutcome]) -> Option<DbError> {
    if let Some(missing) = rows.iter().find(|o| o.outcome == "not_found") {
        return Some(DbError::NotFound {
            entity: "workflow".to_string(),
            id: missing.workflow_id,
        });
    }
    let refused: Vec<&WorkflowRowOutcome> = rows.iter().filter(|o| !o.settled()).collect();
    if refused.is_empty() {
        return None;
    }
    let state_only = refused.iter().all(|o| {
        matches!(
            o.outcome.as_str(),
            "refused_not_private"
                | "refused_sealed_edge"
                | "refused_plan_behind"
                | "refused_plan_private"
                | "refused_generation_behind"
                | "refused_no_home"
        )
    });
    let detail = refused
        .iter()
        .map(|o| {
            let list = |ids: &[Uuid]| {
                let ids: Vec<String> = ids.iter().map(Uuid::to_string).collect();
                ids.join(", ")
            };
            let behind = if o.records_since > 0 {
                format!(
                    " [records_since: {}; {}]",
                    o.records_since,
                    list(&o.records_since_ids)
                )
            } else if o.claims_behind.is_empty() {
                String::new()
            } else {
                format!(" [{}]", list(&o.claims_behind))
            };
            format!(
                "workflow {}: {}{behind}",
                o.workflow_id,
                workflow_refusal_text(&o.outcome)
            )
        })
        .collect::<Vec<_>>()
        .join("; ");
    Some(DbError::Refused {
        kind: if state_only {
            RefusalKind::State
        } else {
            RefusalKind::Authority
        },
        message: format!("{act}: refused, and nothing was changed ({detail})"),
    })
}

/// The refusal of taking a workflow back on a request that is not the person's
/// own, as `undo_needs_own_sign_in` words it for a claim.
#[must_use]
pub fn workflow_undo_needs_own_sign_in() -> DbError {
    DbError::Refused {
        kind: RefusalKind::Authority,
        message: format!(
            "narrow_claims: refused, and nothing was changed: {}",
            refusal_text("refused_undo_not_human")
        ),
    }
}

/// The claims of a workflow lineage a share has to move, and those it leaves.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WorkflowPlanToShare {
    /// Plan claims (every generation, levels 0 to 2, every version of a step)
    /// that are private to a group other than the target.
    pub claims: Vec<Uuid>,
    /// Level-3 operation atoms that are, and that nothing but this lineage's
    /// plan uses: they go with it.
    pub own_atoms: Vec<Uuid>,
    /// Those another workflow, a claim outside the plan or a paper uses too,
    /// as far as the caller reads ([`WorkflowRepository::atoms_used_elsewhere`]).
    /// They stay: an atom is one row for every plan and document with its text.
    pub atoms_used_elsewhere: Vec<Uuid>,
}

impl WorkflowRepository {
    /// The workflows whose plan includes one of `claim_ids` over an `executes`
    /// edge in force, among those the caller reads. A level-3 operation atom
    /// does not count: it is not part of one plan.
    ///
    /// # Errors
    /// Returns `DbError` if the query fails.
    pub async fn plans_over_claims(
        conn: &mut PgConnection,
        viewer: &Viewer,
        claim_ids: &[Uuid],
    ) -> Result<Vec<Uuid>, DbError> {
        let sql = viewer.splice(
            "SELECT DISTINCT w.id \
               FROM edges e \
               JOIN workflows w ON w.id = e.source_id /* {VISIBILITY:w} */ \
               JOIN claims c ON c.id = e.target_id /* {VISIBILITY:c} */ \
              WHERE e.target_id = ANY($1) AND e.target_type = 'claim' \
                AND e.source_type = 'workflow' AND e.relationship = 'executes' \
                AND (e.valid_to IS NULL OR e.valid_to > now()) \
                AND c.properties ->> 'level' IS DISTINCT FROM '3' \
              ORDER BY w.id",
            2,
        );
        let mut q = sqlx::query_scalar::<_, Uuid>(&sql).bind(claim_ids);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(&mut *conn).await?)
    }

    /// The generations of `workflow_id`'s lineage the caller reads, in id
    /// order; empty when it cannot read the workflow.
    async fn lineage_read(
        conn: &mut PgConnection,
        viewer: &Viewer,
        workflow_id: Uuid,
    ) -> Result<Vec<Uuid>, DbError> {
        let sql = viewer.splice(
            "SELECT w.id FROM workflows w \
              WHERE w.canonical_name = ( \
                    SELECT n.canonical_name FROM workflows n \
                     WHERE n.id = $1 /* {VISIBILITY:n} */) \
                    /* {VISIBILITY:w} */ \
              ORDER BY w.id",
            2,
        );
        let mut q = sqlx::query_scalar::<_, Uuid>(&sql).bind(workflow_id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(&mut *conn).await?)
    }

    /// What sharing the lineage of `workflow_id` into `group_id` has to move:
    /// the plan's claims (`epigraph_workflow_plan_claims`, the definers' own
    /// definition) that the caller reads and the target does not own, public
    /// ones aside. `None` when the caller cannot read the workflow. Which atoms
    /// stay is [`Self::atoms_used_elsewhere`]'s answer.
    ///
    /// # Errors
    /// Returns `DbError` if a query fails.
    pub async fn plan_to_share(
        conn: &mut PgConnection,
        viewer: &Viewer,
        workflow_id: Uuid,
        group_id: Uuid,
    ) -> Result<Option<WorkflowPlanToShare>, DbError> {
        let lineage = Self::lineage_read(&mut *conn, viewer, workflow_id).await?;
        if lineage.is_empty() {
            return Ok(None);
        }
        let sql = viewer.splice(
            "SELECT c.id, p.op \
               FROM (SELECT x.claim_id, bool_and(x.is_operation) AS op \
                       FROM public.epigraph_workflow_plan_claims($1) x \
                      GROUP BY x.claim_id) p \
               JOIN claims c ON c.id = p.claim_id \
              WHERE c.visibility = 'group' AND c.owner_group_id IS DISTINCT FROM $2 \
                    /* {VISIBILITY:c} */ \
              ORDER BY c.id",
            3,
        );
        let mut q = sqlx::query_as::<_, (Uuid, bool)>(&sql)
            .bind(&lineage)
            .bind(group_id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let (atoms, claims): (Vec<_>, Vec<_>) = q
            .fetch_all(&mut *conn)
            .await?
            .into_iter()
            .partition(|(_, operation)| *operation);
        let ids = |rows: Vec<(Uuid, bool)>| rows.into_iter().map(|(id, _)| id).collect::<Vec<_>>();
        let atoms = ids(atoms);
        let atoms_used_elsewhere = Self::used_outside(&mut *conn, viewer, &lineage, &atoms).await?;
        Ok(Some(WorkflowPlanToShare {
            claims: ids(claims),
            own_atoms: atoms
                .into_iter()
                .filter(|a| !atoms_used_elsewhere.contains(a))
                .collect(),
            atoms_used_elsewhere,
        }))
    }

    /// Those of `atoms` (operation atoms of the lineage of `workflow_id`, and
    /// versions of them) that something other than that lineage's plan uses,
    /// in id order: another workflow that executes one, a claim outside the
    /// plan that decomposes to it, or a paper that links it.
    ///
    /// Only a use over an edge in force that the CALLER reads counts. A use the
    /// caller cannot read keeps nothing back and is not mentioned: an answer
    /// that listed the atom as used would tell of it.
    ///
    /// # Errors
    /// Returns `DbError` if a query fails.
    pub async fn atoms_used_elsewhere(
        conn: &mut PgConnection,
        viewer: &Viewer,
        workflow_id: Uuid,
        atoms: &[Uuid],
    ) -> Result<Vec<Uuid>, DbError> {
        if atoms.is_empty() {
            return Ok(Vec::new());
        }
        let lineage = Self::lineage_read(&mut *conn, viewer, workflow_id).await?;
        Self::used_outside(conn, viewer, &lineage, atoms).await
    }

    /// [`Self::atoms_used_elsewhere`], outside the plans of `lineage`.
    async fn used_outside(
        conn: &mut PgConnection,
        viewer: &Viewer,
        lineage: &[Uuid],
        atoms: &[Uuid],
    ) -> Result<Vec<Uuid>, DbError> {
        if atoms.is_empty() {
            return Ok(Vec::new());
        }
        let sql = viewer.splice(
            "WITH plan AS MATERIALIZED ( \
                 SELECT DISTINCT p.claim_id FROM public.epigraph_workflow_plan_claims($1) p) \
             SELECT c.id FROM claims c \
              WHERE c.id = ANY($2) /* {VISIBILITY:c} */ \
                AND EXISTS ( \
                    SELECT 1 FROM edges e \
                     WHERE e.target_id = c.id AND e.target_type = 'claim' \
                       AND (e.valid_to IS NULL OR e.valid_to > now()) /* {EDGE_VISIBILITY:e} */ \
                       AND (e.source_type = 'paper' \
                            OR (e.source_type = 'workflow' AND e.relationship = 'executes' \
                                AND e.source_id <> ALL($1)) \
                            OR (e.source_type = 'claim' AND e.relationship = 'decomposes_to' \
                                AND NOT EXISTS (SELECT 1 FROM plan q \
                                                 WHERE q.claim_id = e.source_id)))) \
              ORDER BY c.id",
            3,
        );
        let mut q = sqlx::query_scalar::<_, Uuid>(&sql)
            .bind(lineage)
            .bind(atoms);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(&mut *conn).await?)
    }

    /// The plan claims of `workflow_ids` (operation atoms aside) that are
    /// private to the group that owns the workflow's row now, among those the
    /// caller reads, in id order. A moved row goes home only once these are, so
    /// the undo of the act that moved it names them all, the ones that were
    /// with the team before the act included.
    ///
    /// # Errors
    /// Returns `DbError` if the query fails.
    pub async fn plan_claims_beside_rows(
        conn: &mut PgConnection,
        viewer: &Viewer,
        workflow_ids: &[Uuid],
    ) -> Result<Vec<Uuid>, DbError> {
        let sql = viewer.splice(
            "SELECT DISTINCT c.id \
               FROM public.epigraph_workflow_plan_claims($1) p \
               JOIN workflows w ON w.id = p.workflow_id /* {VISIBILITY:w} */ \
               JOIN claims c ON c.id = p.claim_id /* {VISIBILITY:c} */ \
              WHERE NOT p.is_operation AND c.visibility = 'group' \
                AND c.owner_group_id = w.owner_group_id \
              ORDER BY c.id",
            2,
        );
        let mut q = sqlx::query_scalar::<_, Uuid>(&sql).bind(workflow_ids);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(&mut *conn).await?)
    }

    /// The level-3 operation atoms (every version) among `claim_ids`, of those
    /// the caller reads, in id order. A workflow goes home without them.
    ///
    /// # Errors
    /// Returns `DbError` if the query fails.
    pub async fn operation_atoms_among(
        conn: &mut PgConnection,
        viewer: &Viewer,
        claim_ids: &[Uuid],
    ) -> Result<Vec<Uuid>, DbError> {
        let sql = viewer.splice(
            "SELECT c.id FROM claims c \
              WHERE c.id = ANY($1) AND c.properties ->> 'level' = '3' /* {VISIBILITY:c} */ \
              ORDER BY c.id",
            2,
        );
        let mut q = sqlx::query_scalar::<_, Uuid>(&sql).bind(claim_ids);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(&mut *conn).await?)
    }

    /// The rows among `workflow_ids` whose group is not the one that now owns a
    /// plan claim of theirs among `claim_ids`, as outcomes that say the rows
    /// stayed (`refused_needs_own_sign_in`). Only rows and claims the caller
    /// reads; a public row, or one already where the claims are, is not listed.
    /// It moves nothing: it is the answer of a narrowing that may not ask
    /// [`Self::return_rows_conn`].
    ///
    /// # Errors
    /// Returns `DbError` if the query fails.
    pub async fn rows_apart_from_claims(
        conn: &mut PgConnection,
        viewer: &Viewer,
        workflow_ids: &[Uuid],
        claim_ids: &[Uuid],
    ) -> Result<Vec<WorkflowRowOutcome>, DbError> {
        let sql = viewer.splice(
            "SELECT w.id, w.canonical_name::text, w.generation::integer, \
                    'refused_needs_own_sign_in'::text, ARRAY[]::uuid[], 0::bigint, 0::bigint, \
                    ARRAY[]::uuid[], false \
               FROM workflows w \
              WHERE w.id = ANY($1) AND w.visibility = 'group' /* {VISIBILITY:w} */ \
                AND EXISTS (SELECT 1 FROM public.epigraph_workflow_plan_claims($1) p \
                              JOIN claims c ON c.id = p.claim_id /* {VISIBILITY:c} */ \
                             WHERE p.workflow_id = w.id AND NOT p.is_operation \
                               AND c.id = ANY($2) AND c.visibility = 'group' \
                               AND c.owner_group_id IS DISTINCT FROM w.owner_group_id) \
              ORDER BY 2, 3, 1",
            3,
        );
        let mut q = sqlx::query_as::<_, Row>(&sql)
            .bind(workflow_ids)
            .bind(claim_ids);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(outcomes(q.fetch_all(&mut *conn).await?))
    }

    /// Move the rows of the lineages of `workflow_ids` from the caller's home
    /// group into `group_id`, each lineage only once the team can read its
    /// whole plan (`epigraph_share_workflow_rows`). One outcome per generation
    /// the caller reads. Call it after the claims moved, on their transaction.
    ///
    /// # Errors
    /// `DbError::Refused` for the refusals of the whole call (`VIS01`, `VIS03`,
    /// `VIS04`, an agent scope), nothing changed; `DbError::QueryFailed` for
    /// faults.
    pub async fn share_rows_conn(
        conn: &mut PgConnection,
        workflow_ids: &[Uuid],
        group_id: Uuid,
        reason: &str,
    ) -> Result<Vec<WorkflowRowOutcome>, DbError> {
        let rows = sqlx::query_as::<_, Row>(
            "SELECT workflow_id, canonical_name, generation, outcome, claims_behind, \
                    records_moved, 0::bigint, ARRAY[]::uuid[], parts_unread \
               FROM public.epigraph_share_workflow_rows($1, $2, $3)",
        )
        .bind(workflow_ids)
        .bind(group_id)
        .bind(reason)
        .fetch_all(&mut *conn)
        .await
        .map_err(map_vis_error)?;
        Ok(outcomes(rows))
    }

    /// Make the rows of the lineages of `workflow_ids` public, each lineage
    /// only once its whole plan is (`epigraph_publicize_workflow_rows`). One
    /// outcome per generation the caller reads. Call it after the claims were
    /// published, on their transaction.
    ///
    /// # Errors
    /// As [`Self::share_rows_conn`].
    pub async fn publicize_rows_conn(
        conn: &mut PgConnection,
        workflow_ids: &[Uuid],
        reason: &str,
    ) -> Result<Vec<WorkflowRowOutcome>, DbError> {
        let rows = sqlx::query_as::<_, Row>(
            "SELECT workflow_id, canonical_name, generation, outcome, claims_behind, \
                    records_moved, 0::bigint, ARRAY[]::uuid[], parts_unread \
               FROM public.epigraph_publicize_workflow_rows($1, $2)",
        )
        .bind(workflow_ids)
        .bind(reason)
        .fetch_all(&mut *conn)
        .await
        .map_err(map_vis_error)?;
        Ok(outcomes(rows))
    }

    /// The rows among `workflow_ids` that are not public, as outcomes that say
    /// a publicize which did not name them left them (`refused_not_named`).
    /// Only rows the caller reads. It moves nothing.
    ///
    /// # Errors
    /// Returns `DbError` if the query fails.
    pub async fn rows_not_public(
        conn: &mut PgConnection,
        viewer: &Viewer,
        workflow_ids: &[Uuid],
    ) -> Result<Vec<WorkflowRowOutcome>, DbError> {
        let sql = viewer.splice(
            "SELECT w.id, w.canonical_name::text, w.generation::integer, \
                    'refused_not_named'::text, ARRAY[]::uuid[], 0::bigint, 0::bigint, \
                    ARRAY[]::uuid[], false \
               FROM workflows w \
              WHERE w.id = ANY($1) AND w.visibility = 'group' /* {VISIBILITY:w} */ \
              ORDER BY 2, 3, 1",
            2,
        );
        let mut q = sqlx::query_as::<_, Row>(&sql).bind(workflow_ids);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(outcomes(q.fetch_all(&mut *conn).await?))
    }

    /// The rows among `workflow_ids` that are public, as outcomes that say a
    /// take-back of their plan claims left them so (`refused_stays_public`).
    /// Only rows the caller reads. It moves nothing.
    ///
    /// # Errors
    /// Returns `DbError` if the query fails.
    pub async fn rows_still_public(
        conn: &mut PgConnection,
        viewer: &Viewer,
        workflow_ids: &[Uuid],
    ) -> Result<Vec<WorkflowRowOutcome>, DbError> {
        let sql = viewer.splice(
            "SELECT w.id, w.canonical_name::text, w.generation::integer, \
                    'refused_stays_public'::text, ARRAY[]::uuid[], 0::bigint, 0::bigint, \
                    ARRAY[]::uuid[], false \
               FROM workflows w \
              WHERE w.id = ANY($1) AND w.visibility = 'public' /* {VISIBILITY:w} */ \
              ORDER BY 2, 3, 1",
            2,
        );
        let mut q = sqlx::query_as::<_, Row>(&sql).bind(workflow_ids);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(outcomes(q.fetch_all(&mut *conn).await?))
    }

    /// Fill in, on the rows of `rows` that moved, the outcome reports of
    /// others that moved with them
    /// ([`WorkflowRowOutcome::reports_by_others`]). Call it after the move, on
    /// its transaction: it reads where the reports are now.
    ///
    /// # Errors
    /// Returns `DbError` if the query fails.
    pub async fn name_reports_by_others(
        conn: &mut PgConnection,
        viewer: &Viewer,
        rows: &mut [WorkflowRowOutcome],
    ) -> Result<(), DbError> {
        let moved: Vec<Uuid> = rows
            .iter()
            .filter(|r| r.moved() && r.records_moved > 0)
            .map(|r| r.workflow_id)
            .collect();
        if moved.is_empty() {
            return Ok(());
        }
        let sql = viewer.splice(
            "SELECT x.workflow_id, x.id, x.reporter_id, x.of_them \
               FROM (SELECT r.workflow_id, r.id, r.reporter_id, \
                            count(*) OVER (PARTITION BY r.workflow_id) AS of_them, \
                            row_number() OVER (PARTITION BY r.workflow_id \
                                               ORDER BY r.created_at, r.id) AS nth \
                       FROM workflow_outcome_reports r \
                      WHERE r.workflow_id = ANY($1) AND NOT r.reporter_owned \
                        AND ($2::uuid IS NULL OR r.reporter_id IS DISTINCT FROM $2) \
                            /* {VISIBILITY:r} */) x \
              WHERE x.nth <= $3 \
              ORDER BY x.workflow_id, x.nth",
            4,
        );
        let mut q = sqlx::query_as::<_, (Uuid, Uuid, Option<Uuid>, i64)>(&sql)
            .bind(&moved)
            .bind(viewer.principal())
            .bind(MAX_REPORTS_NAMED);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        for (workflow_id, report_id, reporter_id, of_them) in q.fetch_all(&mut *conn).await? {
            if let Some(row) = rows.iter_mut().find(|r| r.workflow_id == workflow_id) {
                row.reports_by_others = of_them;
                row.reports_by_others_named.push(ReportByAnother {
                    report_id,
                    reporter_id,
                });
            }
        }
        Ok(())
    }

    /// Take back the caller's own [`Self::share_rows_conn`]: the rows go home
    /// once every private claim of their plan is
    /// (`epigraph_return_workflow_rows`).
    ///
    /// # Errors
    /// As [`Self::share_rows_conn`].
    pub async fn return_rows_conn(
        conn: &mut PgConnection,
        workflow_ids: &[Uuid],
        reason: &str,
    ) -> Result<Vec<WorkflowRowOutcome>, DbError> {
        let rows = sqlx::query_as::<_, Row>(
            "SELECT workflow_id, canonical_name, generation, outcome, claims_behind, \
                    records_moved, records_since, records_since_ids, parts_unread \
               FROM public.epigraph_return_workflow_rows($1, $2)",
        )
        .bind(workflow_ids)
        .bind(reason)
        .fetch_all(&mut *conn)
        .await
        .map_err(map_vis_error)?;
        Ok(outcomes(rows))
    }
}
