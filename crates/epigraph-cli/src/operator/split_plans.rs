//! `list-split-plans`: the workflows whose row, claims and `executes` edges do
//! not share one tenancy (backlog 159c1462). Read-only; it repairs nothing.
//!
//! A plan is written whole: the `workflows` row, the claims it creates and the
//! edges between them take one `(visibility, owner_group_id)`. Plans written
//! before the workflow default followed the claims default, or whose claims
//! were shared on their own (`share_claims_with_team` moves claims, not the
//! row), can be split between two groups, or between a group and public.
//!
//! # What is compared
//!
//! For each live workflow (`--include-retired` adds the retired ones), its
//! in-force `executes` edges and the claims they name, except operation atoms
//! (level 3), which are shared by text between workflows and keep the tenancy
//! of whoever wrote them first:
//!
//! * a claim whose pair differs from the row's. It is WIDER when the row is
//!   group-private and the claim is public;
//! * an edge whose pair differs from the row's although its claim's does not.
//!   (An edge into a claim that differs follows from that claim.)
//!
//! A difference in `visibility`, or between two groups of a private plan,
//! changes who can read the plan ([`Split::Readers`]). Between two PUBLIC
//! owners it changes only who may edit which part ([`Split::Owners`]).
//!
//! The listing names every split plan and each foreign tenancy in it. Which
//! group is the right one is the operator's decision; `reown-workflows` and
//! `regroup-claims` are the acts that move rows and claims.

use anyhow::Context;
use sqlx::{Connection, PgConnection};
use std::fmt;
use uuid::Uuid;

/// What a split changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Split {
    /// Some reader of one part cannot read another.
    Readers,
    /// Everything is public; the parts have different owner groups.
    Owners,
}

/// One split plan.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct SplitPlan {
    pub workflow_id: Uuid,
    pub canonical_name: String,
    pub generation: i32,
    pub visibility: String,
    pub owner_group_id: Uuid,
    /// The claims compared.
    pub claims: i64,
    /// Those whose pair differs from the row's.
    pub claims_apart: i64,
    /// Those that are public under a group-private row.
    pub claims_wider: i64,
    /// The `executes` edges that differ although their claim does not.
    pub edges_apart: i64,
    /// Whether any difference changes who can read.
    pub readers_differ: bool,
    /// Each foreign pair, as `visibility:owner`, sorted.
    pub foreign: Vec<String>,
}

impl SplitPlan {
    #[must_use]
    pub const fn split(&self) -> Split {
        if self.readers_differ {
            Split::Readers
        } else {
            Split::Owners
        }
    }
}

impl fmt::Display for SplitPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {} {:?} gen={} row={}:{} claims={} claims_apart={} claims_wider={} \
             edges_apart={} foreign=[{}]",
            match self.split() {
                Split::Readers => "READERS",
                Split::Owners => "OWNERS",
            },
            self.workflow_id,
            self.canonical_name,
            self.generation,
            self.visibility,
            self.owner_group_id,
            self.claims,
            self.claims_apart,
            self.claims_wider,
            self.edges_apart,
            self.foreign.join(", "),
        )
    }
}

/// Every split plan, those whose readers differ first. One read-only
/// transaction.
///
/// # Errors
/// A failed statement.
pub async fn list(
    conn: &mut PgConnection,
    include_retired: bool,
) -> anyhow::Result<Vec<SplitPlan>> {
    let mut tx = conn.begin().await?;
    sqlx::query("SET TRANSACTION READ ONLY")
        .execute(&mut *tx)
        .await?;
    let rows = sqlx::query_as(
        "WITH member AS ( \
             SELECT w.id, w.visibility::text AS wv, w.owner_group_id AS wo, \
                    c.visibility::text AS cv, c.owner_group_id AS co, \
                    e.visibility::text AS ev, e.owner_group_id AS eo, \
                    (c.visibility::text, c.owner_group_id) \
                        IS DISTINCT FROM (w.visibility::text, w.owner_group_id) AS claim_apart, \
                    (e.visibility::text, e.owner_group_id) \
                        IS DISTINCT FROM (w.visibility::text, w.owner_group_id) AS edge_differs \
               FROM public.workflows w \
               JOIN public.edges e ON e.source_id = w.id AND e.source_type = 'workflow' \
                    AND e.relationship = 'executes' AND e.target_type = 'claim' \
                    AND (e.valid_to IS NULL OR e.valid_to > now()) \
               JOIN public.claims c ON c.id = e.target_id \
              WHERE ($1 OR w.retired_at IS NULL) \
                AND c.properties ->> 'level' IS DISTINCT FROM '3'), \
         plan AS ( \
             SELECT id, count(*) AS claims, \
                    count(*) FILTER (WHERE claim_apart) AS claims_apart, \
                    count(*) FILTER (WHERE wv <> 'public' AND cv = 'public') AS claims_wider, \
                    count(*) FILTER (WHERE edge_differs AND NOT claim_apart) AS edges_apart, \
                    bool_or((claim_apart AND NOT (wv = 'public' AND cv = 'public')) \
                         OR (edge_differs AND NOT claim_apart \
                             AND NOT (wv = 'public' AND ev = 'public'))) AS readers_differ, \
                    array_agg(DISTINCT CASE WHEN claim_apart THEN cv || ':' || co::text \
                                            ELSE ev || ':' || eo::text END) \
                        FILTER (WHERE claim_apart OR edge_differs) AS foreign_pairs \
               FROM member GROUP BY id) \
         SELECT w.id AS workflow_id, w.canonical_name, w.generation, \
                w.visibility::text AS visibility, w.owner_group_id, p.claims, p.claims_apart, \
                p.claims_wider, p.edges_apart, p.readers_differ, p.foreign_pairs AS \"foreign\" \
           FROM plan p JOIN public.workflows w ON w.id = p.id \
          WHERE p.claims_apart > 0 OR p.edges_apart > 0 \
          ORDER BY p.readers_differ DESC, w.canonical_name, w.generation, w.id",
    )
    .bind(include_retired)
    .fetch_all(&mut *tx)
    .await
    .context("reading the split plans")?;
    tx.rollback().await?;
    Ok(rows)
}
