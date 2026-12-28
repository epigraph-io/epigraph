//! Corpus cardinality reads for `system_stats` (MCP) — viewer-scoped.
//!
//! # Why this module exists
//!
//! `crates/epigraph-mcp/src/tools/batch.rs::system_stats` took a `&Viewer` and
//! spent it on exactly one call (`TripleRepository::index_counts`) while issuing
//! eight raw `SELECT COUNT(*)` statements against `claims`, `evidence`, `edges`,
//! `agents`, `frames` and `challenges` directly from the tool. That is two
//! defects at once: inline SQL in `crates/epigraph-mcp/src/tools/` (CLAUDE.md
//! forbids it) and a viewer parameter that the compiler could not tell was being
//! ignored. A non-member learned the exact global corpus size.
//!
//! The counts move here and split into two functions on the one axis that
//! matters — whether the underlying table carries the migration-062 tenancy
//! columns:
//!
//! * [`CorpusStatsRepository::tenant_counts`] covers `claims`, `evidence`,
//!   `edges`, `frames` and `challenges`, all of which are in 062's `tier_a`
//!   array and therefore have `visibility` / `owner_group_id`. Every subselect
//!   carries a marker and the whole statement is spliced, so all of them read
//!   the same `$1` group array.
//! * [`CorpusStatsRepository::agent_count`] covers `agents`, which is **not**
//!   in `tier_a` — 062 gives it `profile_visibility` and `default_group_id`
//!   instead, and there is no `owner_group_id` to filter on. It is exempt, with
//!   the reason at the function, and is named in `visibility_lint.rs`'s
//!   `EXPECTED_EXEMPTIONS`.
//!
//! # A note on what these numbers now mean
//!
//! `tenant_counts` is a real behaviour change for every `system_stats` caller:
//! the headline numbers become "rows this viewer can read", not "rows that
//! exist". That is the point — the previous value was a membership oracle over
//! the whole corpus. Migration 062 defaults `visibility` to `'public'` and
//! backfills nothing, so until PR-12's backfill runs the two are numerically
//! identical on a production corpus; the change is latent, and it bites exactly
//! when the first `visibility='group'` row is written.
//!
//! The assertion is load-bearing today rather than in six months because
//! `epigraph-mcp/tests/tenant_isolation_mcp.rs` seeds `visibility='group'`
//! rows explicitly (`fixture::seed_group_claim`) and asserts both directions:
//! `system_stats_hides_a_group_private_claim_from_a_stranger`,
//! `system_stats_shows_the_owner_its_own_group_private_claim`,
//! `system_stats_counts_a_public_claim_for_both_tenants`, and — for the
//! `detailed` branch's second spliced statement —
//! `system_stats_detailed_counts_narrow_for_a_stranger_and_widen_for_the_owner`.
//! (An earlier revision of this note cited `tests/system_stats_tenancy.rs`,
//! which does not exist in this tree. A doc reference that resolves to nothing
//! is the same defect class as an untested acceptance line.)

use sqlx::PgPool;

use crate::errors::DbError;
use crate::visibility::Viewer;

/// The viewer-visible cardinalities `system_stats` reports.
///
/// Claims and edges that wait for review or were rejected (migration 417) are
/// in none of the claim and edge counts.
///
/// `workflow_claims`, `challenges` and `embedded_claims` are only populated on
/// the `detailed` path; the caller decides, and pays for, the extra subselects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CorpusCounts {
    pub claims: i64,
    pub evidence: i64,
    pub edges: i64,
    pub frames: i64,
    /// `None` when `detailed` was false.
    pub workflow_claims: Option<i64>,
    /// `None` when `detailed` was false.
    pub challenges: Option<i64>,
    /// `None` when `detailed` was false.
    pub embedded_claims: Option<i64>,
    /// Readable claims carrying a signature (`claims.signature IS NOT NULL`,
    /// backlog 953d5707), whoever signed them. Like `edges_signed`, an upper
    /// bound on verifiable claims: presence is counted, not verified. `None`
    /// when `detailed` was false.
    pub signed_claims: Option<i64>,
    /// Readable claims with no signature. Counted in the same scan as
    /// `claims`, so `signed_claims + unsigned_claims == claims` exactly.
    /// `None` when `detailed` was false.
    pub unsigned_claims: Option<i64>,
}

/// Which claims the cross-source sweep takes as seeds, as a condition on
/// `claims`: current, committed, embedded, and not structural. `$1` is
/// [`STRUCTURAL_LEVELS`](crate::repos::match_candidate::STRUCTURAL_LEVELS).
/// The default sweep (`select_due_seeds` in `epigraph-cli`) and
/// [`CorpusStatsRepository::cross_source_sweep_status_conn`] both build on it,
/// so a rule belongs here and not in either query.
pub const CROSS_SOURCE_SEED_RULE: &str = "COALESCE(is_current, true) \
     AND candidate_state = 'committed' \
     AND embedding IS NOT NULL \
     AND NOT (COALESCE(btrim(properties->>'level'), '') = ANY($1::text[]))";

/// How far the cross-source sweep has got through the claims a viewer reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CrossSourceSweepStatus {
    /// The newest `claims.last_match_scan_at` among readable claims: when the
    /// sweep last stamped one of them. `None` when it has stamped none. A pass
    /// that stamps nothing (no claim due, or every pair unanswered) does not
    /// move it, so this is not the time of the last run.
    pub last_scan_at: Option<chrono::DateTime<chrono::Utc>>,
    /// Readable claims the sweep takes as seeds and has never stamped.
    pub never_scanned: i64,
}

pub struct CorpusStatsRepository;

impl CorpusStatsRepository {
    /// Viewer-scoped cardinalities for the five tenancy-bearing tables
    /// `system_stats` reports (plus the three `detailed` extras).
    ///
    /// One round trip. Every subselect aliases its table and carries a
    /// `/* {VISIBILITY:<alias>} */` marker, so `splice` renders the same `$1`
    /// group-array bind into all of them — the multi-marker/one-bind property
    /// `Viewer::splice` documents and asserts.
    ///
    /// # Errors
    ///
    /// Returns [`DbError`] if the query fails.
    pub async fn tenant_counts(
        pool: &PgPool,
        viewer: &Viewer,
        detailed: bool,
    ) -> Result<CorpusCounts, DbError> {
        let mut conn = pool.acquire().await?;
        Self::tenant_counts_conn(&mut conn, viewer, detailed).await
    }

    /// [`Self::tenant_counts`] on a caller-supplied connection.
    ///
    /// The `&PgPool` form cannot serve a converted HTTP handler: that handler
    /// holds a [`crate::ScopedRead`] carrying the viewer's tenancy GUCs, and
    /// reaching past it to the raw pool makes the RLS policy and the in-query
    /// predicate disagree — which hides rows from their own owners with no
    /// error. On the `detailed` path this runs two statements, so they must
    /// share one connection to report one corpus.
    ///
    /// # Errors
    ///
    /// Returns [`DbError`] if either query fails.
    pub async fn tenant_counts_conn(
        conn: &mut sqlx::PgConnection,
        viewer: &Viewer,
        detailed: bool,
    ) -> Result<CorpusCounts, DbError> {
        // `WHERE true` gives every marker a preceding predicate to append
        // ` AND (...)` to; `predicate_fragment` deliberately starts with AND.
        //
        // The claim count and its signed share come from ONE scan of `claims`
        // (the derived table `cs`), so the signing metric costs no extra scan
        // and `claims = signed + unsigned` holds within one response.
        let base = r"
            SELECT
              cs.total                               AS claims,
              cs.signed                              AS signed_claims,
              (SELECT COUNT(*) FROM evidence ev
                 WHERE true /* {VISIBILITY:ev} */)   AS evidence,
              (SELECT COUNT(*) FROM edges eg
                 WHERE eg.candidate_state = 'committed' /* {EDGE_VISIBILITY:eg} */) AS edges,
              (SELECT COUNT(*) FROM frames f
                 WHERE true /* {VISIBILITY:f} */)    AS frames
            FROM (SELECT COUNT(*) AS total,
                         COUNT(*) FILTER (WHERE c.signature IS NOT NULL) AS signed
                    FROM claims c
                   WHERE c.candidate_state = 'committed' /* {VISIBILITY:c} */) cs
        ";
        let sql = viewer.splice(base, 1);
        let mut q = sqlx::query_as::<_, (i64, i64, i64, i64, i64)>(&sql);
        // Guarded, not `unwrap_or(&[])`. `render_predicate` emits nothing at
        // all for a `Bypass` viewer, so an unconditional bind sends one more
        // parameter than the rendered statement references and Postgres
        // rejects the statement on arity. Unreachable today (every caller's
        // viewer comes from `request_viewer`), but this is the form the other
        // 165 sites in the repo layer use and there is no reason for a new one
        // to differ.
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let (claims, signed, evidence, edges, frames) = q.fetch_one(&mut *conn).await?;

        let mut out = CorpusCounts {
            claims,
            evidence,
            edges,
            frames,
            workflow_claims: None,
            challenges: None,
            embedded_claims: None,
            signed_claims: None,
            unsigned_claims: None,
        };

        if detailed {
            let detail_base = r"
                SELECT
                  (SELECT COUNT(*) FROM claims c
                     WHERE 'workflow' = ANY(c.labels)
                       AND c.candidate_state = 'committed' /* {VISIBILITY:c} */)   AS workflow_claims,
                  (SELECT COUNT(*) FROM challenges ch
                     WHERE true /* {VISIBILITY:ch} */
                       AND EXISTS (SELECT 1 FROM claims chc
                                    WHERE chc.id = ch.claim_id /* {VISIBILITY:chc} */))
                                                                              AS challenges,
                  (SELECT COUNT(*) FROM claims c2
                     WHERE c2.embedding IS NOT NULL
                       AND c2.candidate_state = 'committed' /* {VISIBILITY:c2} */)    AS embedded_claims
            ";
            let detail_sql = viewer.splice(detail_base, 1);
            let mut dq = sqlx::query_as::<_, (i64, i64, i64)>(&detail_sql);
            if let Some(g) = viewer.group_bind() {
                dq = dq.bind(g);
            }
            let (workflow_claims, challenges, embedded_claims) = dq.fetch_one(&mut *conn).await?;
            out.workflow_claims = Some(workflow_claims);
            out.challenges = Some(challenges);
            out.embedded_claims = Some(embedded_claims);
            out.signed_claims = Some(signed);
            out.unsigned_claims = Some(claims - signed);
        }

        Ok(out)
    }

    /// Viewer-scoped progress of the cross-source sweep.
    ///
    /// `never_scanned` counts only claims the sweep can take
    /// ([`CROSS_SOURCE_SEED_RULE`]). A claim outside that rule is never
    /// stamped, so counting it would keep the number above zero for good.
    ///
    /// Separate from [`Self::tenant_counts_conn`], which `GET /api/v1/stats`
    /// also runs, so that only a caller reporting the sweep pays for the scan.
    ///
    /// # Errors
    ///
    /// Returns [`DbError`] if the query fails.
    pub async fn cross_source_sweep_status_conn(
        conn: &mut sqlx::PgConnection,
        viewer: &Viewer,
    ) -> Result<CrossSourceSweepStatus, DbError> {
        let sql = viewer.splice(
            &format!(
                r"
            SELECT MAX(c.last_match_scan_at),
                   COUNT(*) FILTER (
                     WHERE c.last_match_scan_at IS NULL AND {CROSS_SOURCE_SEED_RULE})
              FROM claims c
             WHERE true /* {{VISIBILITY:c}} */
            "
            ),
            2,
        );
        let mut q = sqlx::query_as::<_, (Option<chrono::DateTime<chrono::Utc>>, i64)>(&sql)
            .bind(&crate::repos::match_candidate::STRUCTURAL_LEVELS[..]);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let (last_scan_at, never_scanned) = q.fetch_one(conn).await?;
        Ok(CrossSourceSweepStatus {
            last_scan_at,
            never_scanned,
        })
    }

    /// Registered-principal cardinality.
    ///
    /// # Errors
    ///
    /// Returns [`DbError`] if the query fails.
    pub async fn agent_count<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        _viewer: &Viewer,
    ) -> Result<i64, DbError> {
        let count: (i64,) = sqlx::query_as(
            "-- VISIBILITY-EXEMPT: `agents` is not in migration 062's tier_a array and
             -- has no owner_group_id to filter on — 062 gives it profile_visibility
             -- and default_group_id instead. One scalar leaves this function and no
             -- row content does; it is the principal-directory cardinality, the same
             -- category as triple.rs::index_counts. Since migration 405 a group's
             -- author node (scope_group_id) is hidden by agents_identity from
             -- non-members, and the callers pass their stamped connection, so
             -- this counts the agents the caller may read. Revisit if this count
             -- is ever exposed per-agent.
             SELECT COUNT(*) FROM agents",
        )
        .fetch_one(executor)
        .await?;
        Ok(count.0)
    }

    /// Today's undeclared-tenancy-write counts, per table.
    ///
    /// Feeds `epigraph-api`'s `epigraph_tenancy_undeclared_writes` Prometheus
    /// gauge — the instrument plan §9.2's week-11b gate reads before migration
    /// 074 turns migration 070 arm (a)'s warning into a hard `23502`.
    ///
    /// # This function takes no `Viewer`, deliberately
    ///
    /// `tenancy_undeclared_writes` (migration 062) holds `(table_name, day, n,
    /// last_seen)` — an operational counter of *how many* writes arrived
    /// undeclared. It carries no claim content, no ids, and no
    /// `owner_group_id`; it is not in 062's `tier_a` array and has no column a
    /// visibility predicate could filter on. So this is **not** a read that
    /// takes a `Viewer` and ignores it, and it needs no `-- VISIBILITY-EXEMPT:`
    /// marker: `visibility_lint.rs` scans functions whose parameters mention
    /// `Viewer`, and adding an unnecessary exemption would redden
    /// `EXPECTED_EXEMPTIONS`, which is an exact set.
    ///
    /// Restricted to `current_date` because the gate is "flat at zero for 24 h",
    /// not "has never been non-zero" — a historical row from before the write
    /// paths were fixed must not hold the gauge above zero forever.
    ///
    /// # Errors
    ///
    /// Returns [`DbError`] if the query fails.
    pub async fn undeclared_writes_today(pool: &PgPool) -> Result<Vec<(String, i64)>, DbError> {
        let rows: Vec<(String, i64)> = sqlx::query_as(
            "SELECT table_name, n FROM tenancy_undeclared_writes
              WHERE day = current_date
              ORDER BY table_name",
        )
        .fetch_all(pool)
        .await?;
        Ok(rows)
    }
}
