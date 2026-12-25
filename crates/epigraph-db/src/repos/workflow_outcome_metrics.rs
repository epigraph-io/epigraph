//! Reads over the per-run metrics hierarchical outcome reports carry
//! (migration 418, backlog 4a338576): a per-`run_label` roll-up for
//! `get_workflow_executions`, and one cohort's recent runs for
//! `compare_workflow_cohorts`.
//!
//! Both read `workflow_outcome_reports` only (never `behavioral_executions`,
//! which carries no report-level metrics) and write nothing.
//!
//! # Tenancy
//!
//! Every statement filters the report rows by `viewer` (`{VISIBILITY:r}`) and
//! requires the workflow itself to be one `viewer` reads (`{VISIBILITY:w}`),
//! so a hidden workflow answers exactly like an unknown id: no labels, no
//! runs. Run them on `viewer`'s STAMPED connection; row security on the
//! table (migration 363) is the second fence.

use std::collections::BTreeMap;

use tracing::instrument;
use uuid::Uuid;

use crate::errors::DbError;
use crate::repos::workflow::WorkflowRepository;

/// At most this many run labels are summarised, the most-run first.
pub const RUN_LABEL_SUMMARY_MAX_LABELS: i64 = 50;

/// The distribution of one metric over one run label's reports.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct MetricDistribution {
    /// Reports of the label that carried this metric.
    pub n: i64,
    pub mean: f64,
    pub p50: f64,
    pub p90: f64,
    /// The metric's total over the label's reports that carried it
    /// (successful or not) divided by ALL the label's successful runs: what
    /// one success cost. Understates the cost when some runs did not report
    /// the metric (compare `n` with the label's `runs`). `None` when the
    /// label has no successful run.
    pub per_successful_run: Option<f64>,
}

/// One run label's reports over the window.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct RunLabelSummary {
    /// `None` for reports that carried no label.
    pub run_label: Option<String>,
    pub runs: i64,
    pub successes: i64,
    pub success_rate: f64,
    /// Reports that count toward promotion (migration 363): the plan
    /// tenant's own runs, not an outsider's.
    pub counted_runs: i64,
    pub metrics: BTreeMap<String, MetricDistribution>,
}

/// One counted run of a cohort: whether it succeeded and the requested
/// metric's value, `None` when no metric was requested or the run did not
/// report it.
#[derive(Debug, Clone, Copy, PartialEq, sqlx::FromRow)]
pub struct CohortRunRow {
    pub success: bool,
    pub metric: Option<f64>,
}

#[derive(sqlx::FromRow)]
struct LabelRuns {
    run_label: Option<String>,
    runs: i64,
    successes: i64,
    counted_runs: i64,
}

#[derive(sqlx::FromRow)]
struct LabelMetric {
    run_label: Option<String>,
    key: String,
    n: i64,
    mean: f64,
    p50: f64,
    p90: f64,
    total: f64,
}

impl WorkflowRepository {
    /// Roll a workflow's hierarchical outcome reports of the last
    /// `window_days` days up by `run_label`: runs, successes, success rate,
    /// counted runs, and for each metric the reports carried its n, mean,
    /// p50, p90 and total per successful run. At most
    /// [`RUN_LABEL_SUMMARY_MAX_LABELS`] labels, the most-run first.
    ///
    /// Self-reported, like `success`: an advisory read, never a gate.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if a query fails.
    #[instrument(skip(executor, viewer))]
    pub async fn run_label_summary(
        executor: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        workflow_id: Uuid,
        window_days: i32,
    ) -> Result<Vec<RunLabelSummary>, DbError> {
        let sql = viewer.splice(
            r#"
            SELECT r.run_label,
                   COUNT(*)::bigint AS runs,
                   COUNT(*) FILTER (WHERE r.success)::bigint AS successes,
                   COUNT(*) FILTER (WHERE r.counts_for_promotion IS TRUE)::bigint AS counted_runs
            FROM workflow_outcome_reports r
            WHERE r.workflow_id = $1
              AND r.created_at >= now() - make_interval(days => $2)
              /* {VISIBILITY:r} */
              AND EXISTS (SELECT 1 FROM workflows w
                           WHERE w.id = $1 /* {VISIBILITY:w} */)
            GROUP BY r.run_label
            ORDER BY runs DESC, r.run_label NULLS LAST
            LIMIT $3
            "#,
            4,
        );
        let mut q = sqlx::query_as::<_, LabelRuns>(&sql)
            .bind(workflow_id)
            .bind(window_days)
            .bind(RUN_LABEL_SUMMARY_MAX_LABELS);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let labels = q.fetch_all(&mut *executor).await?;
        if labels.is_empty() {
            return Ok(Vec::new());
        }

        // 418's CHECK makes every member a non-negative number, so the
        // float8 cast cannot fail.
        let sql = viewer.splice(
            r#"
            SELECT r.run_label,
                   kv.key AS key,
                   COUNT(*)::bigint AS n,
                   AVG((kv.value)::float8) AS mean,
                   percentile_cont(0.5) WITHIN GROUP (ORDER BY (kv.value)::float8) AS p50,
                   percentile_cont(0.9) WITHIN GROUP (ORDER BY (kv.value)::float8) AS p90,
                   SUM((kv.value)::float8) AS total
            FROM workflow_outcome_reports r
            CROSS JOIN LATERAL jsonb_each(r.metrics) AS kv(key, value)
            WHERE r.workflow_id = $1
              AND r.metrics IS NOT NULL
              AND r.created_at >= now() - make_interval(days => $2)
              /* {VISIBILITY:r} */
              AND EXISTS (SELECT 1 FROM workflows w
                           WHERE w.id = $1 /* {VISIBILITY:w} */)
            GROUP BY r.run_label, kv.key
            "#,
            3,
        );
        let mut q = sqlx::query_as::<_, LabelMetric>(&sql)
            .bind(workflow_id)
            .bind(window_days);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let metrics = q.fetch_all(&mut *executor).await?;

        let mut out: Vec<RunLabelSummary> = labels
            .into_iter()
            .map(|l| RunLabelSummary {
                success_rate: if l.runs > 0 {
                    l.successes as f64 / l.runs as f64
                } else {
                    0.0
                },
                run_label: l.run_label,
                runs: l.runs,
                successes: l.successes,
                counted_runs: l.counted_runs,
                metrics: BTreeMap::new(),
            })
            .collect();
        for m in metrics {
            // A label outside the most-run 50 is not reported.
            if let Some(label) = out.iter_mut().find(|l| l.run_label == m.run_label) {
                let per_successful_run =
                    (label.successes > 0).then_some(m.total / label.successes as f64);
                label.metrics.insert(
                    m.key,
                    MetricDistribution {
                        n: m.n,
                        mean: m.mean,
                        p50: m.p50,
                        p90: m.p90,
                        per_successful_run,
                    },
                );
            }
        }
        Ok(out)
    }

    /// One cohort of a workflow: its `window` most recent reports labelled
    /// `run_label` that count toward promotion (migration 363), newest first,
    /// with `metric`'s value on each (`None` when not requested or not
    /// reported).
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the query fails.
    #[instrument(skip(executor, viewer))]
    pub async fn cohort_runs<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        workflow_id: Uuid,
        run_label: &str,
        metric: Option<&str>,
        window: i64,
    ) -> Result<Vec<CohortRunRow>, DbError> {
        let sql = viewer.splice(
            r#"
            SELECT r.success,
                   (r.metrics -> $3::text)::float8 AS metric
            FROM workflow_outcome_reports r
            WHERE r.workflow_id = $1
              AND r.run_label = $2
              AND r.counts_for_promotion IS TRUE
              /* {VISIBILITY:r} */
              AND EXISTS (SELECT 1 FROM workflows w
                           WHERE w.id = $1 /* {VISIBILITY:w} */)
            ORDER BY r.created_at DESC, r.id DESC
            LIMIT $4
            "#,
            5,
        );
        let mut q = sqlx::query_as::<_, CohortRunRow>(&sql)
            .bind(workflow_id)
            .bind(run_label)
            .bind(metric)
            .bind(window);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(executor).await?)
    }
}
