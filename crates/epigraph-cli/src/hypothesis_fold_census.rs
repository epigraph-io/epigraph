//! The read-only census behind the `hypothesis_fold_census` binary (backlog
//! 4146768d): which hypotheses' belief is NOT one fold on their status frame
//! today, measured before any recompute or row move.
//!
//! A hypothesis's status frame is `research_validity` once
//! `properties.hypothesis_status` is `promoted` and `hypothesis_assessment`
//! otherwise ([`epigraph_engine::promotion::status_belief_frame`]). Before
//! migration 422 its belief was split, and this census counts each split, per
//! current hypothesis claim:
//!
//! 1. **`binary_truth_inputs`**: live BBAs on `binary_truth` (an edge factor
//!    or a DS evidence row filed before the edge wire learned the hypothesis
//!    frame). Status and promotion never read them.
//! 2. **`stranded_after_promotion`**: a PROMOTED hypothesis that still holds
//!    rows (live or retracted) on `hypothesis_assessment`: the rows the old
//!    promotion left behind when it copied only the latest one.
//! 3. **`promote_collisions`**: rows on `hypothesis_assessment` that the
//!    promotion's move (`epigraph_promote_hypothesis_bbas`) would refuse
//!    (BPB04) because a row under the same key already sits on
//!    `research_validity`. Each is an operator decision: which row stays.
//! 4. **`cache_off_status_frame`**: the claims cache (`claims.belief_frame_id`,
//!    what an unframed `get_belief` reads) records another frame than the status
//!    frame, or none.
//! 5. **`status_read_diverges`**: the old status read (the masses of the
//!    LATEST live row on the status frame) differs from the fold of every row on
//!    it by more than [`BELIEF_EPS`]: the hypotheses whose reported status
//!    moves when the fixed binary is deployed.
//!
//! Every read runs in ONE `REPEATABLE READ READ ONLY` transaction
//! ([`epigraph_engine::supersede_delta::begin_read_only`]), rolled back at the
//! end; the report records `transaction_read_only` as read inside it. The fold
//! is the engine's preview (no write), so nothing here can write. Repairs are
//! the operator's: a recompute of the cache, a move of stranded rows by the
//! definer, a decision per collision.

use std::io::Write;

use serde::Serialize;
use uuid::Uuid;

use epigraph_db::visibility::Viewer;
use epigraph_engine::promotion::{
    status_belief_frame, HYPOTHESIS_ASSESSMENT_FRAME, RESEARCH_VALIDITY_FRAME,
};

/// Default rows per keyset page.
pub const DEFAULT_PAGE: i64 = 500;

/// Largest accepted page.
pub const MAX_PAGE: i64 = 10_000;

/// Tolerance of the last-row versus fold comparison.
pub const BELIEF_EPS: f64 = 1e-9;

/// How the census runs.
#[derive(Debug, Clone)]
pub struct Options {
    /// Rows per keyset page (1..=[`MAX_PAGE`]).
    pub page_size: i64,
    /// Stop after this many hypotheses.
    pub limit: Option<u64>,
    /// How many ids each category lists in the report.
    pub sample: usize,
    /// `SET LOCAL statement_timeout` inside the transaction, in milliseconds.
    pub statement_timeout_ms: Option<u64>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            page_size: DEFAULT_PAGE,
            limit: None,
            sample: 10,
            statement_timeout_ms: None,
        }
    }
}

/// One JSONL line: a hypothesis in at least one category.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Finding {
    pub claim_id: Uuid,
    pub hypothesis_status: Option<String>,
    /// The status frame's name.
    pub status_frame: &'static str,
    pub binary_truth_live_rows: i64,
    /// Rows left on `hypothesis_assessment` by a promotion (0 unless promoted).
    pub stranded_rows: i64,
    pub promote_collisions: i64,
    pub cache_frame_id: Option<Uuid>,
    pub cache_off_status_frame: bool,
    /// Bel(supported) of the latest live row on the status frame.
    pub last_row_belief: Option<f64>,
    /// Bel(supported) of the fold of every row on the status frame.
    pub fold_belief: Option<f64>,
    pub status_read_diverges: bool,
}

/// A category's count and its first `sample` ids.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Category {
    pub count: u64,
    pub sample: Vec<Uuid>,
}

impl Category {
    fn add(&mut self, id: Uuid, sample: usize) {
        self.count += 1;
        if self.sample.len() < sample {
            self.sample.push(id);
        }
    }
}

/// The census's summary.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Report {
    /// `current_setting('transaction_read_only')`, read inside the census's
    /// transaction: `true` is the proof that nothing could be written.
    pub transaction_read_only: bool,
    pub transaction_isolation: String,
    pub hypotheses_scanned: u64,
    pub complete: bool,
    pub binary_truth_inputs: Category,
    pub stranded_after_promotion: Category,
    pub promote_collisions: Category,
    pub cache_off_status_frame: Category,
    pub status_read_diverges: Category,
}

/// Run the census in one read-only transaction on `conn` (a connection whose
/// row security `viewer` may bypass), writing one JSON line per hypothesis in
/// any category to `sink`.
///
/// # Errors
/// A database error, a sink write error, or a refused option.
pub async fn run_read_only(
    conn: &mut sqlx::PgConnection,
    viewer: &Viewer,
    opts: &Options,
    sink: &mut dyn Write,
) -> Result<Report, String> {
    if !(1..=MAX_PAGE).contains(&opts.page_size) {
        return Err(format!("page size must be between 1 and {MAX_PAGE}"));
    }
    let mut tx = epigraph_engine::supersede_delta::begin_read_only(conn)
        .await
        .map_err(|e| format!("begin the read-only transaction: {e}"))?;
    let report = census(&mut tx, viewer, opts, sink).await;
    tx.rollback()
        .await
        .map_err(|e| format!("end the read-only transaction: {e}"))?;
    report
}

async fn frame_id(conn: &mut sqlx::PgConnection, name: &str) -> Result<Option<Uuid>, String> {
    sqlx::query_scalar("SELECT id FROM frames WHERE name = $1")
        .bind(name)
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| format!("frame {name}: {e}"))
}

/// The next page of current hypothesis claims after `after`.
async fn hypothesis_page(
    conn: &mut sqlx::PgConnection,
    after: Uuid,
    page: i64,
) -> Result<Vec<(Uuid, Option<String>, Option<Uuid>)>, String> {
    sqlx::query_as(
        "SELECT c.id, c.properties->>'hypothesis_status', c.belief_frame_id \
           FROM claims c \
          WHERE c.is_current \
            AND c.properties ? 'hypothesis_status' \
            AND c.id > $1 \
          ORDER BY c.id \
          LIMIT $2",
    )
    .bind(after)
    .bind(page)
    .fetch_all(&mut *conn)
    .await
    .map_err(|e| format!("hypothesis page: {e}"))
}

/// Rows of `claim` on `hyp` that 422's move would refuse (BPB04): the
/// definer's own predicate (267's key, or 372's one live unslotted view).
const COLLISIONS_SQL: &str = "\
SELECT count(*) FROM mass_functions s \
 WHERE s.claim_id = $1 AND s.frame_id = $2 \
   AND EXISTS ( \
       SELECT 1 FROM mass_functions t \
        WHERE t.claim_id = $1 AND t.frame_id = $3 \
          AND t.source_agent_id IS NOT DISTINCT FROM s.source_agent_id \
          AND t.perspective_id IS NOT DISTINCT FROM s.perspective_id \
          AND ((t.slot_kind IS NOT DISTINCT FROM s.slot_kind \
                AND t.slot_id IS NOT DISTINCT FROM s.slot_id) \
               OR (s.retracted_at IS NULL AND t.retracted_at IS NULL \
                   AND s.source_agent_id IS NOT NULL AND s.perspective_id IS NULL \
                   AND (s.slot_kind IS NULL OR s.slot_kind = 'dedup_moved') \
                   AND (t.slot_kind IS NULL OR t.slot_kind = 'dedup_moved'))))";

async fn count(
    conn: &mut sqlx::PgConnection,
    sql: &str,
    claim: Uuid,
    frame: Option<Uuid>,
) -> Result<i64, String> {
    let Some(frame) = frame else { return Ok(0) };
    sqlx::query_scalar(sql)
        .bind(claim)
        .bind(frame)
        .fetch_one(&mut *conn)
        .await
        .map_err(|e| format!("count ({claim}): {e}"))
}

/// Bel(supported) of the latest live row on `frame`: what the status route
/// reported before 422 (`masses["0"]`, hypothesis 0 = supported).
async fn last_row_belief(
    conn: &mut sqlx::PgConnection,
    claim: Uuid,
    frame: Uuid,
) -> Result<Option<f64>, String> {
    let masses: Option<serde_json::Value> = sqlx::query_scalar(
        "SELECT masses FROM mass_functions \
          WHERE claim_id = $1 AND frame_id = $2 AND retracted_at IS NULL \
          ORDER BY created_at DESC, id DESC LIMIT 1",
    )
    .bind(claim)
    .bind(frame)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| format!("latest row ({claim}): {e}"))?;
    Ok(masses.map(|m| {
        m.get("0")
            .and_then(serde_json::Value::as_f64)
            .unwrap_or(0.0)
    }))
}

/// Remaining room under `limit` after `done` rows, capped at `page`.
fn room(limit: Option<u64>, done: u64, page: i64) -> i64 {
    match limit {
        Some(l) => i64::try_from(l.saturating_sub(done))
            .unwrap_or(i64::MAX)
            .min(page),
        None => page,
    }
}

async fn census(
    conn: &mut sqlx::PgConnection,
    viewer: &Viewer,
    opts: &Options,
    sink: &mut dyn Write,
) -> Result<Report, String> {
    if let Some(ms) = opts.statement_timeout_ms {
        sqlx::query(&format!("SET LOCAL statement_timeout = {ms}"))
            .execute(&mut *conn)
            .await
            .map_err(|e| format!("set the statement timeout: {e}"))?;
    }
    let (read_only, isolation): (String, String) = sqlx::query_as(
        "SELECT current_setting('transaction_read_only'), \
                current_setting('transaction_isolation')",
    )
    .fetch_one(&mut *conn)
    .await
    .map_err(|e| format!("read the transaction mode: {e}"))?;
    let mut report = Report {
        transaction_read_only: read_only == "on",
        transaction_isolation: isolation,
        ..Report::default()
    };
    let hyp = frame_id(conn, HYPOTHESIS_ASSESSMENT_FRAME).await?;
    let rv = frame_id(conn, RESEARCH_VALIDITY_FRAME).await?;
    let bt = frame_id(conn, "binary_truth").await?;

    let mut after = Uuid::nil();
    loop {
        let want = room(opts.limit, report.hypotheses_scanned, opts.page_size);
        if want == 0 {
            report.complete = hypothesis_page(conn, after, 1).await?.is_empty();
            break;
        }
        let page = hypothesis_page(conn, after, want).await?;
        let Some(&(last, _, _)) = page.last() else {
            report.complete = true;
            break;
        };
        for (id, status, cache_frame) in page {
            report.hypotheses_scanned += 1;
            let finding = census_one(conn, viewer, id, status, cache_frame, hyp, rv, bt).await?;
            let Some(finding) = finding else { continue };
            let s = opts.sample;
            if finding.binary_truth_live_rows > 0 {
                report.binary_truth_inputs.add(id, s);
            }
            if finding.stranded_rows > 0 {
                report.stranded_after_promotion.add(id, s);
            }
            if finding.promote_collisions > 0 {
                report.promote_collisions.add(id, s);
            }
            if finding.cache_off_status_frame {
                report.cache_off_status_frame.add(id, s);
            }
            if finding.status_read_diverges {
                report.status_read_diverges.add(id, s);
            }
            serde_json::to_writer(&mut *sink, &finding)
                .map_err(|e| format!("write a finding: {e}"))?;
            sink.write_all(b"\n")
                .map_err(|e| format!("write a finding: {e}"))?;
        }
        after = last;
    }
    sink.flush()
        .map_err(|e| format!("flush the findings: {e}"))?;
    Ok(report)
}

/// One hypothesis: its finding when it falls in any category.
#[allow(clippy::too_many_arguments)]
async fn census_one(
    conn: &mut sqlx::PgConnection,
    viewer: &Viewer,
    id: Uuid,
    status: Option<String>,
    cache_frame: Option<Uuid>,
    hyp: Option<Uuid>,
    rv: Option<Uuid>,
    bt: Option<Uuid>,
) -> Result<Option<Finding>, String> {
    let status_name = status_belief_frame(status.as_deref());
    let promoted = status_name == RESEARCH_VALIDITY_FRAME;
    let status_fid = if promoted { rv } else { hyp };

    let binary_truth_live_rows = count(
        conn,
        "SELECT count(*) FROM mass_functions \
          WHERE claim_id = $1 AND frame_id = $2 AND retracted_at IS NULL",
        id,
        bt,
    )
    .await?;
    let stranded_rows = if promoted {
        count(
            conn,
            "SELECT count(*) FROM mass_functions WHERE claim_id = $1 AND frame_id = $2",
            id,
            hyp,
        )
        .await?
    } else {
        0
    };
    let promote_collisions = match (hyp, rv) {
        (Some(h), Some(r)) => sqlx::query_scalar(COLLISIONS_SQL)
            .bind(id)
            .bind(h)
            .bind(r)
            .fetch_one(&mut *conn)
            .await
            .map_err(|e| format!("collisions ({id}): {e}"))?,
        _ => 0,
    };
    let (last_row, fold) = match status_fid {
        Some(f) => {
            let last = last_row_belief(conn, id, f).await?;
            let fold =
                epigraph_engine::edge_factor::preview_claim_belief_on_frame(conn, viewer, id, f)
                    .await
                    .map_err(|e| format!("fold ({id}): {e}"))?
                    .map(|p| p.belief);
            (last, fold)
        }
        None => (None, None),
    };
    let status_read_diverges = match (last_row, fold) {
        (Some(a), Some(b)) => (a - b).abs() > BELIEF_EPS,
        (Some(a), None) => a.abs() > BELIEF_EPS,
        (None, Some(b)) => b.abs() > BELIEF_EPS,
        (None, None) => false,
    };
    // A hypothesis with no input at all has nothing to cache; only a cache
    // recorded on another frame, or an input with no recorded cache frame,
    // is off its status frame.
    let has_input: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM mass_functions WHERE claim_id = $1)")
            .bind(id)
            .fetch_one(&mut *conn)
            .await
            .map_err(|e| format!("inputs ({id}): {e}"))?;
    let cache_off_status_frame = has_input && (status_fid.is_none() || cache_frame != status_fid);

    let any = binary_truth_live_rows > 0
        || stranded_rows > 0
        || promote_collisions > 0
        || cache_off_status_frame
        || status_read_diverges;
    Ok(any.then_some(Finding {
        claim_id: id,
        hypothesis_status: status,
        status_frame: status_name,
        binary_truth_live_rows,
        stranded_rows,
        promote_collisions,
        cache_frame_id: cache_frame,
        cache_off_status_frame,
        last_row_belief: last_row,
        fold_belief: fold,
        status_read_diverges,
    }))
}
