//! `batch_link_epistemic` — many `link_epistemic` edges in one call (backlog
//! 2ab4d695).
//!
//! Each row is a `link_epistemic` request and goes through the SAME steps
//! (`super::link_epistemic`): the static checks (`check_link_request`), the
//! viewer-checked endpoint reads, the compound-contradiction guard, the signed
//! idempotent upsert, the savepointed belief wire and the `edge.added` event,
//! all on ONE author-stamped transaction. What the batch adds:
//!
//! - **Validate first.** Every row is checked before anything is written:
//!   the static checks, a repeat of an earlier row (a symmetric relationship
//!   filed in both directions is one edge, so the second is a repeat), a
//!   `shifted_to` pair filed in both directions (migration 358 holds one per
//!   pair), a claim the caller cannot read, and a refused compound
//!   contradiction target.
//! - **Modes.** `per_edge` writes every valid row, each in its own SAVEPOINT,
//!   and reports the rest. `all_or_nothing` refuses the whole call when any
//!   row is invalid, and rolls everything back when any write fails.
//! - **dry_run** runs the whole batch on the transaction and rolls it back.
//! - **One recompute per target.** Each wire stores its BBA and defers the
//!   target's refold (`TargetRefold::Deferred`); the batch refolds each
//!   touched target once, after its last row. The fold reads every stored BBA
//!   of the target, so the cache equals the one N sequential calls leave. The
//!   one exception keeps that equality: a sequential call reads its source's
//!   cache as the earlier calls left it, so a row whose source is a target an
//!   earlier row wired has that source refolded first.
//! - **Rows are written in target-id order** ([`write_order`]), since every
//!   wire locks its target until the batch commits: two batches over the same
//!   targets take them in one order. The results are reported by input index.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet};

use rmcp::model::*;
use sqlx::Acquire as _;
use uuid::Uuid;

use crate::errors::{internal_error, internal_error_logged, invalid_params, McpError};
use crate::server::EpiGraphMcpFull;
use crate::tools::link_epistemic::{
    check_link_request, is_symmetric_link, read_target_belief, record_link_edge,
    screen_compound_target, upsert_link_edge, wire_link_belief, withhold_link_words, CheckedLink,
};
use crate::types::{
    BatchLinkEpistemicParams, BatchLinkEpistemicResponse, BatchLinkEpistemicRow,
    BatchLinkEpistemicTarget, BatchLinkEpistemicTotals, BatchLinkMode,
};

use epigraph_core::ClaimId;
use epigraph_db::{ClaimRepository, EdgeRepository};
use epigraph_engine::contradiction_guard::PartialContradictionRisk;
use epigraph_engine::edge_factor::{refold_target_after_edge_wires, TargetRefold};

/// The most edges one call may carry.
pub const MAX_BATCH_LINKS: usize = 1000;

const TOOL: &str = "batch_link_epistemic";

fn success_json(value: &impl serde::Serialize) -> Result<CallToolResult, McpError> {
    Ok(CallToolResult::success(vec![ContentBlock::text(
        serde_json::to_string_pretty(value).map_err(internal_error)?,
    )]))
}

fn row(index: usize, status: &'static str) -> BatchLinkEpistemicRow {
    BatchLinkEpistemicRow {
        index,
        status,
        edge_id: None,
        relationship: None,
        owned_by_caller: None,
        belief_wired: None,
        belief_wired_reason: None,
        belief_target_claim_id: None,
        partial_contradiction_risk: None,
        error: None,
        error_data: None,
        properties_withheld: None,
    }
}

fn refused(index: usize, status: &'static str, e: McpError) -> BatchLinkEpistemicRow {
    BatchLinkEpistemicRow {
        error: Some(e.message.into_owned()),
        error_data: e.data,
        ..row(index, status)
    }
}

/// The identity of the edge a checked row names: the unordered pair for a
/// symmetric relationship (both directions are one edge), else the directed
/// triple.
fn edge_key(link: &CheckedLink) -> (Uuid, Uuid, String) {
    let (a, b) = (link.source_id, link.target_id);
    if is_symmetric_link(&link.relationship) && b < a {
        (b, a, link.relationship.clone())
    } else {
        (a, b, link.relationship.clone())
    }
}

/// A row that passed validation, waiting for the write phase.
struct ValidRow {
    index: usize,
    link: CheckedLink,
    risk: Option<PartialContradictionRisk>,
    /// What [`withhold_link_words`] took out of the link's properties.
    withheld: Option<&'static str>,
}

/// The order the valid rows are written in, as positions in `rows`: by target
/// id, except that two rows keep their input order when one reads the claim
/// the other writes (the source of one is the target of the other), because a
/// sequential caller's wire reads its source's belief as the rows before it
/// left it. A symmetric edge may be wired in either direction, so both its
/// ends count as read and as written.
///
/// A chain can therefore still put a higher target before a lower one.
fn write_order(links: &[&CheckedLink]) -> Vec<usize> {
    fn ends(link: &CheckedLink) -> [(Uuid, Uuid); 2] {
        let forward = (link.source_id, link.target_id);
        if is_symmetric_link(&link.relationship) {
            [forward, (link.target_id, link.source_id)]
        } else {
            [forward, forward]
        }
    }
    let depends = |a: &CheckedLink, b: &CheckedLink| {
        ends(a).iter().any(|(source, target)| {
            ends(b).iter().any(|(other_source, other_target)| {
                source == other_target || target == other_source
            })
        })
    };
    let mut waits_for = vec![0_usize; links.len()];
    let mut releases: Vec<Vec<usize>> = vec![Vec::new(); links.len()];
    for (later, b) in links.iter().enumerate() {
        for (earlier, a) in links[..later].iter().enumerate() {
            if depends(a, b) {
                waits_for[later] += 1;
                releases[earlier].push(later);
            }
        }
    }
    let key = |i: usize| Reverse((links[i].target_id, i));
    let mut ready: BinaryHeap<_> = (0..links.len())
        .filter(|&i| waits_for[i] == 0)
        .map(key)
        .collect();
    let mut order = Vec::with_capacity(links.len());
    while let Some(Reverse((_, i))) = ready.pop() {
        order.push(i);
        for &next in &releases[i] {
            waits_for[next] -= 1;
            if waits_for[next] == 0 {
                ready.push(key(next));
            }
        }
    }
    order
}

/// The touched targets whose refold is still due, in first-touched order.
#[derive(Default)]
struct DueRefolds {
    order: Vec<Uuid>,
    due: HashSet<Uuid>,
}

impl DueRefolds {
    fn mark(&mut self, id: Uuid) {
        if self.due.insert(id) {
            self.order.push(id);
        }
    }
    fn take(&mut self, id: Uuid) -> bool {
        if self.due.remove(&id) {
            self.order.retain(|x| *x != id);
            true
        } else {
            false
        }
    }
}

/// Refold one target inside its own savepoint, so a failure leaves the
/// transaction usable.
async fn refold(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    target: Uuid,
) -> Result<(), McpError> {
    let mut sp = (&mut *conn).begin().await.map_err(internal_error)?;
    match refold_target_after_edge_wires(&mut sp, viewer, target).await {
        Ok(_) => sp.commit().await.map_err(internal_error),
        Err(e) => {
            sp.rollback().await.map_err(internal_error)?;
            Err(internal_error_logged(
                format!("belief recompute of claim {target} failed"),
                e,
            ))
        }
    }
}

/// What one written row produced.
struct Written {
    row: BatchLinkEpistemicRow,
    /// The target the row's wire left a refold due on.
    due: Option<Uuid>,
    /// The source the row refolded before its wire read it.
    flushed: Option<Uuid>,
}

/// Write one valid row on `conn` (a per-row savepoint in `per_edge`, the
/// batch transaction itself in `all_or_nothing`): the same steps, in the same
/// order, as `do_link_epistemic`, with the target's refold deferred.
async fn write_row(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    edge_signing_key: epigraph_db::repos::EdgeSigningKey<'_>,
    recorded: &epigraph_db::WriteActor<'_>,
    v: &ValidRow,
    due: &DueRefolds,
    mode: BatchLinkMode,
) -> Result<Written, McpError> {
    let edge = upsert_link_edge(conn, edge_signing_key, &v.link).await?;
    // The wire reads its source's cached belief. A sequential call would see
    // the cache every earlier call refolded, so a source with a refold still
    // due is refolded first.
    //
    // If that refold fails, `all_or_nothing` gives up the batch (as its
    // end-of-batch refold does). `per_edge` keeps the row: the wire reads the
    // source's unchanged cache, which is what a sequential call reads after
    // its predecessor's failed refold rolled back, and the source stays due,
    // so the end-of-batch refold retries it and reports it `refold_failed`.
    let flushed = if due.due.contains(&edge.wire_source) {
        match refold(conn, viewer, edge.wire_source).await {
            Ok(()) => Some(edge.wire_source),
            Err(e) if mode == BatchLinkMode::AllOrNothing => return Err(e),
            Err(e) => {
                tracing::warn!(
                    source = %edge.wire_source,
                    error = %e.message,
                    "{TOOL}: refold of a row's source failed; wiring on its unchanged cache"
                );
                None
            }
        }
    } else {
        None
    };
    let wire = wire_link_belief(
        conn,
        viewer,
        &edge,
        &v.link.relationship,
        TargetRefold::Deferred,
    )
    .await?;
    record_link_edge(conn, recorded, &edge, &v.link).await;
    let owned_by_caller = EdgeRepository::owned_by_session(&mut *conn, edge.edge_id)
        .await
        .map_err(internal_error)?;
    Ok(Written {
        row: BatchLinkEpistemicRow {
            edge_id: Some(edge.edge_id.to_string()),
            relationship: Some(v.link.relationship.clone()),
            owned_by_caller: Some(owned_by_caller),
            belief_wired: Some(wire.belief_wired),
            belief_wired_reason: wire.reason,
            belief_target_claim_id: Some(edge.wire_target.to_string()),
            partial_contradiction_risk: v.risk.clone(),
            properties_withheld: v.withheld.filter(|_| edge.was_created),
            ..row(
                v.index,
                if edge.was_created {
                    "created"
                } else {
                    "existing"
                },
            )
        },
        due: wire.refold_due.then_some(edge.wire_target),
        flushed,
    })
}

pub async fn batch_link_epistemic(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: BatchLinkEpistemicParams,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Result<CallToolResult, McpError> {
    if params.edges.is_empty() {
        return Err(invalid_params("edges cannot be empty"));
    }
    if params.edges.len() > MAX_BATCH_LINKS {
        return Err(invalid_params(format!(
            "at most {MAX_BATCH_LINKS} edges per batch (got {})",
            params.edges.len()
        )));
    }
    let mode = params.mode.unwrap_or_default();
    let dry_run = params.dry_run.unwrap_or(false);
    let requested = params.edges.len();

    // ── 1. Static checks and in-batch repeats, before any read ──────────────
    let mut results: Vec<Option<BatchLinkEpistemicRow>> = (0..requested).map(|_| None).collect();
    let mut checked: Vec<(usize, CheckedLink)> = Vec::with_capacity(requested);
    let mut seen: HashMap<(Uuid, Uuid, String), usize> = HashMap::new();
    for (i, e) in params.edges.into_iter().enumerate() {
        let link = match check_link_request(
            &e.source_claim_id,
            &e.target_claim_id,
            &e.relationship,
            e.properties,
        ) {
            Ok(link) => link,
            Err(err) => {
                results[i] = Some(refused(i, "rejected", err));
                continue;
            }
        };
        if let Some(&first) = seen.get(&edge_key(&link)) {
            results[i] = Some(refused(
                i,
                "rejected",
                invalid_params(format!(
                    "repeats row {first}: the same edge (for {}, both directions are one edge)",
                    link.relationship
                )),
            ));
            continue;
        }
        // A pair carries at most one edge of these in EITHER direction (the
        // database's own list, e.g. migration 358's `shifted_to` index).
        if epigraph_db::PAIR_UNIQUE_RELATIONSHIPS.contains(&link.relationship.as_str()) {
            let reverse = (link.target_id, link.source_id, link.relationship.clone());
            if let Some(&first) = seen.get(&reverse) {
                results[i] = Some(refused(
                    i,
                    "rejected",
                    invalid_params(format!(
                        "reverses row {first}: a pair carries at most one {} edge",
                        link.relationship
                    )),
                ));
                continue;
            }
        }
        seen.insert(edge_key(&link), i);
        checked.push((i, link));
    }

    // ── 2. One transaction, stamped from the write identity ─────────────────
    // As `do_link_epistemic`: the endpoint reads, every edge, every wire, the
    // events and the refolds run on it, and it commits once (or, on a dry
    // run, rolls back once).
    let actor = server.write_identity(auth, viewer).await?;
    let actor_id = actor.agent_id();
    let recorded = crate::write_identity::write_actor(Some(actor_id), auth);
    let mut tx = crate::claim_helper::begin_author_stamped_tx(server, actor, TOOL).await?;

    // Each distinct endpoint is read once, through the viewer: a claim the
    // caller cannot read is reported exactly as a missing one.
    let mut content: HashMap<Uuid, Option<String>> = HashMap::new();
    for (_, link) in &checked {
        for id in [link.source_id, link.target_id] {
            if let std::collections::hash_map::Entry::Vacant(slot) = content.entry(id) {
                let claim = ClaimRepository::get_by_id(&mut *tx, viewer, ClaimId::from_uuid(id))
                    .await
                    .map_err(internal_error)?;
                slot.insert(claim.map(|c| c.content));
            }
        }
    }

    let mut valid: Vec<ValidRow> = Vec::with_capacity(checked.len());
    for (i, mut link) in checked {
        if content.get(&link.source_id).is_none_or(Option::is_none) {
            results[i] = Some(refused(
                i,
                "rejected",
                invalid_params(format!("source_claim_id {} not found", link.source_id)),
            ));
            continue;
        }
        let Some(Some(target_content)) = content.get(&link.target_id) else {
            results[i] = Some(refused(
                i,
                "rejected",
                invalid_params(format!("target_claim_id {} not found", link.target_id)),
            ));
            continue;
        };
        match screen_compound_target(server, &mut tx, &link, target_content, TOOL, actor_id).await {
            Ok(risk) => {
                let withheld = withhold_link_words(&mut tx, &mut link).await?;
                valid.push(ValidRow {
                    index: i,
                    link,
                    risk,
                    withheld,
                });
            }
            // The guard's refusal is the row's; any other error is the
            // transaction's, which may no longer be usable.
            Err(e) if e.code == ErrorCode::INVALID_PARAMS => {
                results[i] = Some(refused(i, "rejected", e));
            }
            Err(e) => return Err(e),
        }
    }

    let rejected = results.iter().filter(|r| r.is_some()).count();
    if mode == BatchLinkMode::AllOrNothing && rejected > 0 {
        // Nothing was written; dropping the transaction rolls back the reads.
        let rows: Vec<BatchLinkEpistemicRow> = results.into_iter().flatten().collect();
        return Err(McpError {
            code: ErrorCode::INVALID_PARAMS,
            message: std::borrow::Cow::from(format!(
                "batch refused: {rejected} of {requested} edges are invalid \
                 (mode all_or_nothing); nothing was written"
            )),
            data: Some(serde_json::json!({ "rejected": rows })),
        });
    }

    // ── 3. Write phase ───────────────────────────────────────────────────────
    let key = server.edge_signing_key().await?;
    let mut due = DueRefolds::default();
    let mut refolds = 0_usize;
    // Each touched target with the first input row that touched it.
    let mut touched: HashMap<Uuid, usize> = HashMap::new();
    let mut warned: Vec<PartialContradictionRisk> = Vec::new();
    let links: Vec<&CheckedLink> = valid.iter().map(|v| &v.link).collect();
    // Every row's link locks before the first row is written: a row locks its
    // target claim, and the commit of a candidate claim holds that claim's link
    // lock while it waits for the claims its links target.
    let ends: Vec<Uuid> = links
        .iter()
        .flat_map(|link| [link.source_id, link.target_id])
        .collect();
    EdgeRepository::lock_link_endpoints_shared(&mut tx, &ends)
        .await
        .map_err(internal_error)?;
    // Then each link's own lock, for the same reason: two batches that share
    // links take them in one order, and hold no claim row meanwhile.
    let facts: Vec<(Uuid, Uuid, &str)> = links
        .iter()
        .map(|link| (link.source_id, link.target_id, link.relationship.as_str()))
        .collect();
    EdgeRepository::lock_link_facts(&mut tx, &facts)
        .await
        .map_err(internal_error)?;
    // Then the pairs of the symmetric rows, also before any target's row: a row
    // that finds its link stored asks under its pair's lock whether the fact is
    // counted already.
    let pairs: Vec<(Uuid, Uuid, &str)> = links
        .iter()
        .map(|link| (link.source_id, link.target_id, link.relationship.as_str()))
        .collect();
    EdgeRepository::lock_symmetric_pairs_conn(&mut tx, &pairs)
        .await
        .map_err(internal_error)?;
    for v in write_order(&links).into_iter().map(|i| &valid[i]) {
        // `per_edge` writes each row in its own SAVEPOINT so a refused row
        // rolls back alone. `all_or_nothing` writes on the transaction itself:
        // any failure there drops the whole transaction, so a per-row
        // savepoint would only add a subtransaction per row.
        let outcome = if mode == BatchLinkMode::AllOrNothing {
            write_row(&mut tx, viewer, key, &recorded, v, &due, mode).await
        } else {
            let mut sp = (&mut *tx).begin().await.map_err(internal_error)?;
            let outcome = write_row(&mut sp, viewer, key, &recorded, v, &due, mode).await;
            if outcome.is_ok() {
                sp.commit().await.map_err(internal_error)?;
            } else {
                sp.rollback().await.map_err(internal_error)?;
            }
            outcome
        };
        match outcome {
            Ok(written) => {
                if let Some(id) = written.flushed {
                    due.take(id);
                    refolds += 1;
                }
                if let Some(id) = written.due {
                    due.mark(id);
                    let first = touched.entry(id).or_insert(v.index);
                    *first = v.index.min(*first);
                }
                if let Some(risk) = &v.risk {
                    warned.push(risk.clone());
                }
                results[v.index] = Some(written.row);
            }
            Err(e) => {
                let e = crate::errors::lock_conflict_answer(TOOL, e);
                if mode == BatchLinkMode::AllOrNothing {
                    if epigraph_core::lock_conflict::is_answer(&e.message) {
                        // Nothing about the row: the same batch can be sent again.
                        return Err(e);
                    }
                    // Dropping the transaction rolls back every earlier row.
                    return Err(McpError {
                        code: e.code,
                        message: std::borrow::Cow::from(format!(
                            "batch rolled back: edge {} failed: {} (mode all_or_nothing); \
                             nothing was written",
                            v.index, e.message
                        )),
                        data: Some(serde_json::json!({ "failed_index": v.index })),
                    });
                }
                results[v.index] = Some(refused(v.index, "failed", e));
            }
        }
    }

    // ── 4. One refold per target still due, after its last row ──────────────
    let mut refold_failed: HashSet<Uuid> = HashSet::new();
    for target in std::mem::take(&mut due.order) {
        match refold(&mut tx, viewer, target).await {
            Ok(()) => refolds += 1,
            Err(e) if mode == BatchLinkMode::AllOrNothing => return Err(e),
            // per_edge: the rows stand (their BBAs are stored); the target's
            // cache keeps its earlier value until the next recompute, and its
            // entry says so (`refold_failed`), since `committed: true` and the
            // rows' `belief_wired: true` cannot.
            Err(e) => {
                tracing::warn!(target = %target, error = %e.message, "{TOOL}: refold failed");
                refold_failed.insert(target);
            }
        }
    }

    let mut touched: Vec<(usize, Uuid)> = touched.into_iter().map(|(id, i)| (i, id)).collect();
    touched.sort_unstable();
    let mut targets = Vec::with_capacity(touched.len());
    for (_, id) in touched {
        targets.push(BatchLinkEpistemicTarget {
            claim_id: id.to_string(),
            belief: read_target_belief(&mut tx, viewer, id).await?,
            refold_failed: refold_failed.contains(&id),
        });
    }

    let committed = if dry_run {
        tx.rollback().await.map_err(internal_error)?;
        false
    } else {
        tx.commit().await.map_err(internal_error)?;
        // The edges have landed: only now do they count in the guard's journal.
        for risk in &warned {
            risk.log_accepted(TOOL, Some(actor_id));
        }
        true
    };

    let results: Vec<BatchLinkEpistemicRow> = results.into_iter().flatten().collect();
    let mut totals = BatchLinkEpistemicTotals {
        requested,
        refolds,
        ..Default::default()
    };
    for r in &results {
        match r.status {
            "created" => totals.created += 1,
            "existing" => totals.existing += 1,
            "rejected" => totals.rejected += 1,
            _ => totals.failed += 1,
        }
        if r.belief_wired == Some(true) {
            totals.belief_wired += 1;
        }
    }

    success_json(&BatchLinkEpistemicResponse {
        mode: mode.as_str(),
        dry_run,
        committed,
        totals,
        results,
        targets,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn order(rows: &[(u128, u128, &str)]) -> Vec<usize> {
        let links: Vec<CheckedLink> = rows
            .iter()
            .map(|(source, target, relationship)| CheckedLink {
                source_id: Uuid::from_u128(*source),
                target_id: Uuid::from_u128(*target),
                relationship: (*relationship).to_string(),
                properties: None,
            })
            .collect();
        write_order(&links.iter().collect::<Vec<_>>())
    }

    #[test]
    fn independent_rows_are_written_by_target_id_then_input_order() {
        let rows = [
            (101, 3, "supports"),
            (102, 1, "supports"),
            (103, 3, "refutes"),
            (104, 2, "supports"),
        ];
        assert_eq!(order(&rows), [1, 3, 0, 2]);
    }

    #[test]
    fn a_row_that_reads_an_earlier_rows_target_comes_after_it() {
        // Row 1 reads claim 9, which row 0 writes; row 2 is free to go first.
        let rows = [
            (101, 9, "supports"),
            (9, 1, "supports"),
            (102, 2, "supports"),
        ];
        assert_eq!(order(&rows), [2, 0, 1]);
    }

    #[test]
    fn a_row_that_reads_a_claim_a_later_row_writes_stays_before_it() {
        let rows = [(1, 9, "supports"), (101, 1, "supports")];
        assert_eq!(order(&rows), [0, 1]);
    }

    #[test]
    fn a_symmetric_row_counts_both_its_ends_as_written() {
        // `contradicts` may be wired into either end, so row 1, which reads
        // the first row's SOURCE, waits for it too.
        let rows = [(8, 9, "contradicts"), (8, 1, "supports")];
        assert_eq!(order(&rows), [0, 1]);
        let directed = [(8, 9, "supports"), (8, 1, "supports")];
        assert_eq!(order(&directed), [1, 0]);
    }
}
