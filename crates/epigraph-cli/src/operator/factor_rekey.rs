//! Re-key a belief-propagation factor from an edge no longer in force to an
//! in-force edge of the same `(type, pair)` slot (backlog fc6578c3): shared by
//! `factor-audit --class D2` and `retract-reciprocal-edges`.
//!
//! A `(factor_type, sorted pair, frame)` slot holds ONE factor, keyed
//! (`properties.source_edge_id`) on the edge written first. When that edge is
//! retracted and another in-force edge maps to the same slot, the factor is
//! still that edge's only coupling: deleting it would decouple an in-force
//! edge, and leaving the key would tie the factor to an edge that no longer
//! holds (its readers and its potential are the retracted edge's).
//!
//! A re-key keeps the row (id, type, pair, frame, `created_at`, any property
//! the trigger does not write) and re-states what the edge INSERT trigger
//! derives from the edge: the key properties, the description and the
//! potential (with the cross-source matcher's score override), so the row
//! classifies `OK` against its new edge.

use anyhow::{anyhow, Context};
use sqlx::PgConnection;
use std::collections::BTreeMap;
use uuid::Uuid;

/// `m(ft, fwd, rev)`: today's factor mapping of the edge aliased `e`, as
/// `REGENERATE_EDGE_FACTORS_SQL` (epigraph-db) states it. NULL `ft` (or no
/// row) for a relationship that maps to none.
pub(super) const EDGE_MAPPING_SQL: &str = r"(
                 SELECT ft.factor_type AS ft,
                        COALESCE(ms.score, ft.forward_strength) AS fwd,
                        COALESCE(ms.score, ft.reverse_strength) AS rev
                   FROM edge_to_factor_type(e.relationship) ft
                  CROSS JOIN LATERAL (
                    SELECT CASE WHEN ft.factor_type = 'evidential_support'
                                 AND e.properties->>'source' = 'cross_source_matcher'
                                 AND e.properties->>'score'
                                     ~ '^\s*[+-]?([0-9]+(\.[0-9]*)?|\.[0-9]+)([eE][+-]?[0-9]{1,3})?\s*$'
                                THEN GREATEST(0.0, LEAST(1.0,
                                       (e.properties->>'score')::numeric))::double precision
                           END AS score) ms
               )";

/// The potential of [`EDGE_MAPPING_SQL`]'s `m` for the edge aliased `e`.
pub(super) const EDGE_POTENTIAL_SQL: &str = r"CASE WHEN m.ft = 'mutual_exclusion' THEN '{}'::jsonb
                         WHEN m.ft = 'directional_support' THEN jsonb_build_object(
                              'forward_strength', m.fwd, 'reverse_strength', m.rev,
                              'source_var', e.source_id::text)
                         WHEN m.ft IS NOT NULL THEN jsonb_build_object('strength', m.fwd)
                    END";

/// Whether the edge aliased `l`, already known to be an in-force
/// claim-to-claim edge of a mapped relationship other than `decomposes_to`,
/// couples its claims `ls` and `lt`: the rest of the mint's conditions
/// (`REGENERATE_EDGE_FACTORS_SQL`, epigraph-db). An edge that fails it can
/// hold no factor.
pub(super) const COUPLES_SQL: &str = r"NOT (l.relationship = 'same_as' AND l.properties ? 'dedup')
             AND l.candidate_state = 'committed'
             AND ls.candidate_state = 'committed' AND lt.candidate_state = 'committed'
             AND COALESCE(ls.is_current, true) AND COALESCE(lt.is_current, true)";

/// A scalar subquery: the edge the factor aliased `f`, keyed on the edge
/// aliased `e`, is re-keyed to; NULL when there is none.
///
/// A candidate is an edge the mint would mint for (in force, claim to claim,
/// committed with committed, current endpoints, neither a decomposition nor a
/// dedup identity edge) on the factor's pair, either way round, whose
/// relationship maps to the factor's type. Of several, in order: one with the
/// same readers as `e` (BP serves a factor only to a viewer who can read its
/// source edge, `FactorRepository::load_bp_scope`), one of the same
/// relationship, an open-ended one, one no other factor of the slot type is
/// keyed on, then the oldest, then the smaller id.
pub(super) fn target_edge_sql() -> String {
    format!(
        "(SELECT l.id FROM edges l
            JOIN claims ls ON ls.id = l.source_id
            JOIN claims lt ON lt.id = l.target_id
           CROSS JOIN LATERAL edge_to_factor_type(l.relationship) lft
           WHERE l.source_type = 'claim' AND l.target_type = 'claim' AND l.id <> e.id
             AND ( (l.source_id = f.variable_ids[1] AND l.target_id = f.variable_ids[2])
                OR (l.source_id = f.variable_ids[2] AND l.target_id = f.variable_ids[1]) )
             AND lft.factor_type = f.factor_type
             AND {in_force}
             AND lower(l.relationship) <> 'decomposes_to'
             AND {COUPLES_SQL}
           ORDER BY
             (CASE WHEN e.visibility::text = 'public' OR l.visibility::text = 'public'
                   THEN e.visibility::text = l.visibility::text
                   ELSE (LEAST(l.owner_group_id, COALESCE(l.co_owner_group_id, l.owner_group_id)),
                         GREATEST(l.owner_group_id, COALESCE(l.co_owner_group_id, l.owner_group_id)))
                      = (LEAST(e.owner_group_id, COALESCE(e.co_owner_group_id, e.owner_group_id)),
                         GREATEST(e.owner_group_id, COALESCE(e.co_owner_group_id, e.owner_group_id)))
              END) DESC,
             (lower(l.relationship) = lower(e.relationship)) DESC,
             (l.valid_to IS NULL) DESC,
             EXISTS (SELECT 1 FROM factors k
                      WHERE k.factor_type = f.factor_type AND k.variable_ids = f.variable_ids
                        AND k.id <> f.id AND k.properties->>'source_edge_id' = l.id::text),
             l.created_at, l.id
           LIMIT 1)",
        in_force = epigraph_db::repos::edge::EDGE_IN_FORCE.replace("e.", "l."),
    )
}

/// One planned re-key: the whole row (`to_jsonb` text) before and after.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rekey {
    pub factor: Uuid,
    pub to_edge: Uuid,
    pub before: String,
    pub after: String,
}

/// The before and after rows of each `(factor, target edge)`, by factor id.
///
/// # Errors
/// A statement fails, or a factor or target edge is gone.
pub(super) async fn plan(
    conn: &mut PgConnection,
    targets: &[(Uuid, Uuid)],
) -> anyhow::Result<BTreeMap<Uuid, Rekey>> {
    if targets.is_empty() {
        return Ok(BTreeMap::new());
    }
    let (factors, edges): (Vec<Uuid>, Vec<Uuid>) = targets.iter().copied().unzip();
    let rows: Vec<(Uuid, Uuid, String, String)> = sqlx::query_as(&format!(
        "-- VISIBILITY-EXEMPT: maintenance read; factor re-keys run on the privileged connection.
         SELECT f.id, e.id, to_jsonb(f)::text,
                (to_jsonb(f) || jsonb_build_object(
                    'potential', {EDGE_POTENTIAL_SQL},
                    'description', format('Auto-generated from %s edge %s', e.relationship, e.id),
                    'properties', f.properties || jsonb_build_object(
                        'source_edge_id', e.id, 'relationship', e.relationship,
                        'edge_source_id', e.source_id, 'edge_target_id', e.target_id)))::text
           FROM unnest($1::uuid[], $2::uuid[]) AS p(factor_id, edge_id)
           JOIN factors f ON f.id = p.factor_id
           JOIN edges e ON e.id = p.edge_id
          CROSS JOIN LATERAL {EDGE_MAPPING_SQL} m
          WHERE m.ft = f.factor_type"
    ))
    .bind(&factors)
    .bind(&edges)
    .fetch_all(&mut *conn)
    .await
    .context("planning the factor re-keys")?;
    if rows.len() != targets.len() {
        return Err(anyhow!(
            "{} of {} factor(s) to re-key, or their target edges, vanished while they were read",
            targets.len() - rows.len(),
            targets.len()
        ));
    }
    Ok(rows
        .into_iter()
        .map(|(factor, to_edge, before, after)| {
            (
                factor,
                Rekey {
                    factor,
                    to_edge,
                    before,
                    after,
                },
            )
        })
        .collect())
}

/// Turn each live row that is still exactly `from[i]` into `to[i]` (the same
/// factor's row; only `potential`, `description` and `properties` may
/// differ). Returns the ids written: a row that changed since is left alone.
/// Compared on typed columns, so a session's time zone does not matter.
///
/// # Errors
/// The statement fails.
pub(super) async fn swap(
    conn: &mut PgConnection,
    from: &[String],
    to: &[String],
) -> anyhow::Result<Vec<Uuid>> {
    sqlx::query_scalar(
        "-- VISIBILITY-EXEMPT: WRITE path, on the privileged maintenance connection.
         UPDATE factors f
            SET potential = b.potential, description = b.description, properties = b.properties
           FROM unnest($1::text[], $2::text[]) AS t(old_row, new_row)
          CROSS JOIN LATERAL jsonb_populate_record(NULL::public.factors, t.old_row::jsonb) a
          CROSS JOIN LATERAL jsonb_populate_record(NULL::public.factors, t.new_row::jsonb) b
          WHERE f.id = a.id AND b.id = a.id
            AND f.factor_type = a.factor_type AND f.variable_ids = a.variable_ids
            AND f.potential = a.potential AND f.properties = a.properties
            AND f.description IS NOT DISTINCT FROM a.description
            AND f.frame_id IS NOT DISTINCT FROM a.frame_id
            AND f.created_at = a.created_at
         RETURNING f.id",
    )
    .bind(from)
    .bind(to)
    .fetch_all(&mut *conn)
    .await
    .context("re-keying factors")
}

/// What [`put_back`] did with the factors re-keyed off one edge.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct PutBack {
    /// Still the row the run left: its old row is back.
    pub restored: u64,
    /// Deleted since the run: its old row was inserted again.
    pub reinserted: u64,
    /// Deleted since the run and not inserted again: another factor holds the
    /// slot, or the edge couples nothing now (an endpoint was retired).
    pub gone: u64,
    /// Another row under the same id: left alone.
    pub changed: u64,
}

/// Undo the re-keys `(row before, row after)` off `edge`, which is in force
/// again. A re-keyed factor lives and dies with the edge it was moved to
/// (retiring a match deletes the factors keyed on its edges), so a factor that
/// is gone is inserted again, or the restored edge would couple nothing.
///
/// # Errors
/// A statement fails.
pub(super) async fn put_back(
    conn: &mut PgConnection,
    edge: Uuid,
    rekeyed: &[(String, String)],
) -> anyhow::Result<PutBack> {
    if rekeyed.is_empty() {
        return Ok(PutBack::default());
    }
    let (before, after): (Vec<String>, Vec<String>) = rekeyed.iter().cloned().unzip();
    let restored = swap(&mut *conn, &after, &before).await?.len();
    let missing: Vec<String> = sqlx::query_scalar(
        "-- VISIBILITY-EXEMPT: maintenance read; factor re-keys run on the privileged connection.
         SELECT t.row_text FROM unnest($1::text[]) AS t(row_text)
          WHERE NOT EXISTS (SELECT 1 FROM factors f
                             WHERE f.id = (t.row_text::jsonb->>'id')::uuid)",
    )
    .bind(&before)
    .fetch_all(&mut *conn)
    .await
    .context("reading which re-keyed factors are gone")?;
    let reinserted = sqlx::query(&format!(
        "-- VISIBILITY-EXEMPT: WRITE path, on the privileged maintenance connection.
         INSERT INTO factors
         SELECT r.* FROM unnest($1::text[]) AS t(row_text)
          CROSS JOIN LATERAL jsonb_populate_record(NULL::public.factors, t.row_text::jsonb) r
          WHERE EXISTS (SELECT 1 FROM edges l
                          JOIN claims ls ON ls.id = l.source_id
                          JOIN claims lt ON lt.id = l.target_id
                         WHERE l.id = $2 AND {COUPLES_SQL})
         ON CONFLICT DO NOTHING"
    ))
    .bind(&missing)
    .bind(edge)
    .execute(&mut *conn)
    .await
    .context("re-inserting the factors that are gone")?
    .rows_affected();
    Ok(PutBack {
        restored: restored as u64,
        reinserted,
        gone: missing.len() as u64 - reinserted,
        changed: (rekeyed.len() - restored - missing.len()) as u64,
    })
}

/// The factors keyed on one of `retracted` (edges already out of force) that
/// sit on that edge's own `(type, pair)` slot, locked: `(factor, the edge it
/// is keyed on, the edge to re-key it to)`. Found by slot
/// (`idx_factors_type_vars_frame`): the key has no index.
///
/// # Errors
/// The statement fails.
pub(super) async fn stranded_by(
    conn: &mut PgConnection,
    retracted: &[Uuid],
) -> anyhow::Result<Vec<(Uuid, Uuid, Option<Uuid>)>> {
    sqlx::query_as(&format!(
        "-- VISIBILITY-EXEMPT: maintenance read; factor re-keys run on the privileged connection.
         SELECT f.id, e.id, {target}
           FROM edges e
          CROSS JOIN LATERAL edge_to_factor_type(e.relationship) ft
           JOIN factors f ON f.factor_type = ft.factor_type
            AND f.variable_ids = ARRAY[LEAST(e.source_id, e.target_id),
                                       GREATEST(e.source_id, e.target_id)]
            AND f.properties->>'source_edge_id' = e.id::text
          WHERE e.id = ANY($1)
          ORDER BY f.id
            FOR UPDATE OF f",
        target = target_edge_sql(),
    ))
    .bind(retracted)
    .fetch_all(&mut *conn)
    .await
    .context("reading the factors keyed on retracted edges")
}
