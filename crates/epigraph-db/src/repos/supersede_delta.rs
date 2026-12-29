//! The SQL of the supersede belief fixes' dry-run delta and of the selections
//! it shares with the fixes (supersede SPEC §11 K0, K3, K10(2), K12(b)),
//! which `epigraph_engine::supersede_delta` ran inline until backlog c6a964f8.
//!
//! The SELECTIONS ([`RETIRED_SOURCE_EDGE_BBAS_SQL`],
//! [`SUPERSEDES_EDGE_BBAS_SQL`], [`R131_FACTORLESS_EDGES_SQL`]) are shared by
//! the supersede cascade, the operator sweeps and the dry-run delta, so the
//! measurement and the fix cannot select different rows; the engine module
//! re-exports them and documents the delta that reads them.
//!
//! # Connection and tenancy
//!
//! Every statement is a READ (or a `SET LOCAL` inside the delta's own
//! read-only transaction) on the caller's connection, which is the privileged
//! maintenance connection: the supersede cascade and the dry-run delta read
//! every group's rows, and a scoped viewer would make the delta under-count
//! and the sweep miss rows. So no function here takes a `Viewer`; each is
//! registered in `epigraph-db/tests/visibility_lint.rs::CONN_WITHOUT_VIEWER`,
//! and each statement carries a `VISIBILITY-EXEMPT` line.

use uuid::Uuid;

/// Live BBAs keyed on an edge whose SOURCE is a retired claim, held by a
/// current claim. `$1` (`uuid[]`): the retired sources to read, or NULL for
/// every retired claim.
///
/// * A BBA is edge-keyed when it sits on the edge's slot (`slot_kind =
///   'edge'`, `slot_id` = the edge's id, migration 267): the same keying the
///   cascade's delete (`delete_for_edge`) and the backfill's
///   `REWIRE_EDGE_QUERY` use. (Before 267 the key was a `perspectives` row
///   whose type a legacy row could lack; 267 moved every such row onto the
///   slot by its edge id.)
/// * Retracted rows are never selected (SPEC §4, "retracted BBAs"; ruling
///   R-79): an invalidation skips them, so they are kept.
/// * The edge's own in-force state is NOT a predicate: a BBA keyed on a
///   withdrawn edge from a retired claim is as stale as one on an edge in
///   force. It is returned so a report can tell the two apart.
pub const RETIRED_SOURCE_EDGE_BBAS_SQL: &str = r#"-- VISIBILITY-EXEMPT: maintenance read; the supersede cascade and the dry-run delta run on the privileged connection.
SELECT mf.id, mf.claim_id, e.id, e.source_id, lower(e.relationship),
       (e.valid_to IS NULL OR e.valid_to > now())
  FROM mass_functions mf
  JOIN edges e ON mf.slot_kind = 'edge' AND e.id = mf.slot_id
  JOIN claims s ON s.id = e.source_id
  JOIN claims h ON h.id = mf.claim_id
 WHERE e.source_type = 'claim'
   AND NOT COALESCE(s.is_current, true)
   AND COALESCE(h.is_current, true)
   AND mf.retracted_at IS NULL
   AND ($1::uuid[] IS NULL OR e.source_id = ANY($1::uuid[]))
 ORDER BY e.id, mf.claim_id, mf.id"#;

/// Live BBAs a supersession left on the claim it retired: keyed on an edge
/// that now targets the successor. `$1`: the retired claim; `$2`: the
/// successor.
///
/// The edge migration re-points an incoming support edge onto the successor
/// and leaves its BBA where it was stored, so the successor shows a live
/// support link that counts nowhere. The row on the retired claim is what says
/// the link counted before, so an edge that never carried a BBA, or whose BBA
/// was retracted by hand, is not selected; neither is one that stayed on the
/// retired claim. Only an edge in force from a current claim into a current
/// successor is: a retired claim supports nothing, and nothing need be worked
/// out for a successor that is retired itself. The relationship is returned as
/// it is spelled.
pub const MOVED_SUPPORT_BBAS_SQL: &str = r#"-- VISIBILITY-EXEMPT: maintenance read; the supersede cascade runs on the privileged connection.
SELECT mf.id, mf.claim_id, e.id, e.source_id, e.relationship, true
  FROM mass_functions mf
  JOIN edges e ON mf.slot_kind = 'edge' AND e.id = mf.slot_id
  JOIN claims s ON s.id = e.source_id
  JOIN claims h ON h.id = e.target_id
 WHERE mf.claim_id = $1
   AND mf.retracted_at IS NULL
   AND e.source_type = 'claim' AND e.target_type = 'claim'
   AND e.target_id = $2
   AND (e.valid_to IS NULL OR e.valid_to > now())
   AND COALESCE(s.is_current, true)
   AND COALESCE(h.is_current, true)
 ORDER BY e.id, mf.id"#;

/// Live BBAs keyed on a `supersedes` edge of either spelling, held by a
/// current claim. Same keying rule as [`RETIRED_SOURCE_EDGE_BBAS_SQL`].
pub const SUPERSEDES_EDGE_BBAS_SQL: &str = r#"-- VISIBILITY-EXEMPT: maintenance read; the dry-run delta runs on the privileged connection.
SELECT mf.id, mf.claim_id, e.id, e.source_id, lower(e.relationship),
       (e.valid_to IS NULL OR e.valid_to > now())
  FROM mass_functions mf
  JOIN edges e ON mf.slot_kind = 'edge' AND e.id = mf.slot_id
  JOIN claims h ON h.id = mf.claim_id
 WHERE lower(e.relationship) = 'supersedes'
   AND COALESCE(h.is_current, true)
   AND mf.retracted_at IS NULL
 ORDER BY e.id, mf.claim_id, mf.id"#;

/// In-force claim-to-claim `corroborates` / `refutes` edges (either spelling)
/// between two current COMMITTED claims, the edge itself committed (a
/// candidate or rejected edge, or one touching such a claim, has no factor by
/// design, migration 417), with no BP factor keyed on them, and the
/// factor slot each would mint: the mapping of `edge_to_factor_type`, the
/// function the INSERT trigger and `REGENERATE_EDGE_FACTORS_SQL` both use, and
/// whether a factor already holds that `(type, pair)` slot (in which case the
/// mint keeps the existing one, as the trigger's `ON CONFLICT DO NOTHING`
/// does). Ruling R-131's set (SPEC §11 K0 (i)). The last column is a
/// "likely migrated" heuristic: the edge is older than one of its endpoints,
/// the fingerprint of an edge a past cascade re-pointed.
pub const R131_FACTORLESS_EDGES_SQL: &str = r#"-- VISIBILITY-EXEMPT: maintenance read; the dry-run delta runs on the privileged connection.
SELECT e.id, e.source_id, e.target_id, lower(e.relationship), ft.factor_type::text,
       ft.factor_type || ':' || array_to_string(
           CASE WHEN e.source_id < e.target_id THEN ARRAY[e.source_id, e.target_id]
                ELSE ARRAY[e.target_id, e.source_id] END, ','),
       EXISTS (SELECT 1 FROM factors f
                WHERE f.factor_type = ft.factor_type
                  AND f.variable_ids = CASE WHEN e.source_id < e.target_id
                                            THEN ARRAY[e.source_id, e.target_id]
                                            ELSE ARRAY[e.target_id, e.source_id] END),
       e.created_at < GREATEST(s.created_at, t.created_at)
  FROM edges e
  JOIN claims s ON s.id = e.source_id
  JOIN claims t ON t.id = e.target_id
  CROSS JOIN LATERAL edge_to_factor_type(e.relationship) ft
 WHERE e.source_type = 'claim' AND e.target_type = 'claim'
   AND (e.valid_to IS NULL OR e.valid_to > now())
   AND COALESCE(s.is_current, true) AND COALESCE(t.is_current, true)
   AND e.candidate_state = 'committed'
   AND s.candidate_state = 'committed' AND t.candidate_state = 'committed'
   AND lower(e.relationship) IN ('corroborates', 'refutes')
   AND NOT EXISTS (SELECT 1 FROM factors f WHERE f.properties->>'source_edge_id' = e.id::text)
 ORDER BY e.id"#;

/// Retracted BBAs keyed on an edge whose source is a retired claim, held by
/// a current claim: the rows the K10 invalidation keeps (SPEC §4,
/// "retracted BBAs"; the cascade audit's `retracted_key_kept`). Read for its
/// count only; nothing folds it.
pub const RETIRED_SOURCE_RETRACTED_BBAS_SQL: &str = r#"-- VISIBILITY-EXEMPT: maintenance read; the dry-run delta runs on the privileged connection.
SELECT count(*)
  FROM mass_functions mf
  JOIN edges e ON mf.slot_kind = 'edge' AND e.id = mf.slot_id
  JOIN claims s ON s.id = e.source_id
  JOIN claims h ON h.id = mf.claim_id
 WHERE e.source_type = 'claim'
   AND NOT COALESCE(s.is_current, true)
   AND COALESCE(h.is_current, true)
   AND mf.retracted_at IS NOT NULL"#;

/// One row of [`RETIRED_SOURCE_EDGE_BBAS_SQL`], [`SUPERSEDES_EDGE_BBAS_SQL`] or
/// [`MOVED_SUPPORT_BBAS_SQL`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct EdgeKeyedBba {
    pub mass_function_id: Uuid,
    /// The claim holding the row: a current one, except in
    /// [`MOVED_SUPPORT_BBAS_SQL`], where it is the retired claim.
    pub holder_id: Uuid,
    pub edge_id: Uuid,
    pub source_id: Uuid,
    /// Lower-cased, except in [`MOVED_SUPPORT_BBAS_SQL`].
    pub relationship: String,
    pub edge_in_force: bool,
}

type EdgeKeyedRow = (Uuid, Uuid, Uuid, Uuid, String, bool);

fn edge_keyed(rows: Vec<EdgeKeyedRow>) -> Vec<EdgeKeyedBba> {
    rows.into_iter()
        .map(
            |(mass_function_id, holder_id, edge_id, source_id, relationship, edge_in_force)| {
                EdgeKeyedBba {
                    mass_function_id,
                    holder_id,
                    edge_id,
                    source_id,
                    relationship,
                    edge_in_force,
                }
            },
        )
        .collect()
}

/// One row of [`R131_FACTORLESS_EDGES_SQL`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct FactorlessEdge {
    pub edge_id: Uuid,
    pub source_id: Uuid,
    pub target_id: Uuid,
    /// Lower-cased.
    pub relationship: String,
    pub factor_type: String,
    /// `factor_type:lo,hi`, the slot a mint would fill.
    pub slot: String,
    /// A factor already holds the slot, so a mint would keep it and add none.
    pub slot_held: bool,
    /// Older than one of its endpoints (a heuristic for "migrated").
    pub likely_migrated: bool,
}

/// The supersede delta's statements. See the module doc.
pub struct SupersedeDeltaRepository;

impl SupersedeDeltaRepository {
    /// [`RETIRED_SOURCE_EDGE_BBAS_SQL`] for `sources`, or for every retired
    /// claim when `None`.
    ///
    /// # Errors
    /// The query's error.
    pub async fn retired_source_edge_bbas(
        conn: &mut sqlx::PgConnection,
        sources: Option<&[Uuid]>,
    ) -> Result<Vec<EdgeKeyedBba>, sqlx::Error> {
        let rows: Vec<EdgeKeyedRow> = sqlx::query_as(RETIRED_SOURCE_EDGE_BBAS_SQL)
            .bind(sources.map(<[Uuid]>::to_vec))
            .fetch_all(&mut *conn)
            .await?;
        Ok(edge_keyed(rows))
    }

    /// [`MOVED_SUPPORT_BBAS_SQL`] for one supersession.
    ///
    /// # Errors
    /// The query's error.
    pub async fn moved_support_bbas(
        conn: &mut sqlx::PgConnection,
        retired: Uuid,
        successor: Uuid,
    ) -> Result<Vec<EdgeKeyedBba>, sqlx::Error> {
        let rows: Vec<EdgeKeyedRow> = sqlx::query_as(MOVED_SUPPORT_BBAS_SQL)
            .bind(retired)
            .bind(successor)
            .fetch_all(&mut *conn)
            .await?;
        Ok(edge_keyed(rows))
    }

    /// [`SUPERSEDES_EDGE_BBAS_SQL`].
    ///
    /// # Errors
    /// The query's error.
    pub async fn supersedes_edge_bbas(
        conn: &mut sqlx::PgConnection,
    ) -> Result<Vec<EdgeKeyedBba>, sqlx::Error> {
        let rows: Vec<EdgeKeyedRow> = sqlx::query_as(SUPERSEDES_EDGE_BBAS_SQL)
            .fetch_all(&mut *conn)
            .await?;
        Ok(edge_keyed(rows))
    }

    /// [`R131_FACTORLESS_EDGES_SQL`].
    ///
    /// # Errors
    /// The query's error.
    pub async fn r131_factorless_edges(
        conn: &mut sqlx::PgConnection,
    ) -> Result<Vec<FactorlessEdge>, sqlx::Error> {
        type Row = (Uuid, Uuid, Uuid, String, String, String, bool, bool);
        let rows: Vec<Row> = sqlx::query_as(R131_FACTORLESS_EDGES_SQL)
            .fetch_all(&mut *conn)
            .await?;
        Ok(rows
            .into_iter()
            .map(
                |(
                    edge_id,
                    source_id,
                    target_id,
                    relationship,
                    factor_type,
                    slot,
                    slot_held,
                    likely_migrated,
                )| FactorlessEdge {
                    edge_id,
                    source_id,
                    target_id,
                    relationship,
                    factor_type,
                    slot,
                    slot_held,
                    likely_migrated,
                },
            )
            .collect())
    }

    /// [`RETIRED_SOURCE_RETRACTED_BBAS_SQL`]: how many retracted edge-keyed
    /// BBAs a K10 invalidation keeps.
    ///
    /// # Errors
    /// The query's error.
    pub async fn retired_source_retracted_bba_count(
        conn: &mut sqlx::PgConnection,
    ) -> Result<i64, sqlx::Error> {
        sqlx::query_scalar(RETIRED_SOURCE_RETRACTED_BBAS_SQL)
            .fetch_one(&mut *conn)
            .await
    }

    /// `SET LOCAL statement_timeout = ms` inside the current transaction
    /// (allowed in a READ ONLY one). `SET` cannot be parameterised; `ms` is a
    /// number.
    ///
    /// # Errors
    /// The statement's error.
    pub async fn set_local_statement_timeout(
        conn: &mut sqlx::PgConnection,
        ms: u64,
    ) -> Result<(), sqlx::Error> {
        sqlx::query(&format!("SET LOCAL statement_timeout = {ms}"))
            .execute(&mut *conn)
            .await?;
        Ok(())
    }

    /// The current transaction's `(transaction_read_only,
    /// transaction_isolation)`, read back from the server, so a report proves
    /// the transaction it was measured in.
    ///
    /// # Errors
    /// The statement's error.
    pub async fn transaction_mode(
        conn: &mut sqlx::PgConnection,
    ) -> Result<(String, String), sqlx::Error> {
        sqlx::query_as(
            "SELECT current_setting('transaction_read_only'), current_setting('transaction_isolation')",
        )
        .fetch_one(&mut *conn)
        .await
    }

    /// `(id, relationship)` of each edge in `ids`, in its stored spelling.
    ///
    /// # Errors
    /// The statement's error.
    pub async fn edge_relationship_spellings(
        conn: &mut sqlx::PgConnection,
        ids: &[Uuid],
    ) -> Result<Vec<(Uuid, String)>, sqlx::Error> {
        sqlx::query_as(
            "-- VISIBILITY-EXEMPT: maintenance read; the dry-run delta runs on the privileged connection.
             SELECT id, relationship FROM edges WHERE id = ANY($1)",
        )
        .bind(ids)
        .fetch_all(&mut *conn)
        .await
    }

    /// `(id, belief, plausibility, pignistic_prob, classification)` of each
    /// claim in `ids`: the RAW cache columns, compounds included, which the
    /// delta reports beside what the cascade's repair would write.
    ///
    /// # Errors
    /// The statement's error.
    pub async fn claim_cache_rows(
        conn: &mut sqlx::PgConnection,
        ids: &[Uuid],
    ) -> Result<Vec<ClaimCacheRow>, sqlx::Error> {
        sqlx::query_as(
            "-- VISIBILITY-EXEMPT: maintenance read; the dry-run delta runs on the privileged connection.
             SELECT id, belief, plausibility, pignistic_prob, classification FROM claims WHERE id = ANY($1)",
        )
        .bind(ids)
        .fetch_all(&mut *conn)
        .await
    }
}

/// One row of [`SupersedeDeltaRepository::claim_cache_rows`]:
/// `(id, belief, plausibility, pignistic_prob, classification)`.
pub type ClaimCacheRow = (Uuid, Option<f64>, Option<f64>, Option<f64>, Option<String>);
