//! The cascading foreign keys of the neighbourhood tables (migration 026) each
//! have an index that starts with the referencing column.
//!
//! PostgreSQL indexes the referenced side of a foreign key only. Each cascade
//! step looks the referencing rows up by that one column, so without such an
//! index a delete of a theme, a run or a claim reads the whole table once per
//! deleted row. An index whose FIRST column is another one (026's
//! `(run_id, neighborhood_id)`, the primary keys' `(run_id, ...)`) does not
//! serve that lookup. Migrations 532 to 535 add the four that were missing.

use sqlx::PgPool;

/// The one cascading key without such an index, on purpose. A theme has few
/// neighbourhoods, so the table is a fraction of the other two, and the lookup
/// is answered from 026's small `(run_id, theme_id)` index: with 60,000
/// neighbourhoods an index of its own took 3 ms off a 107 ms delete of 50
/// themes.
const WITHOUT: &[&str] = &["graph_neighborhoods.theme_id"];

/// Each index file with its undo and the key it serves.
const FILES: &[(&str, &str, &str)] = &[
    (
        include_str!("../../../migrations/532_idx_claim_neighborhood_membership_neighborhood.sql"),
        include_str!("../../../docs/runbooks/532-undo.sql"),
        "claim_neighborhood_membership.neighborhood_id",
    ),
    (
        include_str!("../../../migrations/533_idx_claim_neighborhood_membership_claim.sql"),
        include_str!("../../../docs/runbooks/533-undo.sql"),
        "claim_neighborhood_membership.claim_id",
    ),
    (
        include_str!("../../../migrations/534_idx_neighborhood_edges_a.sql"),
        include_str!("../../../docs/runbooks/534-undo.sql"),
        "neighborhood_edges.neighborhood_a",
    ),
    (
        include_str!("../../../migrations/535_idx_neighborhood_edges_b.sql"),
        include_str!("../../../docs/runbooks/535-undo.sql"),
        "neighborhood_edges.neighborhood_b",
    ),
];

/// Every `ON DELETE CASCADE` key of the three tables, and whether a valid,
/// whole-table btree index leads with its column.
const CASCADE_KEYS: &str = "\
    SELECT c.conrelid::regclass::text || '.' || a.attname, \
           EXISTS (SELECT 1 FROM pg_index i \
                     JOIN pg_class ic ON ic.oid = i.indexrelid \
                     JOIN pg_am am ON am.oid = ic.relam \
                    WHERE i.indrelid = c.conrelid AND i.indkey[0] = c.conkey[1] \
                      AND i.indisvalid AND i.indpred IS NULL AND am.amname = 'btree') \
      FROM pg_constraint c \
      JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = c.conkey[1] \
     WHERE c.contype = 'f' AND c.confdeltype = 'c' AND cardinality(c.conkey) = 1 \
       AND c.conrelid IN ('public.graph_neighborhoods'::regclass, \
                          'public.claim_neighborhood_membership'::regclass, \
                          'public.neighborhood_edges'::regclass) \
     ORDER BY 1";

async fn keys(pool: &PgPool) -> Vec<(String, bool)> {
    sqlx::query_as(CASCADE_KEYS)
        .fetch_all(pool)
        .await
        .expect("read the foreign keys")
}

/// The cascading keys no index starts with.
async fn bare(pool: &PgPool) -> Vec<String> {
    keys(pool)
        .await
        .into_iter()
        .filter(|(_, indexed)| !indexed)
        .map(|(name, _)| name)
        .collect()
}

#[sqlx::test(migrations = "../../migrations")]
async fn every_cascading_key_has_an_index_that_starts_with_it(pool: PgPool) {
    let names: Vec<String> = keys(&pool)
        .await
        .into_iter()
        .map(|(name, _)| name)
        .collect();
    assert_eq!(
        names,
        [
            "claim_neighborhood_membership.claim_id",
            "claim_neighborhood_membership.neighborhood_id",
            "graph_neighborhoods.run_id",
            "graph_neighborhoods.theme_id",
            "neighborhood_edges.neighborhood_a",
            "neighborhood_edges.neighborhood_b",
        ],
        "CALIBRATION: the cascading keys of the neighbourhood tables"
    );
    assert_eq!(
        bare(&pool).await,
        WITHOUT,
        "no index starts with these keys: each deleted parent row reads the whole table"
    );
}

/// Each undo takes out the index of its own key and no other, and each file
/// puts it back. Both run twice: a repeat changes nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn each_file_and_its_undo_change_one_key(pool: PgPool) {
    for (file, undo, key) in FILES {
        let mut without: Vec<String> = WITHOUT.iter().map(ToString::to_string).collect();
        without.push((*key).to_string());
        without.sort();
        for time in ["first", "second"] {
            sqlx::raw_sql(undo)
                .execute(&pool)
                .await
                .unwrap_or_else(|e| panic!("the undo for {key}, {time} time: {e}"));
            assert_eq!(bare(&pool).await, without, "undone, {time} time");
        }
        for time in ["first", "second"] {
            sqlx::raw_sql(file)
                .execute(&pool)
                .await
                .unwrap_or_else(|e| panic!("the index for {key}, {time} time: {e}"));
            assert_eq!(bare(&pool).await, WITHOUT, "applied, {time} time");
        }
    }
}
