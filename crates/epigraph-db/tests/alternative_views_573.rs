//! Migration 573: the views `alternative_set` and `alt_set_decisions` read only
//! the `alternative_of` links in force, as `FactorRepository::bp_alternative_sets`
//! does.

use sqlx::PgPool;
use uuid::Uuid;

mod viewer_fixture;

use viewer_fixture::{seed_agent_with_group, seed_public_claim};

const MIGRATION: &str = include_str!("../../../migrations/573_alternative_views_in_force.sql");
const UNDO: &str = include_str!("../../../docs/runbooks/573-undo.sql");

async fn link(pool: &PgPool, a: Uuid, b: Uuid, offset: Option<&str>) {
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            valid_to) \
         VALUES ($1, 'claim', $2, 'claim', 'alternative_of', now() + $3::interval)",
    )
    .bind(a)
    .bind(b)
    .bind(offset)
    .execute(pool)
    .await
    .expect("alternative_of");
}

/// What `view` lists as the alternatives of `claim`, itself left out.
async fn members(pool: &PgPool, view: &str, claim: Uuid) -> Vec<Uuid> {
    sqlx::query_scalar(&format!(
        "SELECT m FROM {view} v, unnest(v.alt_members) m \
          WHERE v.claim_id = $1 AND m <> $1 ORDER BY m"
    ))
    .bind(claim)
    .fetch_all(pool)
    .await
    .expect("read the view")
}

/// `a - b` in force and `b - c` with `offset`: what each view gives for `a`
/// and `c`.
async fn assert_reads(pool: &PgPool, retired_counts: bool) {
    let (agent, _) = seed_agent_with_group(pool, "alternatives").await;
    for offset in [None, Some("-1 second"), Some("1 hour")] {
        let mut ids = Vec::new();
        for name in ["a", "b", "c"] {
            ids.push(seed_public_claim(pool, agent, name).await);
        }
        let [a, b, c] = ids[..] else {
            unreachable!("three claims");
        };
        link(pool, a, b, None).await;
        link(pool, b, c, offset).await;
        let joined = retired_counts || offset != Some("-1 second");
        let mut of_a = if joined { vec![b, c] } else { vec![b] };
        let mut of_c = if joined { vec![a, b] } else { Vec::new() };
        of_a.sort();
        of_c.sort();
        for view in ["alternative_set", "alt_set_decisions"] {
            assert_eq!(members(pool, view, a).await, of_a, "{view} {offset:?}");
            assert_eq!(members(pool, view, c).await, of_c, "{view} {offset:?}");
        }
    }
}

/// Both views run with the reader's rights (migration 077): replacing a view
/// clears that option unless the statement names it.
async fn assert_reader_rights(pool: &PgPool) {
    let options: Vec<(String, Option<Vec<String>>)> = sqlx::query_as(
        "SELECT relname::text, reloptions FROM pg_class \
          WHERE oid IN ('public.alternative_set'::regclass, \
                        'public.alt_set_decisions'::regclass) \
          ORDER BY relname",
    )
    .fetch_all(pool)
    .await
    .expect("reloptions");
    assert_eq!(options.len(), 2);
    for (view, options) in options {
        assert_eq!(
            options.as_deref(),
            Some(&["security_invoker=true".to_string()][..]),
            "{view}"
        );
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_views_leave_out_a_retired_alternative(pool: PgPool) {
    assert_reads(&pool, false).await;
    assert_reader_rights(&pool).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_573_undo_restores_042s_view_and_573_reapplies(pool: PgPool) {
    sqlx::raw_sql(UNDO).execute(&pool).await.expect("undo");
    assert_reads(&pool, true).await;
    assert_reader_rights(&pool).await;
    sqlx::raw_sql(MIGRATION).execute(&pool).await.expect("573");
    assert_reads(&pool, false).await;
    assert_reader_rights(&pool).await;
}
