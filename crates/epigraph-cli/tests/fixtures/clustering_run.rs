//! A scheduled clustering run in the reversal tests of the tenancy movers,
//! written by the repository functions the job itself calls: included by
//! `#[path]`, not a test target.
#![allow(dead_code)] // each includer uses a part of it

use epigraph_db::repos::cluster_neighborhood::{ClusterNeighborhoodRepository, NewNeighborhood};
use epigraph_db::repos::cluster_run::{ClusterRunRepository, NewGraphCluster};
use sqlx::PgPool;
use std::collections::BTreeMap;
use uuid::Uuid;

/// The two tables a run writes one row per claim to.
pub const TABLES: [&str; 2] = ["claim_cluster_membership", "claim_neighborhood_membership"];

/// One run over every current claim: one cluster and one neighbourhood, each
/// holding all of them. Returns the run id.
pub async fn run(pool: &PgPool) -> Uuid {
    let run_id = Uuid::new_v4();
    let members: Vec<Uuid> = ClusterRunRepository::louvain_claim_nodes(pool)
        .await
        .expect("the run's claims")
        .into_iter()
        .map(|n| n.id)
        .collect();
    let cluster = NewGraphCluster {
        id: Uuid::new_v4(),
        label: "all".into(),
        size: i32::try_from(members.len()).expect("size"),
        mean_betp: None,
        dominant_frame_id: None,
    };
    let rows: Vec<(Uuid, Uuid)> = members.iter().map(|c| (*c, cluster.id)).collect();
    ClusterRunRepository::write_louvain_clusters(pool, run_id, &[cluster], false, &rows, None)
        .await
        .expect("write the clusters");
    let theme: Uuid =
        sqlx::query_scalar("INSERT INTO claim_themes (label) VALUES ($1) RETURNING id")
            .bind(format!("theme of run {run_id}"))
            .fetch_one(pool)
            .await
            .expect("seed a theme");
    let hood = NewNeighborhood {
        id: Uuid::new_v4(),
        label: "all".into(),
        mean_betp: None,
        dominant_frame_id: None,
        members,
    };
    ClusterNeighborhoodRepository::write_neighborhoods(pool, run_id, theme, &[hood])
        .await
        .expect("write the neighbourhoods");
    run_id
}

/// The retention sweep, keeping no run.
pub async fn sweep_every_run(pool: &PgPool) {
    ClusterRunRepository::gc_louvain_runs(pool, 0)
        .await
        .expect("the retention sweep");
    for t in TABLES {
        let n: i64 = sqlx::query_scalar(&format!("SELECT count(*) FROM {t}"))
            .fetch_one(pool)
            .await
            .expect("count");
        assert_eq!(n, 0, "PREMISE: the sweep left rows in {t}");
    }
}

/// Assert that `claim` has one row of run `run_id` in each table, on `want`.
pub async fn assert_rows(
    pool: &PgPool,
    run_id: Uuid,
    claim: Uuid,
    want: &(Uuid, String),
    what: &str,
) {
    for t in TABLES {
        let got: Vec<(Uuid, String)> = sqlx::query_as(&format!(
            "SELECT owner_group_id, visibility::text FROM {t} WHERE run_id = $1 AND claim_id = $2"
        ))
        .bind(run_id)
        .bind(claim)
        .fetch_all(pool)
        .await
        .expect("membership rows");
        assert_eq!(got, vec![want.clone()], "{what}: {t} of claim {claim}");
    }
}

/// Every row of both tables, as text.
pub async fn rows(pool: &PgPool) -> BTreeMap<String, Vec<String>> {
    let mut out = BTreeMap::new();
    for t in TABLES {
        let r: Vec<String> =
            sqlx::query_scalar(&format!("SELECT to_jsonb(t)::text FROM {t} t ORDER BY 1"))
                .fetch_all(pool)
                .await
                .expect("rows");
        out.insert(t.to_string(), r);
    }
    out
}

/// Put `claim`'s row of run `run_id` in `table` on `(owner, visibility)`.
pub async fn set_row(
    pool: &PgPool,
    table: &str,
    run_id: Uuid,
    claim: Uuid,
    (owner, visibility): &(Uuid, String),
) {
    let n = sqlx::query(&format!(
        "UPDATE {table} SET owner_group_id = $3, visibility = $4 \
          WHERE run_id = $1 AND claim_id = $2"
    ))
    .bind(run_id)
    .bind(claim)
    .bind(owner)
    .bind(visibility)
    .execute(pool)
    .await
    .expect("set a membership row")
    .rows_affected();
    assert_eq!(n, 1, "{table}: one row of the run");
}
