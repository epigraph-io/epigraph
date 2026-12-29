//! `delete_empty_centroids`: the stored cluster centroids with no member.
//!
//! A clustering run stores one `cluster_centroids` row per cluster.
//! `claim_clusters` keeps ONE row per claim over all runs, so a later run takes
//! an earlier run's members away, and a split moves a cluster's members to new
//! ids. Either way the old centroid stays, a mean of nothing, and
//! `scripts/cluster_claims.py --assign-only` would still place claims by it.
//!
//! # What is kept
//!
//! The newest run (by `created_at`, as the script picks it) may be seeded and
//! not assigned yet, or be in its first assignment: its counts are written at
//! the end. So a memberless centroid of that run goes only when its
//! `claim_count` says it had members once.
//!
//! The newest run also never loses all its centroids: `--assign-only` would go
//! on with an older run and not say so. When every one of them could go (a run
//! that stores no centroids took all the members), they all stay.
//!
//! Both kinds are reported as kept, with why. Neither covers a run that is
//! being assigned AGAIN: the script holds the centroids in memory, and one
//! deleted meanwhile leaves members without a centroid. Do not apply while a
//! clustering script runs.
//!
//! `epigraph-operator privatization purge-sealed-centroids` is another pass: it
//! also takes centroids that still have SOME members, and it needs DELETE on
//! `claim_clusters`, which the maintenance role does not hold.

use anyhow::Context;
use epigraph_db::repos::security_event::{SecurityEventRepository, SecurityEventRow};
use sqlx::{Connection, PgConnection};
use uuid::Uuid;

/// The `security_events.event_type` of an applied run.
pub const DELETED_EVENT: &str = "operator.empty_centroids_deleted";

/// How long an applied run waits for a clustering write to finish.
pub const LOCK_TIMEOUT: &str = "10s";

/// A stored centroid whose cluster has no member.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow, serde::Serialize)]
pub struct EmptyCentroid {
    pub cluster_run_id: Uuid,
    pub cluster_id: i32,
    /// The members it had when its run was last assigned.
    pub claim_count: i32,
}

/// A memberless centroid of the newest run that stays, and why.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Kept {
    #[serde(flatten)]
    pub centroid: EmptyCentroid,
    pub why: &'static str,
}

/// What a run found.
#[derive(Debug, Default)]
pub struct Found {
    /// Deleted, or in a dry run what `--apply` would delete.
    pub deleted: Vec<EmptyCentroid>,
    /// See the module documentation.
    pub kept: Vec<Kept>,
}

/// The memberless centroids, those that go and those that are kept.
async fn find(conn: &mut PgConnection) -> anyhow::Result<Found> {
    let rows: Vec<(Uuid, i32, i32, bool, bool)> = sqlx::query_as(
        "-- VISIBILITY-EXEMPT: maintenance count of cluster members; returns run ids, cluster
         -- numbers and counts, no claim.
         WITH c AS (
             SELECT cc.cluster_run_id, cc.cluster_id, cc.claim_count,
                    cc.cluster_run_id = (SELECT n.cluster_run_id FROM cluster_centroids n
                                          ORDER BY n.created_at DESC, n.id LIMIT 1) AS newest,
                    EXISTS (SELECT 1 FROM claim_clusters m
                             WHERE m.cluster_run_id = cc.cluster_run_id
                               AND m.cluster_id = cc.cluster_id) AS has_member
               FROM cluster_centroids cc)
         SELECT c.cluster_run_id, c.cluster_id, c.claim_count,
                c.newest AND c.claim_count = 0 AS waits,
                c.newest AND NOT EXISTS (SELECT 1 FROM c o
                                          WHERE o.newest AND (o.has_member OR o.claim_count = 0))
                    AS last
           FROM c
          WHERE NOT c.has_member
          ORDER BY c.cluster_run_id, c.cluster_id",
    )
    .fetch_all(&mut *conn)
    .await
    .context("reading the centroids")?;
    let mut found = Found::default();
    for (cluster_run_id, cluster_id, claim_count, waits, last) in rows {
        let centroid = EmptyCentroid {
            cluster_run_id,
            cluster_id,
            claim_count,
        };
        let why = if waits {
            "waits for its first assignment"
        } else if last {
            "the newest run would keep no centroid"
        } else {
            found.deleted.push(centroid);
            continue;
        };
        found.kept.push(Kept { centroid, why });
    }
    Ok(found)
}

/// Find the centroids without members and, with `apply` (the reason, recorded
/// in the audit row), delete them in one transaction.
///
/// `conn` must bypass row security: a membership it cannot see would make a
/// cluster look empty. An applied run holds `claim_clusters` against writers
/// from before it looks until it commits, so no member arrives in between. A
/// run that finds nothing writes nothing.
///
/// # Errors
/// A blank reason, a lock not had within [`LOCK_TIMEOUT`], the missing DELETE
/// grant (migration 560) or another database error; nothing is written then.
pub async fn run(conn: &mut PgConnection, apply: Option<&str>) -> anyhow::Result<Found> {
    let Some(reason) = apply else {
        return find(conn).await;
    };
    if reason.trim().is_empty() {
        anyhow::bail!("--reason must say why (it is recorded in the audit row); nothing was done");
    }
    let mut tx = conn.begin().await.context("begin")?;
    sqlx::query("SELECT set_config('lock_timeout', $1, true)")
        .bind(LOCK_TIMEOUT)
        .execute(&mut *tx)
        .await?;
    sqlx::query("LOCK TABLE claim_clusters IN SHARE MODE")
        .execute(&mut *tx)
        .await
        .context("waiting for the writers of claim_clusters; nothing was deleted")?;
    let found = find(&mut tx).await?;
    if found.deleted.is_empty() {
        tx.rollback().await.context("rollback")?;
        return Ok(found);
    }
    let (runs, clusters): (Vec<Uuid>, Vec<i32>) = found
        .deleted
        .iter()
        .map(|c| (c.cluster_run_id, c.cluster_id))
        .unzip();
    let gone = sqlx::query(
        "DELETE FROM cluster_centroids cc USING unnest($1::uuid[], $2::int[]) AS d(run, cluster)
          WHERE cc.cluster_run_id = d.run AND cc.cluster_id = d.cluster",
    )
    .bind(&runs)
    .bind(&clusters)
    .execute(&mut *tx)
    .await
    .context("deleting the centroids (a 42501 means migration 560's grant is missing)")?
    .rows_affected();
    anyhow::ensure!(
        gone == found.deleted.len() as u64,
        "{gone} rows would go where {} were found; nothing was deleted",
        found.deleted.len()
    );
    let session_user: String = sqlx::query_scalar("SELECT session_user::text")
        .fetch_one(&mut *tx)
        .await?;
    let op = crate::operator::client_scope::Operator::of_this_process(session_user);
    let (client_addr, _) = SecurityEventRepository::connection_origin_conn(&mut tx).await?;
    SecurityEventRepository::log_conn(
        &mut tx,
        &SecurityEventRow {
            id: Uuid::new_v4(),
            event_type: DELETED_EVENT.to_string(),
            agent_id: None,
            success: Some(true),
            details: serde_json::json!({
                "command": "delete_empty_centroids",
                "operator": {
                    "session_user": op.session_user,
                    "os_user": op.os_user,
                    "process_uid": op.process_uid,
                    "login_uid": op.login_uid,
                },
                "deleted": found.deleted,
                "reason": reason,
            }),
            ip_address: client_addr,
            user_agent: None,
            correlation_id: None,
            created_at: chrono::Utc::now(),
        },
    )
    .await
    .context("writing the audit row")?;
    tx.commit().await.context("commit")?;
    Ok(found)
}
