//! Declared edges in a manifest and its reversal.
//!
//! A reversal writes every recorded row back on its recorded tuple. For an
//! edge declared private (migrations 260, 450) the record is the declaration,
//! and the tuple follows from it and the endpoints as they are NOW, so every
//! reversal here restores the declaration and settles the tuple
//! ([`epigraph_db::DeclaredEdge`] has the rule and its reasons). A recorded
//! tuple with a group of unknown origin holds the edge's claims, by name.
//!
//! The compare-and-swap on the tuple is not applied to such an edge: the
//! guard of migration 450 keeps it within its declaration whoever moves its
//! endpoints, and a tuple that followed an endpoint is not another writer's
//! decision.

use super::manifest::Record;
use super::tables::RowKey;
use anyhow::Context;
use epigraph_db::visibility::Viewer;
use epigraph_db::{DeclaredEdge, EdgeOrigin};
use sqlx::PgConnection;
use std::collections::BTreeMap;
use uuid::Uuid;

/// An edge record's id: the id itself, or the `id` of `reown-workflows`'
/// shape object.
fn edge_id(r: &Record) -> Option<Uuid> {
    r.id.as_str()
        .or_else(|| r.id.get("id").and_then(serde_json::Value::as_str))
        .and_then(|s| Uuid::parse_str(s).ok())
}

/// Record, on every PRIOR record of a declared edge, where its tuple's groups
/// come from. Called before the write the records describe.
///
/// # Errors
/// The read fails.
pub(super) async fn record_origins(
    conn: &mut PgConnection,
    records: &mut [Record],
) -> anyhow::Result<()> {
    let ids: Vec<Uuid> = records
        .iter()
        .filter(|r| r.table == "edges")
        .filter_map(edge_id)
        .collect();
    let mut origins: BTreeMap<Uuid, EdgeOrigin> = DeclaredEdge::fetch(conn, &ids)
        .await
        .context("reading the declarations of the edges to record")?
        .into_iter()
        .map(|e| (e.id, e.origin))
        .collect();
    for r in records.iter_mut().filter(|r| r.table == "edges") {
        r.origin = edge_id(r).and_then(|id| origins.remove(&id));
    }
    Ok(())
}

/// The declared edges a reversal puts back, each with its prior record.
pub(super) struct Restore(BTreeMap<RowKey, (DeclaredEdge, Record)>);

impl Restore {
    /// The declared edges among `keys` that `prior` records.
    ///
    /// A manifest written before origins were recorded says less of why a
    /// tuple named a group, but its own record of an ENDPOINT does: the group
    /// that endpoint had then. So a recorded endpoint's group counts as known.
    ///
    /// # Errors
    /// The read fails.
    pub(super) async fn read<'a>(
        conn: &mut PgConnection,
        keys: impl Iterator<Item = &'a RowKey>,
        prior: impl Fn(&RowKey) -> Option<Record>,
    ) -> anyhow::Result<Self> {
        let mut out = BTreeMap::new();
        for (k, edge) in fetch(conn, keys).await? {
            let Some(mut rec) = prior(&k) else {
                continue;
            };
            let origin = rec.origin.get_or_insert_with(EdgeOrigin::default);
            for (id, ty) in &edge.ends {
                let table = match ty.as_str() {
                    "claim" => "claims",
                    "workflow" => "workflows",
                    "evidence" => "evidence",
                    _ => continue,
                };
                if let Some(end) = prior(&(table.to_string(), id.to_string())) {
                    if end.visibility == "group" {
                        origin.endpoints.push(end.owner_group_id);
                    }
                }
            }
            out.insert(k, (edge, rec));
        }
        Ok(Self(out))
    }

    pub(super) fn contains(&self, k: &RowKey) -> bool {
        self.0.contains_key(k)
    }

    /// Why the declared edge `k` cannot be put back, naming it.
    pub(super) fn refusal(&self, k: &RowKey) -> Option<String> {
        self.0
            .get(k)
            .and_then(|(edge, rec)| restored(edge, rec).err())
    }

    /// Restore the declaration of each declared edge among `keys` and settle
    /// its tuple from the endpoints as they are now, on the maintenance
    /// session `viewer` belongs to. Returns the number of rows written: an edge
    /// already on its declaration and its tuple is not one of them.
    ///
    /// # Errors
    /// An edge [`Self::refusal`] names, one that is gone or that the session
    /// may not write (the batch rolls back), or a failed statement.
    pub(super) async fn settle<'a>(
        &self,
        conn: &mut PgConnection,
        viewer: &Viewer,
        keys: impl Iterator<Item = &'a RowKey>,
    ) -> anyhow::Result<i64> {
        let mut written = 0;
        for (k, edge) in fetch(conn, keys.filter(|k| self.contains(k))).await? {
            // Decided from the edge as `read` found it, before any endpoint
            // moved; settled from the endpoints as they are after.
            let (found, rec) = &self.0[&k];
            let declared = restored(found, rec).map_err(anyhow::Error::msg)?;
            if edge
                .settle(conn, viewer, &declared)
                .await
                .with_context(|| format!("settling declared edge {}", edge.id))?
            {
                written += 1;
            }
        }
        Ok(written)
    }

    /// The declared edges among `keys` that are not on the tuple their
    /// declaration and their endpoints give, or lost a declared group.
    ///
    /// # Errors
    /// The read fails.
    pub(super) async fn violations<'a>(
        &self,
        conn: &mut PgConnection,
        keys: impl Iterator<Item = &'a RowKey>,
    ) -> anyhow::Result<Vec<String>> {
        let keys: Vec<&RowKey> = keys.filter(|k| self.contains(k)).collect();
        let now = fetch(conn, keys.iter().copied()).await?;
        Ok(keys
            .into_iter()
            .filter(|k| {
                let want = &self.0[*k].0.origin.declared;
                !now.get(*k).is_some_and(|e| {
                    e.is_settled() && want.iter().all(|g| e.origin.declared.contains(g))
                })
            })
            .map(|k| {
                format!(
                    "declared edge {} ended as {:?}, not on the tuple its declaration and its \
                     endpoints give",
                    k.1,
                    now.get(k)
                )
            })
            .collect())
    }
}

/// The declared edges among `keys`, as they are now.
async fn fetch<'a>(
    conn: &mut PgConnection,
    keys: impl Iterator<Item = &'a RowKey>,
) -> anyhow::Result<BTreeMap<RowKey, DeclaredEdge>> {
    let ids: Vec<Uuid> = keys
        .filter(|k| k.0 == "edges")
        .filter_map(|k| Uuid::parse_str(&k.1).ok())
        .collect();
    Ok(DeclaredEdge::fetch(conn, &ids)
        .await
        .context("reading the declared edges")?
        .into_iter()
        .map(|e| (("edges".to_string(), e.id.to_string()), e))
        .collect())
}

/// The declaration `edge` has once `rec` is put back, or why it cannot be.
fn restored(edge: &DeclaredEdge, rec: &Record) -> Result<Vec<Uuid>, String> {
    let groups: Vec<Uuid> = if rec.visibility == "public" {
        Vec::new()
    } else {
        std::iter::once(rec.owner_group_id)
            .chain(rec.co_owner_group_id.flatten())
            .collect()
    };
    edge.explained(rec.origin.as_ref())
        .and_then(|()| edge.restored(&groups, rec.origin.as_ref()))
        .map_err(|why| format!("{why}; not reversing"))
}
