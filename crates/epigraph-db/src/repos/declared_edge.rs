//! Putting a DECLARED edge back from a recorded before-image.
//!
//! An act that re-points or re-tenants an edge records the edge's tenancy
//! tuple first, and its reversal used to write that tuple back. For an edge
//! declared private (migrations 260 and 450) the tuple is not the record: it
//! is the declared groups together with the groups of the endpoints as they
//! were THEN. An endpoint may have left its group since, and migration 470
//! refuses a tuple naming a group nothing records (`TEN10`).
//!
//! So a reversal restores the DECLARATION, and the tuple is settled from it and
//! the endpoints' tenancy NOW ([`DeclaredEdge::settle`]). A group the old tuple
//! had only because an endpoint belonged to it is not put back once the
//! endpoint has left it; a declared one is. A group of the old tuple with no
//! known origin is refused ([`DeclaredEdge::restored`]), never dropped
//! silently: dropping it would widen the edge.
//!
//! An edge nobody declared, and a role projection edge, is not a
//! [`DeclaredEdge`]: its reversal is unchanged.

use crate::errors::DbError;
use crate::visibility::Viewer;
use sqlx::{PgConnection, Row};
use uuid::Uuid;

/// The reserved memberless group (migration 062) that marks a held edge (470).
const NOBODY: Uuid = Uuid::from_u128(0xdead);

/// What a [`DbError::Refused`] opens with when a reversal cannot put a declared
/// edge back. The rest names the edge, which the caller may not be able to read.
pub const UNSETTLED_EDGE_REFUSAL: &str = "a declared edge cannot be put back as recorded: ";

/// Why a before-image's tuple named the groups it did: recorded beside the
/// tuple, before the act.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EdgeOrigin {
    /// The declared owner, then the declared co-owner.
    pub declared: Vec<Uuid>,
    /// The groups of its private endpoints.
    pub endpoints: Vec<Uuid>,
}

/// A declared edge, with what its declaration and its endpoints say now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclaredEdge {
    /// The edge.
    pub id: Uuid,
    /// Its endpoints, `(id, type)`: the source, then the target.
    pub ends: [(Uuid, String); 2],
    /// Its tuple's groups now.
    pub tuple: Vec<Uuid>,
    /// Its declaration and its endpoints' groups now.
    pub origin: EdgeOrigin,
}

fn push(into: &mut Vec<Uuid>, more: &[Uuid]) {
    for g in more {
        if !into.contains(g) {
            into.push(*g);
        }
    }
}

fn same_set(a: &[Uuid], b: &[Uuid]) -> bool {
    a.iter().all(|g| b.contains(g)) && b.iter().all(|g| a.contains(g))
}

impl DeclaredEdge {
    /// Lock the declared edges that touch any of `nodes`, in id order, until
    /// the transaction ends. An act that computes an edge's tuple before it
    /// writes it calls this first, in a statement of its own: what it then
    /// reads was committed by any change of the other endpoint it waited for,
    /// and a later one waits. Read before the lock, a tuple can name a group
    /// that endpoint has left (470 refuses it, `TEN10`), and a declaration can
    /// miss a narrowing.
    ///
    /// It is the order in which an endpoint's change locks them
    /// (`epigraph_declared_edges_follow`, which runs before the re-meet
    /// triggers), so a change of one endpoint does not deadlock with this over
    /// an edge. Only the DECLARED ones: locking a derived edge before a
    /// declared one would reverse that order. A transaction that changes
    /// SEVERAL endpoints has no order across them, and can deadlock with this
    /// (40P01, one side rolled back).
    ///
    /// # Errors
    /// `DbError::QueryFailed` on a failed query, a lock timeout included.
    pub async fn lock_touching(conn: &mut PgConnection, nodes: &[Uuid]) -> Result<(), DbError> {
        sqlx::query(
            r#"-- VISIBILITY-EXEMPT: WRITE path, on a privileged session; ids only.
             SELECT id FROM edges
              WHERE (source_id = ANY($1) OR target_id = ANY($1))
                AND declared_owner_group_id IS NOT NULL
              ORDER BY id FOR NO KEY UPDATE"#,
        )
        .bind(nodes)
        .execute(&mut *conn)
        .await?;
        Ok(())
    }

    /// The edges among `ids` whose tenancy a declaration rules.
    ///
    /// # Errors
    /// `DbError::QueryFailed` on a failed query.
    pub async fn fetch(conn: &mut PgConnection, ids: &[Uuid]) -> Result<Vec<Self>, DbError> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let rows = sqlx::query(
            r#"-- VISIBILITY-EXEMPT: WRITE path, on a privileged session; ids and groups only.
             SELECT e.id, e.source_id, e.source_type::text, e.target_id, e.target_type::text,
                    e.owner_group_id, e.co_owner_group_id,
                    e.declared_owner_group_id, e.declared_co_owner_group_id,
                    (SELECT s.g FROM public.epigraph_node_tenancy(e.source_id, e.source_type) s
                      WHERE s.v = 'group'),
                    (SELECT t.g FROM public.epigraph_node_tenancy(e.target_id, e.target_type) t
                      WHERE t.v = 'group')
               FROM edges e
              WHERE e.id = ANY($1) AND e.visibility::text = 'group'
                AND e.declared_owner_group_id IS NOT NULL
                AND NOT COALESCE(e.properties
                                 @> '{"source": "role_assignments", "projection": true}'::jsonb,
                                 false)
              ORDER BY e.id"#,
        )
        .bind(ids)
        .fetch_all(&mut *conn)
        .await?;
        Ok(rows
            .iter()
            .map(|r| {
                let groups = |a: usize, b: usize| {
                    let mut out = Vec::new();
                    push(&mut out, r.get::<Option<Uuid>, _>(a).as_slice());
                    push(&mut out, r.get::<Option<Uuid>, _>(b).as_slice());
                    out
                };
                Self {
                    id: r.get(0),
                    ends: [(r.get(1), r.get(2)), (r.get(3), r.get(4))],
                    tuple: groups(5, 6),
                    origin: EdgeOrigin {
                        declared: groups(7, 8),
                        endpoints: groups(9, 10),
                    },
                }
            })
            .collect())
    }

    /// Refuse an edge whose tuple NOW names a group nothing records: one
    /// narrowed by its tuple alone (470 refuses to write such a tuple; an
    /// older row can have one). Settling it would drop that group.
    ///
    /// An act that re-points the edge first asks this BEFORE it does: the
    /// tuple may still carry the group of the end the edge is about to leave.
    ///
    /// # Errors
    /// The group, naming the edge.
    pub fn explained(&self, recorded: Option<&EdgeOrigin>) -> Result<(), String> {
        let (declared, known) = self.known(recorded);
        self.unexplained(&self.tuple, &declared, &known, "is")
            .map_err(|why| format!("{why} (if it need not, clear the group from its tuple)"))
    }

    /// The declaration this edge has once the before-image `(groups, recorded)`
    /// is put back: the one it has now and the recorded one together, so a
    /// reversal never drops a narrowing declared since. `groups` are the
    /// recorded tuple's (empty when it was public). `recorded` is `None` in an
    /// image written before origins were recorded.
    ///
    /// # Errors
    /// Why the edge cannot be put back, naming it: the recorded tuple has a
    /// group that is neither declared nor an endpoint's, or the two
    /// declarations name more than two groups.
    pub fn restored(
        &self,
        groups: &[Uuid],
        recorded: Option<&EdgeOrigin>,
    ) -> Result<Vec<Uuid>, String> {
        let (declared, known) = self.known(recorded);
        if declared.len() > 2 {
            return Err(format!(
                "edge {} is declared private to other groups now than when it was recorded, and \
                 an edge names at most two; its declaration is not restored",
                self.id
            ));
        }
        self.unexplained(groups, &declared, &known, "was recorded")?;
        Ok(declared)
    }

    /// The groups declared, and those of an endpoint, now or in `recorded`.
    fn known(&self, recorded: Option<&EdgeOrigin>) -> (Vec<Uuid>, Vec<Uuid>) {
        let mut declared = self.origin.declared.clone();
        let mut endpoints = self.origin.endpoints.clone();
        if let Some(r) = recorded {
            push(&mut declared, &r.declared);
            push(&mut endpoints, &r.endpoints);
        }
        (declared, endpoints)
    }

    fn unexplained(
        &self,
        groups: &[Uuid],
        declared: &[Uuid],
        endpoints: &[Uuid],
        when: &str,
    ) -> Result<(), String> {
        match groups
            .iter()
            .find(|g| **g != NOBODY && !declared.contains(g) && !endpoints.contains(g))
        {
            None => Ok(()),
            Some(g) => Err(format!(
                "edge {} {when} private to group {g} too, which is neither in its declaration nor \
                 known to be the group of an endpoint, so putting it back could widen it; if it \
                 must stay private to that group, set declared_co_owner_group_id on it and run \
                 this again",
                self.id
            )),
        }
    }

    /// The groups of the tuple `declared` and the endpoints give, the declared
    /// owner first: migration 470's rule, the hold included.
    fn settled(&self, declared: &[Uuid]) -> Vec<Uuid> {
        let mut all = declared.to_vec();
        push(&mut all, &self.origin.endpoints);
        if all.len() > 2 {
            all = vec![declared[0], NOBODY];
        }
        all
    }

    /// Whether the edge's tuple is the one its declaration and its endpoints
    /// give.
    #[must_use]
    pub fn is_settled(&self) -> bool {
        same_set(&self.tuple, &self.settled(&self.origin.declared))
    }

    /// Give the edge the declaration `declared` ([`Self::restored`]'s answer)
    /// and the tuple it and the endpoints, as `self` read them, give. Returns
    /// whether it wrote: `false` means only that both already stand. A write
    /// that matches no row is an error, never `false`.
    ///
    /// The write is bound by `viewer`: the bypass viewer of the maintenance
    /// session an un-mark or an operator reversal runs on, whose row security
    /// then decides alone; any other viewer writes only edges its groups may
    /// write.
    ///
    /// The tuple is computed here rather than asked of 470's guard, so the
    /// write is right on a database without it; the guard, where present,
    /// decides from the endpoints under the row lock.
    ///
    /// # Errors
    /// `DbError::QueryFailed` or `DbError::CheckViolation` on a failed write;
    /// `DbError::InvalidData` naming the edge when the write matched no row: the
    /// edge is gone, or is not `viewer`'s or the session's to write.
    pub async fn settle(
        &self,
        conn: &mut PgConnection,
        viewer: &Viewer,
        declared: &[Uuid],
    ) -> Result<bool, DbError> {
        let tuple = self.settled(declared);
        if same_set(declared, &self.origin.declared) && same_set(&tuple, &self.tuple) {
            return Ok(false);
        }
        let sql = viewer.splice_write(
            "UPDATE edges AS e \
                SET declared_owner_group_id = $2, declared_co_owner_group_id = $3, \
                    owner_group_id = $4, co_owner_group_id = $5 \
              WHERE e.id = $1 /* {WRITABLE:e} */",
            6,
        );
        let mut q = sqlx::query(&sql)
            .bind(self.id)
            .bind(declared[0])
            .bind(declared.get(1))
            .bind(tuple[0])
            .bind(tuple.get(1));
        if let Some(w) = viewer.writable_bind() {
            q = q.bind(w);
        }
        if q.execute(&mut *conn).await?.rows_affected() == 0 {
            return Err(DbError::InvalidData {
                reason: format!(
                    "declared edge {} was not settled: it is gone, or this session may not \
                     write it",
                    self.id
                ),
            });
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const H: Uuid = Uuid::from_u128(1);
    const K: Uuid = Uuid::from_u128(2);
    const G: Uuid = Uuid::from_u128(3);

    fn edge(declared: &[Uuid], endpoints: &[Uuid]) -> DeclaredEdge {
        DeclaredEdge {
            id: Uuid::from_u128(9),
            ends: [(H, "claim".into()), (K, "claim".into())],
            tuple: declared.to_vec(),
            origin: origin(declared, endpoints),
        }
    }

    fn origin(declared: &[Uuid], endpoints: &[Uuid]) -> EdgeOrigin {
        EdgeOrigin {
            declared: declared.to_vec(),
            endpoints: endpoints.to_vec(),
        }
    }

    #[test]
    fn a_former_endpoints_group_is_known_only_from_the_record() {
        let e = edge(&[H], &[]);
        let then = origin(&[H], &[G]);
        assert_eq!(e.restored(&[H, G], Some(&then)), Ok(vec![H]));
        let why = e.restored(&[H, G], None).expect_err("no record says why");
        assert!(why.contains(&e.id.to_string()), "{why}");
        // Known without a record while the endpoint is still there.
        assert_eq!(edge(&[H], &[G]).restored(&[H, G], None), Ok(vec![H]));
    }

    #[test]
    fn a_recorded_declaration_comes_back_and_an_unknown_group_is_refused() {
        let e = edge(&[H], &[]);
        assert_eq!(
            e.restored(&[H, K], Some(&origin(&[H, K], &[]))),
            Ok(vec![H, K])
        );
        assert!(e.restored(&[H, K], Some(&origin(&[H], &[G]))).is_err());
        // A narrowing made since is kept, and three declared groups do not fit.
        assert_eq!(
            edge(&[H, K], &[]).restored(&[H], Some(&origin(&[H], &[]))),
            Ok(vec![H, K])
        );
        assert!(edge(&[H, G], &[])
            .restored(&[H, K], Some(&origin(&[H, K], &[])))
            .is_err());
        // A held tuple's reserved group needs no origin.
        assert_eq!(e.restored(&[H, NOBODY], None), Ok(vec![H]));
    }

    #[test]
    fn a_group_on_the_tuple_now_needs_a_reason_too() {
        let narrowed = |declared: &[Uuid], endpoints: &[Uuid]| DeclaredEdge {
            tuple: vec![H, K],
            ..edge(declared, endpoints)
        };
        let why = narrowed(&[H], &[G]).explained(None).expect_err("K");
        assert!(why.contains(&K.to_string()), "{why}");
        assert!(narrowed(&[H], &[])
            .explained(Some(&origin(&[H], &[G])))
            .is_err());
        // Declared, or an endpoint's: now, or when it was recorded.
        assert_eq!(narrowed(&[H, K], &[]).explained(None), Ok(()));
        assert_eq!(narrowed(&[H], &[K]).explained(None), Ok(()));
        assert_eq!(
            narrowed(&[H], &[]).explained(Some(&origin(&[H, K], &[]))),
            Ok(())
        );
        assert_eq!(
            narrowed(&[H], &[]).explained(Some(&origin(&[H], &[K]))),
            Ok(())
        );
        let held = DeclaredEdge {
            tuple: vec![H, NOBODY],
            ..edge(&[H], &[])
        };
        assert_eq!(held.explained(None), Ok(()));
    }

    #[test]
    fn the_tuple_follows_the_declaration_and_the_endpoints() {
        assert_eq!(edge(&[H], &[G]).settled(&[H]), vec![H, G]);
        assert_eq!(edge(&[H], &[G]).settled(&[H, G]), vec![H, G]);
        assert_eq!(edge(&[H], &[G]).settled(&[H, K]), vec![H, NOBODY]);
        assert!(!edge(&[H], &[G]).is_settled());
        assert!(edge(&[H], &[H]).is_settled());
    }
}
