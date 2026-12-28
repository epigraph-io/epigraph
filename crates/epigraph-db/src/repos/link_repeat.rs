//! Repeated links, and whether the fact they state is already counted.
//!
//! `edges` may hold one claim-to-claim fact more than once (`POST
//! /api/v1/edges` inserts a repeat unless asked not to). Each row has its own
//! belief entry (`mass_functions`, the edge's slot), so an entry on a second
//! row counts the fact a second time.
//!
//! A repeat is what the link writers' dedup probe finds
//! ([`EdgeRepository::create_if_not_exists`] and the symmetric creates): the
//! same ends and the same relationship, in either stored spelling
//! (`relationship_spellings`), and either way round for a symmetric one
//! (`is_symmetric_claim_relationship`, `alternative_of`). [`states_same_link_sql`]
//! is that rule as a predicate over two rows; `tests/link_repeat.rs` holds it
//! against those writers. The two places that give a link that exists already
//! its entry, the wire's wake-up (`epigraph_engine::edge_factor`) and
//! `backfill_factors --phase missing-factors`, ask
//! [`EdgeRepository::counted_repeat_locked_conn`] first.

use std::collections::BTreeSet;

use epigraph_core::edge::relationships::{
    canonical_relationship, is_symmetric_claim_relationship, CASE_FOLDED_RELATIONSHIPS,
    SYMMETRIC_CLAIM_RELATIONSHIPS,
};
use uuid::Uuid;

use crate::errors::DbError;
use crate::repos::edge::EdgeRepository;
use crate::repos::mass_function::MassFunctionRepository;
use crate::visibility::Viewer;

/// `'a', 'b'`: relationship names of this crate's constants as SQL literals.
fn literals(names: &[&str]) -> String {
    names
        .iter()
        .map(|n| format!("'{n}'"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Whether the relationship of the row `alias` is the same either way round.
fn either_way_round_sql(alias: &str) -> String {
    format!(
        "(lower({alias}.relationship) IN ({}) OR {alias}.relationship = 'alternative_of')",
        literals(SYMMETRIC_CLAIM_RELATIONSHIPS)
    )
}

/// Whether the claim-to-claim rows `a` and `b` of `edges` state one link: the
/// module's rule. It does not look at either row's state.
#[must_use]
pub fn states_same_link_sql(a: &str, b: &str) -> String {
    format!(
        "({a}.source_type = 'claim' AND {a}.target_type = 'claim' \
          AND {b}.source_type = 'claim' AND {b}.target_type = 'claim' \
          AND ({a}.relationship = {b}.relationship \
               OR (lower({a}.relationship) = lower({b}.relationship) \
                   AND lower({a}.relationship) IN ({folded}))) \
          AND (({a}.source_id = {b}.source_id AND {a}.target_id = {b}.target_id) \
               OR ({a}.source_id = {b}.target_id AND {a}.target_id = {b}.source_id \
                   AND {either})))",
        folded = literals(CASE_FOLDED_RELATIONSHIPS),
        either = either_way_round_sql(a),
    )
}

/// The oldest OTHER link that repeats the row `e` of `edges` and holds the
/// fact's belief entry, as a scalar subquery; NULL when there is none.
///
/// The other link is committed and in force by the clock (not by the
/// transaction's start: the caller may have waited for a retraction). An entry
/// that was withdrawn counts as held, as it does for the link's own slot
/// ([`MassFunctionRepository::exists_for_edge`]): it was taken out on purpose.
/// A link that fewer people read than `e` does not count: its entry stays out
/// of a belief they all read, so `e`'s fact is not counted there.
#[must_use]
pub fn counted_repeat_sql() -> String {
    format!(
        "(SELECT o.id FROM edges o \
           WHERE o.id <> e.id AND {same} \
             AND o.candidate_state = 'committed' \
             AND (o.valid_to IS NULL OR o.valid_to > clock_timestamp()) \
             AND (o.visibility = 'public' \
                  OR (o.visibility = e.visibility \
                      AND o.owner_group_id = e.owner_group_id \
                      AND o.co_owner_group_id IS NOT DISTINCT FROM e.co_owner_group_id)) \
             AND EXISTS (SELECT 1 FROM mass_functions mf \
                          WHERE mf.slot_kind = 'edge' AND mf.slot_id = o.id) \
           ORDER BY o.created_at, o.id LIMIT 1)",
        same = states_same_link_sql("e", "o"),
    )
}

/// Key class of the lock per link: the first key of
/// `pg_advisory_xact_lock(hashtext(LINK_FACT_LOCK), hashtext(<link key>))`.
const LINK_FACT_LOCK: &str = "epigraph.link_fact";

/// The key of the lock on the symmetric claim-to-claim link between `a` and
/// `b`: one for both directions and for every spelling of the relationship.
/// A writer that locks a link to create it uses this key and this class too, so
/// that creating it and giving it its belief entry are under one lock.
pub(crate) fn symmetric_link_key(a: Uuid, b: Uuid, relationship: &str) -> String {
    let relationship = canonical_relationship(relationship);
    format!("{} {relationship} {}", a.min(b), a.max(b))
}

/// Lock each of `keys` ([`symmetric_link_key`]), EXCLUSIVE, in the order of the
/// keys: one order for every writer, however it lists its links.
async fn lock_pairs(conn: &mut sqlx::PgConnection, keys: BTreeSet<String>) -> Result<(), DbError> {
    for key in keys {
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1), hashtext($2))")
            .bind(LINK_FACT_LOCK)
            .bind(key)
            .execute(&mut *conn)
            .await?;
    }
    Ok(())
}

impl EdgeRepository {
    /// The pair lock of each symmetric link among `links` (claim source, claim
    /// target, relationship), to the end of the transaction: what
    /// [`Self::counted_repeat_locked_conn`] takes for one link. The others are
    /// passed over.
    ///
    /// Two copies of a symmetric link can have different targets, so the target
    /// claim's lock does not order their writers; this one does.
    ///
    /// **Lock order, each step in one order for every writer:**
    ///
    /// 1. the link locks of the ends (`lock_link_endpoints`), by claim id;
    /// 2. the links' own locks, by key: first one that a create-or-get takes to
    ///    store its link once, then this one. For a symmetric link both are the
    ///    same lock (`symmetric_link_key`), so a writer that has it from the
    ///    create does not wait again when it asks about the entry;
    /// 3. claim rows, by id; then edge rows, then belief entries
    ///    ([`MassFunctionRepository::lock_claim_for_refold`]).
    ///
    /// A transaction that asks about several links, or that locks claim rows
    /// before it asks, calls this between 1 and 3 with all of its links. A
    /// supersession, a marked duplicate, a consolidation and a seal take no
    /// link's own lock, so none of them can be waited for in a circle through
    /// it.
    ///
    /// # Errors
    /// Returns [`DbError::QueryFailed`] on database errors (a `lock_timeout`
    /// included).
    pub async fn lock_symmetric_pairs_conn(
        conn: &mut sqlx::PgConnection,
        links: &[(Uuid, Uuid, &str)],
    ) -> Result<(), DbError> {
        let keys = links
            .iter()
            .filter(|(_, _, r)| is_symmetric_claim_relationship(r) || *r == "alternative_of")
            .map(|&(source, target, relationship)| symmetric_link_key(source, target, relationship))
            .collect();
        lock_pairs(conn, keys).await
    }

    /// The other link that already holds the belief entry of the fact
    /// `edge_id` states ([`counted_repeat_sql`]), or `None`: whether an entry
    /// on `edge_id` would count that fact twice.
    ///
    /// Decided under the locks every entry of the fact is written under, held
    /// to the end of the caller's transaction: for a symmetric link, whose
    /// repeats may have the other end as target, the pair's
    /// ([`Self::lock_symmetric_pairs_conn`], which states the order), then the
    /// target claim's row ([`MassFunctionRepository::lock_claim_for_refold`]).
    /// The look is a statement of its own, so it sees what the locks waited
    /// for. In a transaction only; the caller stores its entry in the same one.
    ///
    /// A link that nothing repeats takes no lock and is answered at once. A
    /// copy stored after that look is a new link, whose writer gives it its
    /// entry or, finding this one, does not store it.
    ///
    /// The session's row security applies: a link the session cannot read is
    /// not found, as the writers' own probe does not find it.
    ///
    /// Two limits of the answer:
    ///
    /// * It says that a copy HOLDS an entry, not on which claim. A supersession
    ///   moves a link to the new claim and leaves the entry on the old one; the
    ///   copy still counts here, though the present target has no entry.
    /// * It is given once. When the copy it names is retired later, the fact
    ///   has no entry in force until a link that states it is asserted again or
    ///   `backfill_factors --phase missing-factors` is run on one; the factor
    ///   audit lists it.
    ///
    /// # Errors
    /// Returns [`DbError::QueryFailed`] on database errors.
    pub async fn counted_repeat_locked_conn(
        conn: &mut sqlx::PgConnection,
        viewer: &Viewer,
        edge_id: Uuid,
    ) -> Result<Option<Uuid>, DbError> {
        let ends: Option<(Uuid, Uuid, String, bool)> = sqlx::query_as(&format!(
            "-- VISIBILITY-EXEMPT: dedup probe inside a WRITE path.\n\
             SELECT e.source_id, e.target_id, e.relationship::text, {} FROM edges e \
              WHERE e.id = $1 AND e.source_type = 'claim' AND e.target_type = 'claim' \
                AND EXISTS (SELECT 1 FROM edges o WHERE o.id <> e.id AND {})",
            either_way_round_sql("e"),
            states_same_link_sql("e", "o"),
        ))
        .bind(edge_id)
        .fetch_optional(&mut *conn)
        .await?;
        let Some((source, target, relationship, either_way_round)) = ends else {
            return Ok(None);
        };
        if either_way_round {
            let key = symmetric_link_key(source, target, &relationship);
            lock_pairs(&mut *conn, BTreeSet::from([key])).await?;
        }
        MassFunctionRepository::lock_claim_for_refold(&mut *conn, viewer, target).await?;
        let found: Option<Option<Uuid>> = sqlx::query_scalar(&format!(
            "-- VISIBILITY-EXEMPT: dedup probe inside a WRITE path.\n\
             SELECT {} FROM edges e WHERE e.id = $1",
            counted_repeat_sql()
        ))
        .bind(edge_id)
        .fetch_optional(&mut *conn)
        .await?;
        Ok(found.flatten())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_symmetric_link_has_one_key() {
        let (low, high) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let key = format!("{low} contradicts {high}");
        assert_eq!(symmetric_link_key(low, high, "contradicts"), key);
        assert_eq!(symmetric_link_key(high, low, "CONTRADICTS"), key);
        assert_ne!(symmetric_link_key(low, high, "corroborates"), key);
    }
}
