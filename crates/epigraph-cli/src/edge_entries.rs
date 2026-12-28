//! The live links that hold no belief entry of their own: no
//! `mass_functions` row in their edge slot (`slot_kind = 'edge'`, `slot_id` =
//! the link).
//!
//! `factor-audit` lists them beside the links with no `factors` row
//! (`uncoupled_edge_ids`): the two are written apart, one by the edge INSERT
//! trigger and one by the wire
//! (`epigraph_engine::edge_factor::auto_wire_ds_for_edge`), so a link can miss
//! either. `backfill_factors --phase missing-factors` repairs both from a list.
//!
//! A link stored more than once needs one entry: a second one would count its
//! fact twice. So a link that repeats one which holds an entry misses none
//! (`epigraph_db::repos::link_repeat`). Of repeats that all hold none, each is
//! listed, and the repair stores one entry.

use std::collections::BTreeSet;

use anyhow::{anyhow, Context};
use epigraph_db::repos::edge::EDGE_IN_FORCE;
use epigraph_db::repos::link_repeat::counted_repeat_sql;
use epigraph_engine::belief_profile::BeliefProfile;
use epigraph_engine::edge_factor::{restrict_edge_source, EdgeRestriction};
use sqlx::PgConnection;
use uuid::Uuid;

/// The links with no entry, by whether the wire would store one now.
#[derive(Debug, Default)]
pub struct LinksWithoutEntry {
    /// The wire would store an entry: the link misses one.
    pub missing: BTreeSet<Uuid>,
    /// It would store none: the source claim has no cached belief, or too
    /// little for its relationship to pass on.
    pub not_due: usize,
    /// It repeats another link in force that holds the fact's entry.
    pub repeats: usize,
}

/// `(link, source, relationship, the source's open_world_mass, whether the link
/// repeats one that holds an entry)`.
type Link = (Uuid, Uuid, String, Option<f64>, bool);

/// Every live link that carries belief and has no entry in its edge slot.
///
/// Live: in force, claim to claim, a committed link between committed claims
/// that are both current. Carries belief: its relationship is one the wire
/// treats as epistemic, and the link is not marked `"moves_belief": false`. A
/// withdrawn entry (`retracted_at` set) counts as an entry: it was taken out
/// on purpose and must not be stored again.
///
/// # Errors
/// A failed statement.
pub async fn links_without_entry(conn: &mut PgConnection) -> anyhow::Result<LinksWithoutEntry> {
    let relationships = crate::cache_owner_audit::epistemic_relationships(conn)
        .await
        .map_err(|e| anyhow!(e))?;
    let links: Vec<Link> = sqlx::query_as(&format!(
        "-- VISIBILITY-EXEMPT: maintenance read; the factor audit runs on the privileged connection.
         SELECT e.id, e.source_id, e.relationship::text, s.open_world_mass,
                {counted_repeat} IS NOT NULL
           FROM edges e
           JOIN claims s ON s.id = e.source_id
           JOIN claims t ON t.id = e.target_id
          WHERE e.source_type = 'claim' AND e.target_type = 'claim'
            AND e.relationship = ANY($1)
            AND {EDGE_IN_FORCE}
            AND {moves_belief}
            AND e.candidate_state = 'committed'
            AND s.candidate_state = 'committed' AND t.candidate_state = 'committed'
            AND COALESCE(s.is_current, true) AND COALESCE(t.is_current, true)
            AND NOT EXISTS (SELECT 1 FROM mass_functions mf
                             WHERE mf.slot_kind = 'edge' AND mf.slot_id = e.id)",
        counted_repeat = counted_repeat_sql(),
        moves_belief = epigraph_db::EDGE_MOVES_BELIEF_SQL,
    ))
    .bind(&relationships)
    .fetch_all(&mut *conn)
    .await
    .context("reading the links with no belief entry")?;

    let sources: Vec<Uuid> = links
        .iter()
        .map(|l| l.1)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let caches = crate::belief_cache::read_cache_columns(&mut *conn, &sources)
        .await
        .context("reading the beliefs of the links' sources")?;
    let profile = BeliefProfile::served();
    let mut out = LinksWithoutEntry::default();
    for (link, source, relationship, open_world, repeat) in links {
        if repeat {
            out.repeats += 1;
            continue;
        }
        // The wire's own gate, on the source's cache as it is now.
        let due = caches
            .get(&source)
            .and_then(|c| c.belief.zip(c.plausibility))
            .is_some_and(|(bel, pl)| {
                matches!(
                    restrict_edge_source((bel, pl, open_world), &relationship, profile),
                    EdgeRestriction::Restricted(_)
                )
            });
        if due {
            out.missing.insert(link);
        } else {
            out.not_due += 1;
        }
    }
    Ok(out)
}
