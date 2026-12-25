//! The claim's cached belief after ONE BBA is retracted (operator rulings
//! R-79 and R-80, migration 184), or un-retracted (ruling R-103). Shared by
//! `POST /api/v1/mass-functions/:id/retract` and `.../unretract` and MCP
//! `retract_bba` and `unretract_bba`, so both transports leave the same cache.
//!
//! A retracted BBA is excluded from every fold, and the served cache
//! (`claims.belief`, `plausibility`, `pignistic_prob`, `classification`) is a
//! fold. After a retraction the cache is therefore refolded from the BBAs that
//! remain ([`edge_factor::recompute_claim_cached_belief`], the per-request
//! refresh `routes::assess` uses). When NO BBA remains to fold, that refresh
//! writes nothing (it never makes a cache emptier than it was), which would
//! leave the claim serving the retracted BBA's fold. Ruling R-80 gives such a
//! claim an explicit VACUOUS cache (Bel 0, Pl 1, BetP 0.5, `not_enough_info`
//! on `binary_truth`), never a NULL one, and so does this module, through
//! [`edge_factor::vacate_atom_cache`]'s write and refusal ladder (a compound,
//! a procedural or rule claim, a non-current claim, or one with atom input
//! left is never vacated).
//!
//! **Which claims are vacated.** Only one whose cache-owning input DISAPPEARED
//! with this retraction and that HAD a cache: [`RetractCacheBefore`] reads,
//! before the retraction and in the same transaction, whether the claim had a
//! cache-owner frame
//! ([`epigraph_db::MassFunctionRepository::cache_owner_frame_for_claim`]: a
//! live combine input that is not an ingest template row, on a claim that is
//! not a frozen compound) and a non-NULL cache on a non-compound
//! ([`epigraph_db::repos::compound_valuation::atom_cache_batch`]); the vacate
//! runs only when both held and no owner is left after. A claim whose only
//! rows are templates, or a compound, had no owner before and is left as it
//! was; a claim with no cache is not given one (as R-80's recompute vacate
//! reads it: a vacuous value appearing would tell other readers a BBA
//! existed).
//!
//! **Viewer.** As every legacy cache writer, the fold and the vacate read what
//! the caller can see and offer the result to the one global cache under the
//! migration-114 non-owner rule (`written` / `vacated` says whether the cache
//! took it). Whether the claim is a compound is NOT read through the viewer:
//! the owner lookup decides it with migration 193's definer-rights
//! `epigraph_claim_is_compound` (backlog 0dc20fad), so a compound whose
//! decomposition the caller's row security hides still has no owner, before
//! or after the retraction, and is neither refolded nor vacated here. (The
//! vacate's own refusal ladder reads roles through the viewer, the caveat
//! `recompute_atom_cache_with` documents for every per-request site, PR-5b1;
//! this module reaches it only for a claim that had an owner.)
//!
//! **Later.** A claim whose last cache-owning BBA was retracted before this
//! vacate existed still serves the retracted fold. The `recompute_claim_belief`
//! operator binary applies the same vacate to it afterwards
//! ([`vacate_if_last_owner_input_retracted`], backlog 8b3401d2), when a
//! retracted row that would otherwise own the cache shows the claim lost its
//! input rather than never having any.
//!
//! **PR-5b1.** This site is a lifecycle act that removes evidence:
//! `edge_factor::CacheWriteCause::EvidenceRemoved` (ruling O24) names "a
//! retraction". When PR-5b1 wires the per-request sites to the single
//! atom-cache writer, this function is one of them.

use uuid::Uuid;

use crate::edge_factor;
use epigraph_db::MassFunctionRepository;

/// Whether a BBA's claim had a cache-owner frame BEFORE the BBA was
/// retracted, read by [`RetractCacheBefore::read`], the only way to build
/// one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetractCacheBefore {
    claim_id: Uuid,
    had_owner: bool,
    had_cache: bool,
}

impl RetractCacheBefore {
    /// Read, on the transaction that will retract `mass_function_id` and
    /// before it does, whether the BBA's claim has a cache-owner frame and a
    /// (non-compound) cache as `viewer` sees them. `None` when the viewer
    /// cannot read the BBA (the retraction then answers "not found", writing
    /// nothing).
    ///
    /// Takes the claim's row lock ([`lock_claim_of_bba`]), so the retraction
    /// and its refold run apart from any other writer of the claim's belief.
    ///
    /// # Errors
    /// A database read.
    pub async fn read(
        conn: &mut sqlx::PgConnection,
        viewer: &epigraph_db::visibility::Viewer,
        mass_function_id: Uuid,
    ) -> Result<Option<Self>, String> {
        let Some(row) = MassFunctionRepository::get_by_id(&mut *conn, viewer, mass_function_id)
            .await
            .map_err(|e| format!("get_by_id: {e}"))?
        else {
            return Ok(None);
        };
        MassFunctionRepository::lock_claim_for_refold(&mut *conn, viewer, row.claim_id)
            .await
            .map_err(|e| format!("lock claim: {e}"))?;
        let owner =
            MassFunctionRepository::cache_owner_frame_for_claim(&mut *conn, viewer, row.claim_id)
                .await
                .map_err(|e| format!("cache_owner_frame_for_claim: {e}"))?;
        let had_cache = epigraph_db::repos::compound_valuation::atom_cache_batch(
            &mut *conn,
            viewer,
            &[row.claim_id],
        )
        .await
        .map_err(|e| format!("atom_cache_batch: {e}"))?
        .contains_key(&row.claim_id);
        Ok(Some(Self {
            claim_id: row.claim_id,
            had_owner: owner.is_some(),
            had_cache,
        }))
    }
}

/// Lock the claim that holds BBA `mass_function_id`
/// ([`MassFunctionRepository::lock_claim_for_refold`]), on the transaction
/// that will retract or un-retract the BBA and before it does: the claim's row
/// first, then the BBA's, the order every other writer of both takes. A BBA
/// `viewer` cannot read locks nothing (the act then answers "not found").
///
/// # Errors
/// A database read.
pub async fn lock_claim_of_bba(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    mass_function_id: Uuid,
) -> Result<(), String> {
    if let Some(row) = MassFunctionRepository::get_by_id(&mut *conn, viewer, mass_function_id)
        .await
        .map_err(|e| format!("get_by_id: {e}"))?
    {
        MassFunctionRepository::lock_claim_for_refold(&mut *conn, viewer, row.claim_id)
            .await
            .map_err(|e| format!("lock claim: {e}"))?;
    }
    Ok(())
}

/// What [`refresh_cache_after_retract`] did to the claim's cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RetractCacheOutcome {
    /// The cache was refolded from the BBAs that remain.
    pub recomputed: bool,
    /// No BBA remained to fold, and the cache took the explicit vacuous
    /// value (ruling R-80).
    pub vacated: bool,
}

/// Refresh `claim_id`'s cached belief after a FIRST retraction of one of its
/// BBAs, on the retracting transaction. See the module doc.
///
/// # Errors
/// A database read or write, or a fold that fails.
pub async fn refresh_cache_after_retract(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    claim_id: Uuid,
    before: Option<RetractCacheBefore>,
) -> Result<RetractCacheOutcome, String> {
    if edge_factor::recompute_claim_cached_belief(&mut *conn, viewer, claim_id).await? {
        return Ok(RetractCacheOutcome {
            recomputed: true,
            vacated: false,
        });
    }
    let lost_owner = before.is_some_and(|b| b.claim_id == claim_id && b.had_owner && b.had_cache);
    if !lost_owner {
        return Ok(RetractCacheOutcome::default());
    }
    let owner_after =
        MassFunctionRepository::cache_owner_frame_for_claim(&mut *conn, viewer, claim_id)
            .await
            .map_err(|e| format!("cache_owner_frame_for_claim: {e}"))?;
    if owner_after.is_some() {
        // A live input remains; the refold was not taken by the cache
        // (migration 114's non-owner rule). Nothing to vacate.
        return Ok(RetractCacheOutcome::default());
    }
    let vacated = vacate_lost_owner(conn, viewer, claim_id).await?;
    Ok(RetractCacheOutcome {
        recomputed: false,
        vacated,
    })
}

/// The retract-time vacate, for a claim that a recompute just left alone
/// because it has no cache-owner frame, when that is because its last
/// cache-owning BBA was RETRACTED (backlog 8b3401d2): the retract-time
/// vacate of [`refresh_cache_after_retract`], applied later. A claim whose
/// last BBA was retracted before the retract path learned to vacate still
/// serves the retracted fold, and the owner-frame recompute
/// ([`edge_factor::recompute_claim_cached_belief`]) skips it, as it skips
/// every claim with no owner.
///
/// Vacated (the explicit vacuous cache, never NULL) only when all of these
/// hold, each read through `viewer` on `conn`:
///
/// * the claim has no cache-owner frame
///   ([`MassFunctionRepository::cache_owner_frame_for_claim`]): no live
///   combine input that is not an ingest template row, and not a frozen
///   compound. Read here, not inferred from the recompute's `false`, which
///   migration 114's non-owner rule also returns;
/// * it holds a non-compound cache
///   ([`epigraph_db::repos::compound_valuation::atom_cache_batch`], as
///   [`RetractCacheBefore::read`] reads it): no cache is ever created;
/// * that cache is not already the vacuous value: a claim the retract path
///   (or an earlier run) vacated is left as it is, not rewritten and not
///   reported as vacated again (migration 386 queues a claim on every
///   retraction, so the queue drain meets these routinely);
/// * it holds a retracted row that would otherwise be a cache-owner candidate
///   ([`MassFunctionRepository::has_retracted_owner_candidate`]): a claim that
///   never had cache-owning input is residue (its old cache is served), vacated only
///   through the operator accept list, and a claim whose only retracted row
///   is the ingest template lost no evidence;
/// * [`edge_factor::vacate_atom_cache`]'s refusal ladder lets it through
///   (not a compound, procedural or rule claim; current; no atom input).
///
/// Returns whether the cache took the vacuous value. The caller owns the
/// transaction, and any record of the change (the `recompute_claim_belief`
/// wave file reads the cache before and after).
///
/// # Errors
/// A database read or write.
pub async fn vacate_if_last_owner_input_retracted(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    claim_id: Uuid,
) -> Result<bool, String> {
    let owner = MassFunctionRepository::cache_owner_frame_for_claim(&mut *conn, viewer, claim_id)
        .await
        .map_err(|e| format!("cache_owner_frame_for_claim: {e}"))?;
    if owner.is_some() {
        return Ok(false);
    }
    let cache =
        epigraph_db::repos::compound_valuation::atom_cache_batch(&mut *conn, viewer, &[claim_id])
            .await
            .map_err(|e| format!("atom_cache_batch: {e}"))?
            .remove(&claim_id);
    let Some(cache) = cache else {
        return Ok(false);
    };
    if is_vacuous_cache(&cache) {
        return Ok(false);
    }
    let lost_input =
        MassFunctionRepository::has_retracted_owner_candidate(&mut *conn, viewer, claim_id)
            .await
            .map_err(|e| format!("has_retracted_owner_candidate: {e}"))?;
    if !lost_input {
        return Ok(false);
    }
    vacate_lost_owner(conn, viewer, claim_id).await
}

/// Whether `cache` already holds the explicit vacuous value
/// [`edge_factor::write_vacuous_cache`] writes (Bel 0, Pl 1, BetP .5, no
/// missing mass), to within float noise. The frame stamp and classification
/// are not compared: a cache with these numbers reads the same either way.
fn is_vacuous_cache(cache: &epigraph_db::repos::compound_valuation::AtomCache) -> bool {
    const EPS: f64 = 1e-9;
    let near = |v: f64, want: f64| (v - want).abs() < EPS;
    near(cache.belief, 0.0)
        && near(cache.plausibility, 1.0)
        && cache.pignistic_prob.is_some_and(|p| near(p, 0.5))
        && cache.mass_on_missing.is_some_and(|m| near(m, 0.0))
}

/// The vacate write both retraction paths share: the claim's last
/// cache-owning BBA is retracted and no owner is left, so its cache takes
/// the explicit vacuous value through [`edge_factor::vacate_atom_cache`]'s
/// refusal ladder, logged when the cache took it. Returns whether it did.
async fn vacate_lost_owner(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    claim_id: Uuid,
) -> Result<bool, String> {
    let outcome = edge_factor::vacate_atom_cache(
        &mut *conn,
        viewer,
        claim_id,
        crate::atom_items::modes().compound_source_edges(),
    )
    .await?;
    let vacated = matches!(
        outcome,
        edge_factor::VacateOutcome::Vacated { written: true }
    );
    if vacated {
        tracing::warn!(
            target: "epigraph::atom_cache::vacate",
            claim = %claim_id,
            "BBA retraction vacate: the claim's last cache-owning BBA was retracted; \
             explicit vacuous cache (ruling R-80)"
        );
    }
    Ok(vacated)
}

/// Refresh `claim_id`'s cached belief after one of its BBAs was UN-retracted
/// (operator ruling R-103), on the un-retracting transaction: the BBA folds
/// again, so the cache is refolded from the live BBAs, the un-retracted one
/// included ([`edge_factor::recompute_claim_cached_belief`], as after a
/// retraction). A claim whose cache a retraction had vacated (ruling R-80)
/// regains a cache-owning input here, so the refold replaces the vacuous
/// value. Returns whether the cache was written.
///
/// # Errors
/// A database read or write, or a fold that fails.
pub async fn refresh_cache_after_unretract(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    claim_id: Uuid,
) -> Result<bool, String> {
    edge_factor::recompute_claim_cached_belief(&mut *conn, viewer, claim_id).await
}
