//! Belief folded only from BBAs whose sources the audience may see (operator
//! ruling R-22, backlog fef24216, generalised by the security review).
//!
//! A claim's cached belief (`claims.belief`, `plausibility`, `pignistic_prob`,
//! ...) and every stored belief derived from it are read by everyone who can
//! read the claim, so they fold only the BBAs whose every source is at least
//! as widely readable as the claim: for a public claim, public sources; for a
//! group claim, public sources or the group's own. An edge-factor BBA carrying
//! a group-private source claim's belief through a group-private edge, or a
//! BBA citing evidence narrowed to a private group, never enters a wider
//! audience's cache. A belief computed on read for one viewer folds the BBAs
//! whose sources THAT viewer can see, so a member of the source's group still
//! gets the full belief through its own reads. See
//! `epigraph_db::repos::derivation_scope` for the admissibility reads and why
//! they are written inclusively.

use epigraph_db::repos::derivation_scope::DerivationScopeRepository;
use epigraph_db::{DbError, MassFunctionRow};

/// The rows that may enter their claim's CACHED belief (and anything stored
/// from the same fold): those whose every derivation source is at least as
/// widely readable as the claim. Order is kept.
///
/// # Errors
/// `DbError` if the read fails.
pub async fn retain_for_cache(
    conn: &mut sqlx::PgConnection,
    rows: Vec<MassFunctionRow>,
) -> Result<Vec<MassFunctionRow>, DbError> {
    if rows.is_empty() {
        return Ok(rows);
    }
    let ids: Vec<uuid::Uuid> = rows.iter().map(|r| r.id).collect();
    let admissible = DerivationScopeRepository::cache_admissible(&mut *conn, &ids).await?;
    Ok(rows
        .into_iter()
        .filter(|r| admissible.contains(&r.id))
        .collect())
}

/// The rows `viewer` may see a belief folded from: those whose every
/// derivation source it can read. Order is kept.
///
/// # Errors
/// `DbError` if the read fails.
pub async fn retain_for_viewer<'e, E: sqlx::PgExecutor<'e>>(
    executor: E,
    viewer: &epigraph_db::visibility::Viewer,
    rows: Vec<MassFunctionRow>,
) -> Result<Vec<MassFunctionRow>, DbError> {
    if rows.is_empty() {
        return Ok(rows);
    }
    let ids: Vec<uuid::Uuid> = rows.iter().map(|r| r.id).collect();
    let admissible = DerivationScopeRepository::viewer_derived(executor, viewer, &ids).await?;
    Ok(rows
        .into_iter()
        .filter(|r| admissible.contains(&r.id))
        .collect())
}

/// Whether a recompute of `claim_id` must VACATE its cache (ruling R-80, as
/// amended for backlog d96bf019): the claim has combine inputs `viewer` can
/// see (on any frame, as the cache owner rule counts them), NOT ONE of them
/// may enter the cache, and the cache COULD HAVE FOLDED one of them
/// ([`cache_could_have_folded`]). The cached value may then carry the
/// direction and weight of sources narrower than the claim (a source narrowed
/// after the fold, or a cache written before R-22), and keeping it would serve
/// them to every reader.
///
/// A claim with an admissible input on any frame is not vacated, and neither
/// is a claim with no cache: a vacuous value written where there was none
/// would tell its readers that an unseen BBA exists. Nor is a compound, whose
/// cache is not a fold of its own BBAs (the cache owner rule never refolds
/// one either). Nor, since migration 415, is a cache written BEFORE every one
/// of the inadmissible inputs was first stored: it cannot carry them, and
/// blanking it would both destroy a legitimate value and tell its readers
/// that a hidden input was just wired.
///
/// The ONE claim-wide gate: every recompute that refolds a claim's cache from
/// its own BBAs decides a vacate here or, for a widening act and the atom
/// cache's AEF fold, through [`cache_could_have_folded`] over the inputs that
/// fold read.
///
/// # Errors
/// `DbError` if a read fails.
pub async fn must_vacate_cache(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    claim_id: uuid::Uuid,
) -> Result<bool, DbError> {
    let inputs =
        DerivationScopeRepository::combine_input_ids_for_claim(&mut *conn, viewer, claim_id)
            .await?;
    if inputs.is_empty() {
        return Ok(false);
    }
    if !DerivationScopeRepository::cache_admissible(&mut *conn, &inputs)
        .await?
        .is_empty()
    {
        return Ok(false);
    }
    cache_could_have_folded(conn, viewer, claim_id, &inputs).await
}

/// Whether `claim_id` holds a fold cache that could have folded one of
/// `inadmissible_inputs` (rows the caller found may not enter that cache):
/// the claim is a non-compound with a cached belief, and the cache was
/// written no earlier than one of those rows was first stored, or at an
/// unknown time (a cache written before migration 415 is dated by it; see
/// `DerivationScopeRepository::cache_could_have_folded`).
///
/// The vacate test every R-80 path shares: [`must_vacate_cache`] (the
/// claim-wide gate), the widening acts' owner-frame gate and the atom cache's
/// AEF fold. A path that vacates must ask this, never only whether a cache
/// exists.
///
/// # Errors
/// `DbError` if the read fails.
pub async fn cache_could_have_folded(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    claim_id: uuid::Uuid,
    inadmissible_inputs: &[uuid::Uuid],
) -> Result<bool, DbError> {
    DerivationScopeRepository::cache_could_have_folded(
        &mut *conn,
        viewer,
        claim_id,
        inadmissible_inputs,
    )
    .await
}

/// Whether `claim_id`'s cache must be treated as if the stored rows `rows`
/// did not exist: there is at least one, none of them may enter the cache,
/// the claim holds a fold cache, and that cache could NOT have folded any of
/// them ([`cache_could_have_folded`] is false: each was first stored after
/// the cache was written).
///
/// Such rows are invisible to the cache's readers and absent from its value,
/// so a path that asks "does this claim still have input?" must answer as it
/// would without them. The retraction cascade's unbacked decision and the
/// factor backfill's clear ask it: a claim whose admissible input was taken
/// away gets the value it would get with no input at all, instead of keeping
/// the stale fold only because a later hidden BBA sits beside it (which would
/// tell readers that BBA exists, by the difference).
///
/// # Errors
/// `DbError` if a read fails.
pub async fn inputs_hidden_from_cache(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    claim_id: uuid::Uuid,
    rows: &[uuid::Uuid],
) -> Result<bool, DbError> {
    if rows.is_empty() {
        return Ok(false);
    }
    if !DerivationScopeRepository::cache_admissible(&mut *conn, rows)
        .await?
        .is_empty()
    {
        return Ok(false);
    }
    if !DerivationScopeRepository::claim_has_fold_cache(&mut *conn, viewer, claim_id).await? {
        return Ok(false);
    }
    Ok(!cache_could_have_folded(conn, viewer, claim_id, rows).await?)
}
